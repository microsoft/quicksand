//! quicksand-init: PID 1 (and on-demand modprobe) for guests booted from the
//! quicksand-kernel initramfs.
//!
//! The initramfs built by the `quicksand-kernel` package contains this binary
//! as /init, the guest agent, and the kernel modules quicksand needs. Running
//! from there, it prepares the kernel environment, mounts the user's untouched
//! root filesystem from /dev/vda, switches into it, and keeps the guest agent
//! running. Nothing in the root filesystem is required: no init system, no
//! shell, no package manager, so any container image can be a guest.
//!
//! Boot sequence:
//!   1. mount /proc, /sys, /dev (devtmpfs)
//!   2. load boot-critical modules listed in /modules/boot.load (virtio, ext4)
//!   3. create /dev/virtio-ports/<name> symlinks (normally udev's job)
//!   4. bring up lo; configure eth0 unless `quicksand.net=none` is on cmdline
//!   5. mount /dev/vda on /newroot
//!   6. stage the agent, modprobe binary, and on-demand modules at /newroot/run/quicksand
//!   7. move /dev, /proc, /sys into /newroot, free initramfs files, switch root
//!   8. mount /dev/pts and /dev/shm, register /run/quicksand/modprobe, set hostname
//!   9. spawn the agent, reap zombies, restart on crash, power off on SIGTERM/SIGINT
//!
//! When invoked with argv[0] ending in `modprobe`, runs as the kernel's
//! usermode helper (/proc/sys/kernel/modprobe) to resolve module names and
//! aliases from /run/quicksand/modules on demand.

const GUEST_DNS: &str = "10.0.2.3";
const DEFAULT_HOSTNAME: &str = "quicksand";
const BOOT_HOOK: &str = "/etc/quicksand/boot";

/// Open `path` for writing without blocking on non-regular files (such as FIFOs),
/// and truncate it on each boot so crash loops cannot grow the log across reboots.
#[cfg(unix)]
fn open_boot_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "boot log path is not a regular file",
        ));
    }
    file.set_len(0)?;
    Ok(file)
}

/// True if `path` exists, is a regular file, and has any execute bit set.
#[cfg(unix)]
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

/// Create standard Linux procfs stdio symlinks inside a freshly mounted `/dev`.
///
/// Mounting devtmpfs hides any `/dev` entries shipped in the container image,
/// and pristine guests have no udev or container runtime to recreate these.
#[cfg(unix)]
fn create_dev_stdio_symlinks(dev: &std::path::Path) {
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let link = dev.join(name);
        if std::fs::symlink_metadata(&link).is_err() {
            let _ = std::os::unix::fs::symlink(target, &link);
        }
    }
}

/// Populate `/etc/resolv.conf` and `/etc/hosts` inside the guest rootfs.
///
/// Unlinks any existing or dangling symlink before writing (systemd images
/// commonly ship `/etc/resolv.conf` as a symlink to `/run/systemd/resolve/...`),
/// and writes `/etc/hosts` when missing or empty (`docker export` leaves a
/// 0-byte `/etc/hosts` placeholder).
fn write_etc_defaults(etc: &std::path::Path, net_disabled: bool) {
    if !net_disabled {
        let resolv = etc.join("resolv.conf");
        let _ = std::fs::remove_file(&resolv);
        let _ = std::fs::write(&resolv, format!("nameserver {}\n", GUEST_DNS));
    }
    let hosts = etc.join("hosts");
    let needs_hosts = std::fs::read_to_string(&hosts)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if needs_hosts {
        let hostname = std::fs::read_to_string(etc.join("hostname"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string());
        let _ = std::fs::remove_file(&hosts);
        let _ = std::fs::write(&hosts, format!("127.0.0.1\tlocalhost {}\n", hostname));
    }
}

/// Normalize a Linux kernel module name (`-` and `_` are equivalent).
fn normalize_mod_name(name: &str) -> String {
    name.replace('-', "_")
}

/// Match a kernel module alias glob pattern (`*` and `?`) against `text`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Resolve `guest_path` relative to `root`, expanding any symlinks strictly
/// within `root` (matching guest semantics after `switch_root`).
fn resolve_in_root(root: &std::path::Path, guest_path: &str) -> Result<std::path::PathBuf, String> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::{Component, Path, PathBuf};

    let mut rel_parts: Vec<OsString> = Vec::new();
    let mut pending: VecDeque<OsString> = Path::new(guest_path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            Component::ParentDir => Some(OsString::from("..")),
            _ => None,
        })
        .collect();

    let mut depth = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == "." || part.is_empty() {
            continue;
        }
        if part == ".." {
            rel_parts.pop();
            continue;
        }
        rel_parts.push(part);
        let mut candidate = PathBuf::from(root);
        for seg in &rel_parts {
            candidate.push(seg);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
            if meta.file_type().is_symlink() {
                depth += 1;
                if depth > 40 {
                    return Err(format!("Too many symlinks resolving {}", guest_path));
                }
                let target = std::fs::read_link(&candidate)
                    .map_err(|e| format!("readlink {}: {}", candidate.display(), e))?;
                rel_parts.pop();
                if target.is_absolute() {
                    rel_parts.clear();
                }
                let mut target_parts: Vec<OsString> = Vec::new();
                for c in target.components() {
                    match c {
                        Component::Normal(s) => target_parts.push(s.to_os_string()),
                        Component::ParentDir => target_parts.push(OsString::from("..")),
                        _ => {}
                    }
                }
                for seg in target_parts.into_iter().rev() {
                    pending.push_front(seg);
                }
            }
        }
    }

    let mut out = PathBuf::from(root);
    for seg in rel_parts {
        out.push(seg);
    }
    Ok(out)
}

/// True if `cmdline` contains a whitespace-delimited token equal to `token`.
fn cmdline_has_token(cmdline: &str, token: &str) -> bool {
    cmdline.split_whitespace().any(|part| part == token)
}

/// Return the value for the first whitespace-delimited token starting with `prefix`.
fn cmdline_param<'a>(cmdline: &'a str, prefix: &str) -> Option<&'a str> {
    cmdline
        .split_whitespace()
        .find_map(|part| part.strip_prefix(prefix))
}

/// Extract a POSIX ustar / PAX / GNU tar stream into `root` while preserving
/// POSIX ownership, permissions (including setuid/setgid/sticky), timestamps,
/// symlinks, hardlinks, FIFOs, and device nodes.
///
/// Used by `quicksand.mkfs=1` mode to populate a freshly formatted ext4 root
/// filesystem from `/dev/vdb` without relying on host OS filesystem semantics.
#[cfg(unix)]
mod tar_extract {
    use super::resolve_in_root;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Component, Path, PathBuf};

    struct DeferredDir {
        path: PathBuf,
        uid: u32,
        gid: u32,
        mode: u32,
        mtime: i64,
    }

    fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
        let mut filled = 0;
        while filled < buf.len() {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated tar stream",
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    fn parse_tar_num(field: &[u8]) -> Result<u64, String> {
        if field.is_empty() {
            return Ok(0);
        }
        // GNU / POSIX base-256 extension for large numbers.
        if field[0] & 0x80 != 0 {
            let mut val: u64 = u64::from(field[0] & 0x7f);
            for &b in &field[1..] {
                val = val
                    .checked_shl(8)
                    .and_then(|v| v.checked_add(u64::from(b)))
                    .ok_or_else(|| "tar base-256 numeric overflow".to_string())?;
            }
            return Ok(val);
        }
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        let s = std::str::from_utf8(&field[..end])
            .map_err(|_| "invalid utf-8 in tar numeric field".to_string())?
            .trim();
        if s.is_empty() {
            return Ok(0);
        }
        u64::from_str_radix(s, 8).map_err(|e| format!("invalid octal '{}': {}", s, e))
    }

    fn parse_tar_str(field: &[u8]) -> String {
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        String::from_utf8_lossy(&field[..end]).into_owned()
    }

    fn verify_checksum(block: &[u8; 512]) -> Result<(), String> {
        let stored = parse_tar_num(&block[148..156])?;
        let mut unsigned_sum: u64 = 0;
        let mut signed_sum: i64 = 0;
        for (i, &b) in block.iter().enumerate() {
            let v = if (148..156).contains(&i) { b' ' } else { b };
            unsigned_sum += u64::from(v);
            signed_sum += i64::from(v as i8);
        }
        if stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64) {
            Ok(())
        } else {
            Err(format!(
                "tar header checksum mismatch (stored {}, computed {})",
                stored, unsigned_sum
            ))
        }
    }

    fn parse_pax_records(data: &[u8], out: &mut HashMap<String, String>) -> Result<(), String> {
        let mut i = 0;
        while i < data.len() {
            let sp = data[i..]
                .iter()
                .position(|&b| b == b' ')
                .ok_or_else(|| "malformed PAX record (missing space)".to_string())?;
            let len_str = std::str::from_utf8(&data[i..i + sp])
                .map_err(|_| "invalid PAX record length".to_string())?;
            let rec_len: usize = len_str
                .parse()
                .map_err(|_| format!("invalid PAX record length '{}'", len_str))?;
            if rec_len == 0 || i + rec_len > data.len() {
                return Err("truncated PAX record".to_string());
            }
            let record = &data[i + sp + 1..i + rec_len];
            let record = record.strip_suffix(b"\n").unwrap_or(record);
            if let Some(eq) = record.iter().position(|&b| b == b'=') {
                let key = String::from_utf8_lossy(&record[..eq]).into_owned();
                let val = String::from_utf8_lossy(&record[eq + 1..]).into_owned();
                out.insert(key, val);
            }
            i += rec_len;
        }
        Ok(())
    }

    /// Normalize a tar member path to clean relative components, rejecting `..`.
    fn sanitize_rel_path(raw: &str) -> Result<Vec<String>, String> {
        let mut parts = Vec::new();
        for c in Path::new(raw).components() {
            match c {
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                Component::Normal(s) => {
                    let seg = s.to_string_lossy();
                    if !seg.is_empty() {
                        parts.push(seg.into_owned());
                    }
                }
                Component::ParentDir => {
                    return Err(format!("tar entry escapes root: {}", raw));
                }
            }
        }
        Ok(parts)
    }

    /// Resolve the parent of `parts` inside `root` (following usrmerge symlinks
    /// strictly inside `root`) and append the final filename without following
    /// a symlink at the final component.
    fn resolve_dest(root: &Path, parts: &[String]) -> Result<PathBuf, String> {
        if parts.is_empty() {
            return Ok(root.to_path_buf());
        }
        let parent_rel = if parts.len() > 1 {
            parts[..parts.len() - 1].join("/")
        } else {
            String::new()
        };
        let resolved_parent = if parent_rel.is_empty() {
            root.to_path_buf()
        } else {
            resolve_in_root(root, &parent_rel)?
        };
        Ok(resolved_parent.join(&parts[parts.len() - 1]))
    }

    fn path_cstring(path: &Path) -> Result<CString, String> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("path contains NUL byte: {}", path.display()))
    }

    fn apply_lchown(path: &Path, uid: u32, gid: u32) {
        if let Ok(c) = path_cstring(path) {
            unsafe {
                // Best-effort outside root (e.g. non-root host unit tests); inside
                // the Linux guest initramfs we run as UID 0 so this succeeds.
                let _ = libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t);
            }
        }
    }

    fn apply_mtime(path: &Path, mtime: i64) {
        if let Ok(c) = path_cstring(path) {
            let ts = [
                libc::timespec {
                    tv_sec: mtime as _,
                    tv_nsec: 0,
                },
                libc::timespec {
                    tv_sec: mtime as _,
                    tv_nsec: 0,
                },
            ];
            unsafe {
                let _ = libc::utimensat(
                    libc::AT_FDCWD,
                    c.as_ptr(),
                    ts.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        }
    }

    fn remove_existing(path: &Path) -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(path)
                    .map_err(|e| format!("remove dir {}: {}", path.display(), e))?;
            } else {
                fs::remove_file(path)
                    .map_err(|e| format!("remove file {}: {}", path.display(), e))?;
            }
        }
        Ok(())
    }

    fn read_padded_bytes<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>, String> {
        let len = usize::try_from(size).map_err(|_| "tar metadata entry too large".to_string())?;
        let mut data = vec![0u8; len];
        reader
            .read_exact(&mut data)
            .map_err(|e| format!("read tar metadata payload: {}", e))?;
        skip_padding(reader, size)?;
        Ok(data)
    }

    fn skip_bytes<R: Read>(reader: &mut R, mut remaining: u64) -> Result<(), String> {
        let mut scratch = [0u8; 8192];
        while remaining > 0 {
            let chunk = remaining.min(scratch.len() as u64) as usize;
            reader
                .read_exact(&mut scratch[..chunk])
                .map_err(|e| format!("skip tar payload: {}", e))?;
            remaining -= chunk as u64;
        }
        Ok(())
    }

    fn skip_padding<R: Read>(reader: &mut R, size: u64) -> Result<(), String> {
        let rem = size % 512;
        if rem != 0 {
            let mut pad = [0u8; 512];
            let pad_len = (512 - rem) as usize;
            reader
                .read_exact(&mut pad[..pad_len])
                .map_err(|e| format!("read tar padding: {}", e))?;
        }
        Ok(())
    }

    pub fn extract_tar_to_root<R: Read>(reader: &mut R, root: &Path) -> Result<u64, String> {
        fs::create_dir_all(root)
            .map_err(|e| format!("create root {}: {}", root.display(), e))?;

        let mut global_pax: HashMap<String, String> = HashMap::new();
        let mut next_pax: HashMap<String, String> = HashMap::new();
        let mut next_long_name: Option<String> = None;
        let mut next_long_link: Option<String> = None;
        let mut deferred_dirs: Vec<DeferredDir> = Vec::new();
        let mut zero_blocks = 0u8;
        let mut count = 0u64;
        let mut copy_buf = vec![0u8; 64 * 1024];

        let mut header = [0u8; 512];
        while read_exact_or_eof(reader, &mut header)
            .map_err(|e| format!("read tar header: {}", e))?
        {
            if header.iter().all(|&b| b == 0) {
                zero_blocks += 1;
                if zero_blocks >= 2 {
                    break;
                }
                continue;
            }
            zero_blocks = 0;
            verify_checksum(&header)?;

            let typeflag = header[156];
            let raw_size = parse_tar_num(&header[124..136])?;

            match typeflag {
                b'g' => {
                    let data = read_padded_bytes(reader, raw_size)?;
                    parse_pax_records(&data, &mut global_pax)?;
                    continue;
                }
                b'x' => {
                    let data = read_padded_bytes(reader, raw_size)?;
                    parse_pax_records(&data, &mut next_pax)?;
                    continue;
                }
                b'L' => {
                    let data = read_padded_bytes(reader, raw_size)?;
                    let trimmed = data.strip_suffix(b"\0").unwrap_or(&data);
                    next_long_name = Some(String::from_utf8_lossy(trimmed).into_owned());
                    continue;
                }
                b'K' => {
                    let data = read_padded_bytes(reader, raw_size)?;
                    let trimmed = data.strip_suffix(b"\0").unwrap_or(&data);
                    next_long_link = Some(String::from_utf8_lossy(trimmed).into_owned());
                    continue;
                }
                _ => {}
            }

            let pax_get = |k: &str| -> Option<&str> {
                next_pax
                    .get(k)
                    .or_else(|| global_pax.get(k))
                    .map(String::as_str)
            };

            let name = if let Some(p) = pax_get("path") {
                p.to_string()
            } else if let Some(ln) = next_long_name.take() {
                ln
            } else {
                let base = parse_tar_str(&header[0..100]);
                let prefix = parse_tar_str(&header[345..500]);
                if prefix.is_empty() {
                    base
                } else {
                    format!("{}/{}", prefix, base)
                }
            };

            let linkname = if let Some(lp) = pax_get("linkpath") {
                lp.to_string()
            } else if let Some(ll) = next_long_link.take() {
                ll
            } else {
                parse_tar_str(&header[157..257])
            };

            let size = match pax_get("size") {
                Some(s) => s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid PAX size '{}'", s))?,
                None => raw_size,
            };
            let mode = (parse_tar_num(&header[100..108])? & 0o7777) as u32;
            let uid = match pax_get("uid") {
                Some(s) => s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid PAX uid '{}'", s))?,
                None => parse_tar_num(&header[108..116])? as u32,
            };
            let gid = match pax_get("gid") {
                Some(s) => s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid PAX gid '{}'", s))?,
                None => parse_tar_num(&header[116..124])? as u32,
            };
            let mtime = match pax_get("mtime") {
                Some(s) => s
                    .split('.')
                    .next()
                    .unwrap_or("0")
                    .parse::<i64>()
                    .unwrap_or(0),
                None => parse_tar_num(&header[136..148])? as i64,
            };
            let devmajor = parse_tar_num(&header[329..337])? as u32;
            let devminor = parse_tar_num(&header[337..345])? as u32;

            next_pax.clear();
            next_long_name = None;
            next_long_link = None;

            let parts = sanitize_rel_path(&name)?;

            match typeflag {
                b'5' => {
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                    if parts.is_empty() {
                        deferred_dirs.push(DeferredDir {
                            path: root.to_path_buf(),
                            uid,
                            gid,
                            mode: if mode == 0 { 0o755 } else { mode },
                            mtime,
                        });
                        continue;
                    }
                    let dest = resolve_dest(root, &parts)?;
                    if let Ok(meta) = fs::symlink_metadata(&dest) {
                        if meta.file_type().is_symlink() {
                            // Keep usrmerge directory symlinks (e.g. /bin -> usr/bin)
                            // when a later layer emits a directory entry for the link.
                            let rel_joined = parts.join("/");
                            if let Ok(target) = resolve_in_root(root, &rel_joined) {
                                if target.is_dir() {
                                    count += 1;
                                    continue;
                                }
                            }
                            fs::remove_file(&dest)
                                .map_err(|e| format!("remove symlink {}: {}", dest.display(), e))?;
                        } else if !meta.file_type().is_dir() {
                            fs::remove_file(&dest)
                                .map_err(|e| format!("remove file {}: {}", dest.display(), e))?;
                        }
                    }
                    fs::create_dir_all(&dest)
                        .map_err(|e| format!("mkdir {}: {}", dest.display(), e))?;
                    deferred_dirs.push(DeferredDir {
                        path: dest,
                        uid,
                        gid,
                        mode,
                        mtime,
                    });
                    count += 1;
                }
                b'0' | 0 => {
                    if parts.is_empty() {
                        return Err("tar regular file has empty path".to_string());
                    }
                    let dest = resolve_dest(root, &parts)?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir parent {}: {}", parent.display(), e))?;
                    }
                    remove_existing(&dest)?;
                    let mut out = File::create(&dest)
                        .map_err(|e| format!("create {}: {}", dest.display(), e))?;
                    let mut remaining = size;
                    while remaining > 0 {
                        let chunk = remaining.min(copy_buf.len() as u64) as usize;
                        reader
                            .read_exact(&mut copy_buf[..chunk])
                            .map_err(|e| format!("read file {}: {}", name, e))?;
                        out.write_all(&copy_buf[..chunk])
                            .map_err(|e| format!("write file {}: {}", dest.display(), e))?;
                        remaining -= chunk as u64;
                    }
                    drop(out);
                    skip_padding(reader, size)?;
                    // Set ownership BEFORE chmod so Linux preserves setuid/setgid bits.
                    apply_lchown(&dest, uid, gid);
                    fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                        .map_err(|e| format!("chmod {}: {}", dest.display(), e))?;
                    apply_mtime(&dest, mtime);
                    count += 1;
                }
                b'2' => {
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                    if parts.is_empty() {
                        return Err("tar symlink has empty path".to_string());
                    }
                    let dest = resolve_dest(root, &parts)?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir parent {}: {}", parent.display(), e))?;
                    }
                    remove_existing(&dest)?;
                    symlink(&linkname, &dest)
                        .map_err(|e| format!("symlink {} -> {}: {}", dest.display(), linkname, e))?;
                    apply_lchown(&dest, uid, gid);
                    apply_mtime(&dest, mtime);
                    count += 1;
                }
                b'1' => {
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                    if parts.is_empty() {
                        return Err("tar hardlink has empty path".to_string());
                    }
                    let target_parts = sanitize_rel_path(&linkname)?;
                    if target_parts.is_empty() {
                        return Err(format!("tar hardlink {} has empty target", name));
                    }
                    let dest = resolve_dest(root, &parts)?;
                    let target = resolve_dest(root, &target_parts)?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir parent {}: {}", parent.display(), e))?;
                    }
                    remove_existing(&dest)?;
                    fs::hard_link(&target, &dest).map_err(|e| {
                        format!(
                            "hardlink {} -> {}: {}",
                            dest.display(),
                            target.display(),
                            e
                        )
                    })?;
                    count += 1;
                }
                b'6' => {
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                    if parts.is_empty() {
                        continue;
                    }
                    let dest = resolve_dest(root, &parts)?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir parent {}: {}", parent.display(), e))?;
                    }
                    remove_existing(&dest)?;
                    let c = path_cstring(&dest)?;
                    let rc = unsafe { libc::mkfifo(c.as_ptr(), (mode & 0o7777) as libc::mode_t) };
                    if rc != 0 {
                        return Err(format!(
                            "mkfifo {}: {}",
                            dest.display(),
                            io::Error::last_os_error()
                        ));
                    }
                    apply_lchown(&dest, uid, gid);
                    fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                        .map_err(|e| format!("chmod {}: {}", dest.display(), e))?;
                    apply_mtime(&dest, mtime);
                    count += 1;
                }
                b'3' | b'4' => {
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                    #[cfg(target_os = "linux")]
                    if !parts.is_empty() {
                        let dest = resolve_dest(root, &parts)?;
                        if let Some(parent) = dest.parent() {
                            fs::create_dir_all(parent).map_err(|e| {
                                format!("mkdir parent {}: {}", parent.display(), e)
                            })?;
                        }
                        remove_existing(&dest)?;
                        let c = path_cstring(&dest)?;
                        let ftype = if typeflag == b'3' {
                            libc::S_IFCHR
                        } else {
                            libc::S_IFBLK
                        };
                        let dev = libc::makedev(devmajor, devminor);
                        let rc = unsafe {
                            libc::mknod(c.as_ptr(), ftype | ((mode & 0o7777) as libc::mode_t), dev)
                        };
                        if rc != 0 {
                            return Err(format!(
                                "mknod {}: {}",
                                dest.display(),
                                io::Error::last_os_error()
                            ));
                        }
                        apply_lchown(&dest, uid, gid);
                        fs::set_permissions(&dest, fs::Permissions::from_mode(mode))
                            .map_err(|e| format!("chmod {}: {}", dest.display(), e))?;
                        apply_mtime(&dest, mtime);
                        count += 1;
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = (devmajor, devminor);
                }
                _ => {
                    // Skip unknown / vendor-specific tar header types cleanly.
                    skip_bytes(reader, size)?;
                    skip_padding(reader, size)?;
                }
            }
        }

        // Apply deferred directory ownership, modes (including 0555/1777), and mtimes
        // deepest-first so read-only parent directories never block child updates.
        // Guard with symlink_metadata so a later entry replacing a directory with a
        // symlink cannot redirect chmod outside /newroot.
        for dir in deferred_dirs.into_iter().rev() {
            if fs::symlink_metadata(&dir.path)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
            {
                apply_lchown(&dir.path, dir.uid, dir.gid);
                let _ = fs::set_permissions(&dir.path, fs::Permissions::from_mode(dir.mode));
                apply_mtime(&dir.path, dir.mtime);
            }
        }

        Ok(count)
    }
}

/// Extract module/alias arguments from a `modprobe` invocation, skipping flags.
fn parse_modprobe_args<I: IntoIterator<Item = String>>(args: I) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_dashdash = false;
    for arg in args {
        if after_dashdash {
            out.push(arg);
            continue;
        }
        if arg == "--" {
            after_dashdash = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        out.push(arg);
    }
    out
}

/// Resolve `query` (module name or alias) to one or more relative `.ko` paths
/// in `deps` (mapping `rel_path -> [dep_rel_paths]`).
fn resolve_module_targets(
    query: &str,
    by_name: &std::collections::HashMap<String, String>,
    aliases: &[(String, String)],
) -> Vec<String> {
    let norm = normalize_mod_name(query);
    if let Some(rel) = by_name.get(&norm) {
        return vec![rel.clone()];
    }
    let mut matched = Vec::new();
    for (pattern, mod_name) in aliases {
        if glob_match(pattern, query) || glob_match(pattern, &norm) {
            if let Some(rel) = by_name.get(&normalize_mod_name(mod_name)) {
                if !matched.contains(rel) {
                    matched.push(rel.clone());
                }
            }
        }
    }
    matched
}

// The init is Linux-only. On other targets (host-side `cargo test` builds)
// it compiles to a stub so the crate's test suite still builds.
#[cfg(target_os = "linux")]
mod imp {
    use super::{
        BOOT_HOOK, DEFAULT_HOSTNAME, cmdline_has_token, cmdline_param, create_dev_stdio_symlinks,
        is_executable_file, normalize_mod_name, open_boot_log, parse_modprobe_args,
        resolve_in_root, resolve_module_targets, tar_extract, write_etc_defaults,
    };
    use std::collections::{HashMap, HashSet};
    use std::ffi::CString;
    use std::fs;
    use std::io::{BufReader, Read, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    const AGENT_SRC: &str = "/quicksand-guest-agent";
    const INIT_SRC: &str = "/init";
    const AGENT_RUN_DIR: &str = "/run/quicksand";
    const MODULES_DIR: &str = "/modules";
    const STAGED_MODULES_DIR: &str = "/run/quicksand/modules";
    const STAGED_MODPROBE: &str = "/run/quicksand/modprobe";
    const NEWROOT: &str = "/newroot";

    const GUEST_IP: &str = "10.0.2.15";
    const GUEST_MASK: &str = "255.255.255.0";
    const GUEST_GW: &str = "10.0.2.2";

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    extern "C" fn handle_sigchld(_sig: libc::c_int) {
        // No-op: wakes nanosleep() with EINTR when a child exits.
    }

    fn log(msg: &str) {
        if let Ok(mut console) = fs::OpenOptions::new().write(true).open("/dev/console") {
            let _ = writeln!(console, "[quicksand-init] {}", msg);
        } else {
            eprintln!("[quicksand-init] {}", msg);
        }
    }

    fn cstr(s: &str) -> CString {
        CString::new(s).expect("no NUL in string")
    }

    fn mount(
        src: &str,
        target: &str,
        fstype: &str,
        flags: libc::c_ulong,
        data: &str,
    ) -> Result<(), String> {
        let _ = fs::create_dir_all(target);
        let (src, target, fstype, data) = (cstr(src), cstr(target), cstr(fstype), cstr(data));
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                data.as_ptr() as *const libc::c_void,
            )
        };
        if rc != 0 {
            return Err(format!(
                "mount {} on {} ({}): {}",
                src.to_string_lossy(),
                target.to_string_lossy(),
                fstype.to_string_lossy(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn mount_move(from: &str, to: &str) -> Result<(), String> {
        let _ = fs::create_dir_all(to);
        mount(from, to, "", libc::MS_MOVE, "")
    }

    fn finit_module_file(path: &Path) -> Result<bool, String> {
        let file = fs::File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
        let params = cstr("");
        let rc = unsafe {
            libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), params.as_ptr(), 0)
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                return Ok(false);
            }
            return Err(format!("{}: {}", path.display(), err));
        }
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Multi-call modprobe mode (invoked by the kernel via /proc/sys/kernel/modprobe)
    // -----------------------------------------------------------------------

    fn load_dep_map(path: &Path) -> (HashMap<String, Vec<String>>, HashMap<String, String>) {
        let mut deps = HashMap::new();
        let mut by_name = HashMap::new();
        let Ok(content) = fs::read_to_string(path) else {
            return (deps, by_name);
        };
        for line in content.lines() {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let rel = key.trim().to_string();
            let dep_list: Vec<String> = rest.split_whitespace().map(str::to_string).collect();
            if let Some(fname) = Path::new(&rel).file_name().and_then(|n| n.to_str()) {
                let stem = fname.split('.').next().unwrap_or(fname);
                by_name.insert(normalize_mod_name(stem), rel.clone());
            }
            deps.insert(rel, dep_list);
        }
        (deps, by_name)
    }

    fn load_alias_list(path: &Path) -> Vec<(String, String)> {
        let Ok(content) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let mut aliases = Vec::new();
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("alias") {
                continue;
            }
            if let (Some(pat), Some(mod_name)) = (parts.next(), parts.next()) {
                aliases.push((pat.to_string(), mod_name.to_string()));
            }
        }
        aliases
    }

    fn load_with_deps(
        rel: &str,
        mod_root: &Path,
        deps: &HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
    ) -> Result<(), String> {
        if !visited.insert(rel.to_string()) {
            return Ok(());
        }
        if let Some(dep_list) = deps.get(rel) {
            for dep in dep_list {
                load_with_deps(dep, mod_root, deps, visited)?;
            }
        }
        finit_module_file(&mod_root.join(rel))?;
        Ok(())
    }

    fn modprobe_main() -> i32 {
        let queries = parse_modprobe_args(std::env::args().skip(1));
        if queries.is_empty() {
            return 0;
        }
        let mod_root = Path::new(STAGED_MODULES_DIR);
        let (deps, by_name) = load_dep_map(&mod_root.join("modules.dep"));
        let aliases = load_alias_list(&mod_root.join("modules.alias"));
        let mut visited = HashSet::new();
        let mut any_ok = false;

        for query in &queries {
            let targets = resolve_module_targets(query, &by_name, &aliases);
            for rel in targets {
                if load_with_deps(&rel, mod_root, &deps, &mut visited).is_ok() {
                    any_ok = true;
                }
            }
        }
        if any_ok { 0 } else { 1 }
    }

    // -----------------------------------------------------------------------
    // Step 1: pseudo filesystems
    // -----------------------------------------------------------------------

    fn mount_pseudo_fs() {
        for (src, target, fstype, data) in [
            ("proc", "/proc", "proc", ""),
            ("sysfs", "/sys", "sysfs", ""),
            ("devtmpfs", "/dev", "devtmpfs", "mode=0755"),
        ] {
            if let Err(e) = mount(src, target, fstype, libc::MS_NOSUID | libc::MS_NOEXEC, data) {
                log(&format!("warning: {}", e));
            }
        }
        create_dev_stdio_symlinks(Path::new("/dev"));
    }

    // -----------------------------------------------------------------------
    // Step 2: boot-critical kernel modules
    // -----------------------------------------------------------------------

    fn load_boot_modules() {
        let boot_list = format!("{}/boot.load", MODULES_DIR);
        let legacy_list = format!("{}/modules.load", MODULES_DIR);
        let list = match fs::read_to_string(&boot_list).or_else(|_| fs::read_to_string(&legacy_list))
        {
            Ok(s) => s,
            Err(e) => {
                log(&format!("no module list ({}), assuming built-in drivers", e));
                return;
            }
        };
        let start = Instant::now();
        let mut loaded = 0;
        for rel in list
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let path = Path::new(MODULES_DIR).join(rel);
            match finit_module_file(&path) {
                Ok(true) => loaded += 1,
                Ok(false) => {}
                Err(e) => log(&format!("module {}: {}", rel, e)),
            }
        }
        log(&format!(
            "loaded {} boot modules in {:?}",
            loaded,
            start.elapsed()
        ));
    }

    fn wait_for(path: &str, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if Path::new(path).exists() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    // -----------------------------------------------------------------------
    // Step 3: device symlinks udev would normally create
    // -----------------------------------------------------------------------

    fn link_virtio_ports_once() -> (usize, usize) {
        let Ok(entries) = fs::read_dir("/sys/class/virtio-ports") else {
            return (0, 0);
        };
        let _ = fs::create_dir_all("/dev/virtio-ports");
        let mut total = 0;
        let mut linked = 0;
        for entry in entries.flatten() {
            total += 1;
            let port = entry.file_name().to_string_lossy().to_string();
            let name_path = entry.path().join("name");
            if let Ok(name) = fs::read_to_string(&name_path) {
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                let link = format!("/dev/virtio-ports/{}", name);
                if fs::symlink_metadata(&link).is_ok() {
                    linked += 1;
                    continue;
                }
                match std::os::unix::fs::symlink(format!("../{}", port), &link) {
                    Ok(()) => {
                        log(&format!("linked {} -> /dev/{}", link, port));
                        linked += 1;
                    }
                    Err(e) => log(&format!("symlink {}: {}", link, e)),
                }
            }
        }
        (total, linked)
    }

    const AGENT_VIRTIO_PORT: &str = "/dev/virtio-ports/quicksand.agent.0";

    fn link_virtio_ports(timeout: Duration, require_agent_port: bool) {
        // QEMU delivers VIRTIO_CONSOLE_PORT_NAME asynchronously over the
        // control virtqueue. When networking is disabled (serial-only boot),
        // wait until the agent port itself appears even if no vport* entries
        // exist yet; otherwise only wait for already-present ports to be named.
        let start = Instant::now();
        loop {
            let (total, linked) = link_virtio_ports_once();
            let done = if require_agent_port {
                Path::new(AGENT_VIRTIO_PORT).exists() && linked == total
            } else {
                total == 0 || linked == total
            };
            if done || start.elapsed() >= timeout {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    // -----------------------------------------------------------------------
    // Step 4: networking via the classic ioctl interface (no netlink library)
    // -----------------------------------------------------------------------

    fn sockaddr_in(ip: &str) -> libc::sockaddr {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        let octets: Vec<u8> = ip.split('.').map(|o| o.parse().unwrap()).collect();
        sa.sin_addr.s_addr = u32::from_ne_bytes([octets[0], octets[1], octets[2], octets[3]]);
        unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sa) }
    }

    fn ifreq_for(name: &str) -> libc::ifreq {
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (i, b) in name.bytes().enumerate().take(libc::IFNAMSIZ - 1) {
            req.ifr_name[i] = b as libc::c_char;
        }
        req
    }

    fn bring_up_loopback() {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return;
        }
        unsafe {
            let mut lo = ifreq_for("lo");
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut lo) == 0 {
                lo.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &lo);
            }
            libc::close(sock);
        }
    }

    fn network_disabled() -> bool {
        fs::read_to_string("/proc/cmdline")
            .map(|c| cmdline_has_token(&c, "quicksand.net=none"))
            .unwrap_or(false)
    }

    fn configure_network(iface: &str) -> Result<(), String> {
        if !wait_for(&format!("/sys/class/net/{}", iface), Duration::from_secs(5)) {
            return Err(format!("{} did not appear", iface));
        }
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        let check = |rc: libc::c_int, what: &str| -> Result<(), String> {
            if rc < 0 {
                Err(format!("{}: {}", what, std::io::Error::last_os_error()))
            } else {
                Ok(())
            }
        };

        let res = unsafe {
            let mut req = ifreq_for(iface);
            req.ifr_ifru.ifru_addr = sockaddr_in(GUEST_IP);
            check(libc::ioctl(sock, libc::SIOCSIFADDR as _, &req), "SIOCSIFADDR")
                .and_then(|()| {
                    let mut req = ifreq_for(iface);
                    req.ifr_ifru.ifru_netmask = sockaddr_in(GUEST_MASK);
                    check(
                        libc::ioctl(sock, libc::SIOCSIFNETMASK as _, &req),
                        "SIOCSIFNETMASK",
                    )
                })
                .and_then(|()| {
                    let mut req = ifreq_for(iface);
                    check(
                        libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut req),
                        "SIOCGIFFLAGS",
                    )?;
                    req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                    check(libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &req), "SIOCSIFFLAGS")
                })
                .and_then(|()| {
                    let mut rt: libc::rtentry = std::mem::zeroed();
                    rt.rt_dst = sockaddr_in("0.0.0.0");
                    rt.rt_genmask = sockaddr_in("0.0.0.0");
                    rt.rt_gateway = sockaddr_in(GUEST_GW);
                    rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
                    check(libc::ioctl(sock, libc::SIOCADDRT as _, &rt), "SIOCADDRT")
                })
        };
        unsafe { libc::close(sock) };
        res
    }

    // -----------------------------------------------------------------------
    // Steps 5 to 7: root filesystem, staging, and switch_root
    // -----------------------------------------------------------------------

    fn mount_root() -> Result<(), String> {
        if !wait_for("/dev/vda", Duration::from_secs(10)) {
            return Err("/dev/vda did not appear".into());
        }
        mount("/dev/vda", NEWROOT, "ext4", 0, "")
    }

    fn stage_agent(net_disabled: bool) -> Result<(), String> {
        let newroot = Path::new(NEWROOT);
        let run_dir = resolve_in_root(newroot, AGENT_RUN_DIR)?;
        let run_dir_str = run_dir.to_string_lossy().into_owned();
        fs::create_dir_all(&run_dir).map_err(|e| format!("mkdir {}: {}", run_dir_str, e))?;
        mount(
            "tmpfs",
            &run_dir_str,
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            "mode=0755",
        )?;

        let agent_dst = run_dir.join("quicksand-guest-agent");
        fs::copy(AGENT_SRC, &agent_dst).map_err(|e| format!("copy agent: {}", e))?;
        fs::set_permissions(&agent_dst, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        // Stage ourselves as /run/quicksand/modprobe so the kernel can load
        // cifs, 9p, crypto, and NLS modules on demand after switch_root.
        let modprobe_dst = run_dir.join("modprobe");
        fs::copy(INIT_SRC, &modprobe_dst).map_err(|e| format!("copy modprobe: {}", e))?;
        fs::set_permissions(&modprobe_dst, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        // Copy on-demand modules + metadata into tmpfs so initramfs can be freed.
        let mod_dst = run_dir.join("modules");
        if Path::new(MODULES_DIR).is_dir() {
            copy_dir(Path::new(MODULES_DIR), &mod_dst)?;
        }

        // Resolver config for slirp DNS. Only when the image has /etc.
        if let Ok(etc) = resolve_in_root(newroot, "/etc") {
            if etc.is_dir() {
                write_etc_defaults(&etc, net_disabled);
            }
        }
        Ok(())
    }

    fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())?.flatten() {
            let target = dst.join(entry.file_name());
            if entry.path().is_dir() {
                copy_dir(&entry.path(), &target)?;
            } else {
                fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Recursively unlink entries on the initramfs filesystem (`root_dev`) so
    /// the kernel reclaims initramfs memory after switch_root.
    fn clean_initramfs(dir: &Path, root_dev: u64) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.dev() != root_dev {
                continue;
            }
            if meta.is_dir() {
                clean_initramfs(&path, root_dev);
                let _ = fs::remove_dir(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }

    fn switch_root() -> Result<(), String> {
        let newroot = Path::new(NEWROOT);
        let dev_dst = resolve_in_root(newroot, "/dev")?;
        let proc_dst = resolve_in_root(newroot, "/proc")?;
        let sys_dst = resolve_in_root(newroot, "/sys")?;
        let run_dst = resolve_in_root(newroot, "/run")?;
        for dst in [&dev_dst, &proc_dst, &sys_dst, &run_dst] {
            let _ = fs::create_dir_all(dst);
        }
        mount_move("/dev", &dev_dst.to_string_lossy())?;
        mount_move("/proc", &proc_dst.to_string_lossy())?;
        mount_move("/sys", &sys_dst.to_string_lossy())?;

        if let Ok(root_meta) = fs::symlink_metadata("/") {
            clean_initramfs(Path::new("/"), root_meta.dev());
        }

        std::env::set_current_dir(NEWROOT).map_err(|e| format!("chdir: {}", e))?;
        mount(".", "/", "", libc::MS_MOVE, "")?;
        let dot = cstr(".");
        if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
            return Err(format!("chroot: {}", std::io::Error::last_os_error()));
        }
        std::env::set_current_dir("/").map_err(|e| format!("chdir /: {}", e))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Step 8: post-switch_root setup (devpts, shm, modprobe, hostname)
    // -----------------------------------------------------------------------

    fn setup_post_switch_root() {
        if let Err(e) = mount(
            "devpts",
            "/dev/pts",
            "devpts",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            "mode=620,ptmxmode=0666",
        ) {
            log(&format!("warning: {}", e));
        }
        if let Err(e) = mount(
            "tmpfs",
            "/dev/shm",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            "mode=1777",
        ) {
            log(&format!("warning: {}", e));
        }

        if let Err(e) = fs::write("/proc/sys/kernel/modprobe", format!("{}\n", STAGED_MODPROBE)) {
            log(&format!("warning: set modprobe helper: {}", e));
        }

        let hostname = fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string());
        unsafe {
            let _ = libc::sethostname(hostname.as_ptr() as *const libc::c_char, hostname.len());
        }
    }

    /// Spawn an optional image-provided boot hook (`/etc/quicksand/boot`) in
    /// the background so desktop/service images can start daemons without
    /// blocking guest-agent startup. PID 1 reaps any exited children.
    fn spawn_boot_hook() {
        let hook = Path::new(BOOT_HOOK);
        if !is_executable_file(hook) {
            return;
        }
        let mut cmd = Command::new(hook);
        cmd.stdin(std::process::Stdio::null())
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("HOME", root_home());
        let _ = fs::create_dir_all("/var/log");
        match open_boot_log(Path::new("/var/log/quicksand-boot.log"))
            .and_then(|log_file| Ok((log_file.try_clone()?, log_file)))
        {
            Ok((stderr_file, log_file)) => {
                cmd.stdout(std::process::Stdio::from(log_file))
                    .stderr(std::process::Stdio::from(stderr_file));
            }
            Err(e) => {
                log(&format!(
                    "warning: open /var/log/quicksand-boot.log: {} (logging boot hook to console)",
                    e
                ));
            }
        }
        match cmd.spawn() {
            Ok(child) => log(&format!("spawned {} (pid {})", BOOT_HOOK, child.id())),
            Err(e) => log(&format!("warning: spawn {}: {}", BOOT_HOOK, e)),
        }
    }

    fn install_signal_handlers() {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa.sa_mask);
            // Do NOT set SA_RESTART so nanosleep() wakes immediately on signal.
            sa.sa_flags = 0;
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut());

            let mut sa_chld: libc::sigaction = std::mem::zeroed();
            sa_chld.sa_sigaction = handle_sigchld as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut sa_chld.sa_mask);
            sa_chld.sa_flags = libc::SA_NOCLDSTOP;
            libc::sigaction(libc::SIGCHLD, &sa_chld, std::ptr::null_mut());
        }
    }

    fn power_off(agent_pid: Option<libc::pid_t>) -> ! {
        log("shutdown requested; stopping agent and powering off");
        if let Some(pid) = agent_pid {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut status: libc::c_int = 0;
                let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if rc == pid || rc < 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        unsafe {
            libc::sync();
            libc::reboot(libc::RB_POWER_OFF);
        }
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }

    // -----------------------------------------------------------------------
    // Step 9: supervise the agent
    // -----------------------------------------------------------------------

    fn root_home() -> String {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        const MAX_PASSWD_BYTES: u64 = 64 * 1024;
        if let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/etc/passwd")
        {
            if file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                let mut buf = Vec::new();
                if file.take(MAX_PASSWD_BYTES).read_to_end(&mut buf).is_ok() {
                    let passwd = String::from_utf8_lossy(&buf);
                    for line in passwd.lines() {
                        let mut fields = line.split(':');
                        let _name = fields.next();
                        let _pw = fields.next();
                        let uid = fields.next();
                        let _gid = fields.next();
                        let _gecos = fields.next();
                        let home = fields.next();
                        if uid == Some("0") {
                            if let Some(h) = home.filter(|s| !s.is_empty()) {
                                return h.to_string();
                            }
                        }
                    }
                }
            }
        }
        if Path::new("/root").is_dir() {
            "/root".to_string()
        } else {
            "/".to_string()
        }
    }

    fn run_agent_forever() -> ! {
        install_signal_handlers();
        let agent = format!("{}/quicksand-guest-agent", AGENT_RUN_DIR);
        let default_home = root_home();
        loop {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                power_off(None);
            }
            // Refresh virtio-port symlinks in case a port finished naming late.
            link_virtio_ports_once();
            log("starting guest agent");
            let mut child = match Command::new(&agent)
                .env(
                    "PATH",
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                )
                .env("HOME", &default_home)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    log(&format!("spawn agent: {}", e));
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            let agent_pid = child.id() as libc::pid_t;
            // Reap every child (we are PID 1) until the agent itself exits.
            // Use WNOHANG + bounded interruptible nanosleep so a shutdown signal
            // arriving between checking SHUTDOWN_REQUESTED and sleeping cannot
            // leave PID 1 blocked indefinitely in waitpid().
            loop {
                if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                    power_off(Some(agent_pid));
                }
                let mut status: libc::c_int = 0;
                let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
                if pid == agent_pid {
                    log(&format!("agent exited with status {}; restarting", status));
                    break;
                }
                if pid > 0 {
                    // Reaped another child; drain any remaining exited children.
                    continue;
                }
                if pid < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                    if err == libc::ECHILD {
                        break;
                    }
                }
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 100_000_000,
                };
                unsafe {
                    libc::nanosleep(&ts, std::ptr::null_mut());
                }
            }
            let _ = child.wait();
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn wait_for_virtio_disk_by_serial(expected_serial: &str, timeout: Duration) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(entries) = fs::read_dir("/sys/block") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if !name_str.starts_with("vd") {
                        continue;
                    }
                    let serial_path = entry.path().join("serial");
                    if let Ok(serial) = fs::read_to_string(&serial_path) {
                        if serial.trim() == expected_serial {
                            let dev = format!("/dev/{}", name_str);
                            if Path::new(&dev).exists() {
                                return Ok(dev);
                            }
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err(format!(
            "virtio disk with serial '{}' did not appear within {:?}",
            expected_serial, timeout
        ))
    }

    /// One-shot ext4 rootfs builder mode (`quicksand.mkfs=1`).
    ///
    /// Identifies the target root disk (`serial=qs-root`) and read-only tar
    /// disk (`serial=qs-tar`) via `/sys/block/vd*/serial` so QEMU MMIO/PCI
    /// probe order never matters, formats the target disk with `/sbin/mke2fs`,
    /// mounts it on `/newroot`, streams the tar archive into `/newroot`,
    /// cleanly unmounts, prints `QUICKSAND_MKFS_OK`, and powers off.
    fn run_mkfs_mode(cmdline: &str) -> ! {
        let result = (|| -> Result<u64, String> {
            let root_dev = wait_for_virtio_disk_by_serial("qs-root", Duration::from_secs(10))?;
            let tar_dev_path = wait_for_virtio_disk_by_serial("qs-tar", Duration::from_secs(10))?;

            let mut cmd = Command::new("/sbin/mke2fs");
            cmd.args([
                "-t",
                "ext4",
                "-F",
                "-m",
                "1",
                "-E",
                "lazy_itable_init=0,lazy_journal_init=0",
            ]);
            if let Some(inodes) = cmdline_param(cmdline, "quicksand.inodes=") {
                if !inodes.is_empty() && inodes.chars().all(|c| c.is_ascii_digit()) {
                    cmd.args(["-N", inodes]);
                }
            }
            cmd.arg(&root_dev);

            let output = cmd
                .output()
                .map_err(|e| format!("failed to run /sbin/mke2fs: {}", e))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                let stdout = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" | ");
                return Err(format!(
                    "mke2fs {} exited with {}: stderr=[{}] stdout=[{}]",
                    root_dev, output.status, stderr, stdout
                ));
            }

            mount(&root_dev, NEWROOT, "ext4", 0, "")?;

            let extract_res = (|| -> Result<u64, String> {
                let tar_dev = fs::File::open(&tar_dev_path)
                    .map_err(|e| format!("open {}: {}", tar_dev_path, e))?;
                let mut reader = BufReader::with_capacity(256 * 1024, tar_dev);
                if let Some(limit_str) = cmdline_param(cmdline, "quicksand.tar_bytes=") {
                    let limit: u64 = limit_str
                        .parse()
                        .map_err(|_| format!("invalid quicksand.tar_bytes='{}'", limit_str))?;
                    let mut bounded = reader.take(limit);
                    tar_extract::extract_tar_to_root(&mut bounded, Path::new(NEWROOT))
                } else {
                    tar_extract::extract_tar_to_root(&mut reader, Path::new(NEWROOT))
                }
            })();

            unsafe {
                libc::sync();
            }
            let target = cstr(NEWROOT);
            let umount_rc = unsafe { libc::umount2(target.as_ptr(), 0) };
            unsafe {
                libc::sync();
            }
            if umount_rc != 0 {
                let err = format!("umount {}: {}", NEWROOT, std::io::Error::last_os_error());
                return match extract_res {
                    Err(e) => Err(format!("{} (and {})", e, err)),
                    Ok(_) => Err(err),
                };
            }
            extract_res
        })();

        match result {
            Ok(count) => {
                let _ = writeln!(std::io::stdout(), "QUICKSAND_MKFS_OK entries={}", count);
                let _ = std::io::stdout().flush();
            }
            Err(e) => {
                let _ = writeln!(std::io::stdout(), "QUICKSAND_MKFS_ERR: {}", e);
                let _ = std::io::stdout().flush();
            }
        }
        power_off(None);
    }

    pub fn main() {
        let argv0 = std::env::args().next().unwrap_or_default();
        if Path::new(&argv0).file_name().and_then(|n| n.to_str()) == Some("modprobe") {
            std::process::exit(modprobe_main());
        }

        let t0 = Instant::now();
        mount_pseudo_fs();
        log("quicksand-init starting");

        load_boot_modules();
        let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        if cmdline_has_token(&cmdline, "quicksand.mkfs=1") {
            run_mkfs_mode(&cmdline);
        }
        let net_disabled = network_disabled();
        let port_timeout = if net_disabled {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(2)
        };
        // Quicksand always attaches quicksand.agent.0, so wait for it to
        // register and receive its VIRTIO_CONSOLE_PORT_NAME in all modes.
        link_virtio_ports(port_timeout, true);

        bring_up_loopback();
        if net_disabled {
            log("network disabled (quicksand.net=none); skipping eth0");
        } else {
            match configure_network("eth0") {
                Ok(()) => log(&format!("eth0 configured {}/24 via {}", GUEST_IP, GUEST_GW)),
                Err(e) => log(&format!("network setup failed: {}", e)),
            }
        }

        if let Err(e) = mount_root() {
            log(&format!("FATAL: {}", e));
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        // Re-scan in case a virtio-serial port appeared while mounting root.
        // If ports exist without names yet (or serial is the only transport),
        // wait briefly for QEMU's async VIRTIO_CONSOLE_PORT_NAME delivery.
        let (total, linked) = link_virtio_ports_once();
        if net_disabled || (!Path::new(AGENT_VIRTIO_PORT).exists() && total > linked) {
            link_virtio_ports(Duration::from_secs(2), net_disabled);
        }
        if let Err(e) = stage_agent(net_disabled) {
            log(&format!("FATAL: {}", e));
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        if let Err(e) = switch_root() {
            log(&format!("FATAL: {}", e));
            loop {
                thread::sleep(Duration::from_secs(3600));
            }
        }
        setup_post_switch_root();
        // Install before spawn_boot_hook() so SIGTERM/SIGINT arriving during hook
        // startup is captured immediately (children are reaped in run_agent_forever()).
        // run_agent_forever() also calls install_signal_handlers() (idempotent).
        install_signal_handlers();
        spawn_boot_hook();
        log(&format!("switched root in {:?}", t0.elapsed()));
        run_agent_forever();
    }
}

#[cfg(target_os = "linux")]
fn main() {
    imp::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    #[cfg(unix)]
    let _ = (
        create_dev_stdio_symlinks,
        is_executable_file,
        open_boot_log,
        tar_extract::extract_tar_to_root::<std::io::Empty>,
    );
    let _ = (
        BOOT_HOOK,
        write_etc_defaults,
        normalize_mod_name,
        glob_match,
        cmdline_has_token,
        cmdline_param,
        parse_modprobe_args::<Vec<String>>,
        resolve_module_targets,
    );
    eprintln!("quicksand-init only runs as PID 1 inside a Linux guest");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn glob_matches_kernel_aliases() {
        assert!(glob_match("virtio:d00000009v*", "virtio:d00000009v00001AF4"));
        assert!(!glob_match("virtio:d00000009v*", "virtio:d00000001v00001AF4"));
        assert!(glob_match("fs-cifs", "fs-cifs"));
        assert!(glob_match("crypto-*", "crypto-cmac"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "abbc"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn cmdline_token_matching_is_word_bounded() {
        assert!(cmdline_has_token("root=/dev/vda quicksand.net=none quiet", "quicksand.net=none"));
        assert!(!cmdline_has_token("root=/dev/vda quicksand.net=none2", "quicksand.net=none"));
        assert!(!cmdline_has_token("root=/dev/vda quiet", "quicksand.net=none"));
    }

    #[test]
    fn modprobe_arg_parsing_skips_flags() {
        let args = vec![
            "-q".into(),
            "-b".into(),
            "--".into(),
            "fs-cifs".into(),
            "nls_utf8".into(),
        ];
        assert_eq!(parse_modprobe_args(args), vec!["fs-cifs", "nls_utf8"]);
    }

    #[test]
    fn resolves_direct_name_and_alias() {
        let mut by_name = HashMap::new();
        by_name.insert("cifs".into(), "kernel/fs/smb/client/cifs.ko".into());
        by_name.insert("9pnet_virtio".into(), "kernel/net/9p/9pnet_virtio.ko".into());
        let aliases = vec![
            ("fs-cifs".into(), "cifs".into()),
            ("9p-virtio".into(), "9pnet_virtio".into()),
            ("virtio:d00000009v*".into(), "9pnet_virtio".into()),
        ];

        assert_eq!(
            resolve_module_targets("fs-cifs", &by_name, &aliases),
            vec!["kernel/fs/smb/client/cifs.ko"]
        );
        assert_eq!(
            resolve_module_targets("9pnet-virtio", &by_name, &aliases),
            vec!["kernel/net/9p/9pnet_virtio.ko"]
        );
        assert_eq!(
            resolve_module_targets("virtio:d00000009v00001AF4", &by_name, &aliases),
            vec!["kernel/net/9p/9pnet_virtio.ko"]
        );
        assert!(resolve_module_targets("crypto-cmac(aes)", &by_name, &aliases).is_empty());
    }

    #[test]
    fn write_etc_defaults_populates_empty_hosts_and_replaces_dangling_resolv() {
        let dir = std::env::temp_dir().join(format!(
            "quicksand-init-etc-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Simulate docker export: 0-byte /etc/hosts + dangling /etc/resolv.conf symlink
        std::fs::write(dir.join("hosts"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            "../run/systemd/resolve/stub-resolv.conf",
            dir.join("resolv.conf"),
        )
        .unwrap();

        write_etc_defaults(&dir, false);

        assert_eq!(
            std::fs::read_to_string(dir.join("resolv.conf")).unwrap(),
            format!("nameserver {}\n", GUEST_DNS)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("hosts")).unwrap(),
            format!("127.0.0.1\tlocalhost {}\n", DEFAULT_HOSTNAME)
        );

        // Non-empty /etc/hosts is preserved; net_disabled leaves resolv.conf untouched.
        std::fs::write(dir.join("hosts"), "127.0.0.1 custom\n").unwrap();
        std::fs::remove_file(dir.join("resolv.conf")).unwrap();
        write_etc_defaults(&dir, true);
        assert_eq!(
            std::fs::read_to_string(dir.join("hosts")).unwrap(),
            "127.0.0.1 custom\n"
        );
        assert!(!dir.join("resolv.conf").exists());

        // Custom /etc/hostname is mirrored into /etc/hosts when /etc/hosts is empty.
        std::fs::write(dir.join("hostname"), "my-custom-box\n").unwrap();
        std::fs::write(dir.join("hosts"), "").unwrap();
        write_etc_defaults(&dir, true);
        assert_eq!(
            std::fs::read_to_string(dir.join("hosts")).unwrap(),
            "127.0.0.1\tlocalhost my-custom-box\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn is_executable_file_checks_mode_and_file_type() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "quicksand-init-boot-hook-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let hook = dir.join("boot");
        assert!(!is_executable_file(&hook));
        assert!(!is_executable_file(&dir));

        std::fs::write(&hook, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable_file(&hook));

        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable_file(&hook));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_boot_log_rejects_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "quicksand-init-boot-log-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fifo = dir.join("quicksand-boot.log");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
        assert!(open_boot_log(&fifo).is_err());

        let regular = dir.join("regular.log");
        std::fs::write(&regular, "stale boot output\n").unwrap();
        assert!(open_boot_log(&regular).is_ok());
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn create_dev_stdio_symlinks_populates_standard_links() {
        let dir = std::env::temp_dir().join(format!(
            "quicksand-init-dev-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        create_dev_stdio_symlinks(&dir);

        assert_eq!(
            std::fs::read_link(dir.join("fd")).unwrap(),
            std::path::PathBuf::from("/proc/self/fd")
        );
        assert_eq!(
            std::fs::read_link(dir.join("stdin")).unwrap(),
            std::path::PathBuf::from("/proc/self/fd/0")
        );
        assert_eq!(
            std::fs::read_link(dir.join("stdout")).unwrap(),
            std::path::PathBuf::from("/proc/self/fd/1")
        );
        assert_eq!(
            std::fs::read_link(dir.join("stderr")).unwrap(),
            std::path::PathBuf::from("/proc/self/fd/2")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_in_root_keeps_absolute_and_escaping_symlinks_inside_guest_root() {
        let root = std::env::temp_dir().join(format!(
            "quicksand-init-resolve-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("var/run")).unwrap();
        // Absolute symlink /run -> /var/run must resolve inside root, not host /var/run.
        std::os::unix::fs::symlink("/var/run", root.join("run")).unwrap();
        let resolved = resolve_in_root(&root, "/run/quicksand").unwrap();
        assert_eq!(resolved, root.join("var/run/quicksand"));

        // Relative symlink with excessive .. must stay clamped inside root.
        std::os::unix::fs::symlink("../../../../etc", root.join("escape")).unwrap();
        let clamped = resolve_in_root(&root, "/escape/hosts").unwrap();
        assert_eq!(clamped, root.join("etc/hosts"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cmdline_param_extracts_key_values() {
        let cmdline = "console=ttyAMA0 quicksand.mkfs=1 quicksand.tar_bytes=4096 quicksand.inodes=65536";
        assert_eq!(cmdline_param(cmdline, "quicksand.tar_bytes="), Some("4096"));
        assert_eq!(cmdline_param(cmdline, "quicksand.inodes="), Some("65536"));
        assert_eq!(cmdline_param(cmdline, "quicksand.missing="), None);
    }

    #[cfg(unix)]
    fn make_tar_header(name: &str, typeflag: u8, mode: u32, size: usize, linkname: &str) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        h[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        let mode_s = format!("{:07o}\0", mode);
        h[100..108].copy_from_slice(mode_s.as_bytes());
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", size);
        h[124..136].copy_from_slice(size_s.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[148..156].copy_from_slice(b"        ");
        h[156] = typeflag;
        let lb = linkname.as_bytes();
        h[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let sum_s = format!("{:06o}\0 ", sum);
        h[148..156].copy_from_slice(sum_s.as_bytes());
        h
    }

    #[cfg(unix)]
    fn push_tar_entry(
        buf: &mut Vec<u8>,
        name: &str,
        typeflag: u8,
        mode: u32,
        data: &[u8],
        linkname: &str,
    ) {
        buf.extend_from_slice(&make_tar_header(name, typeflag, mode, data.len(), linkname));
        buf.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            buf.resize(buf.len() + (512 - rem), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn tar_extract_handles_files_readonly_dirs_pax_usrmerge_and_hardlinks() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "quicksand-init-tar-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let mut archive = Vec::new();
        // Read-only directory (0555) with a child inside it (verifies deferred chmod).
        push_tar_entry(&mut archive, "rodir/", b'5', 0o555, b"", "");
        push_tar_entry(&mut archive, "rodir/hello.txt", b'0', 0o644, b"hello world", "");
        // Hardlink to hello.txt.
        push_tar_entry(&mut archive, "rodir/alias.txt", b'1', 0o644, b"", "rodir/hello.txt");
        // Usrmerge layout: usr/bin dir + /bin -> usr/bin symlink, then file under bin/.
        push_tar_entry(&mut archive, "usr/bin/", b'5', 0o755, b"", "");
        push_tar_entry(&mut archive, "bin", b'2', 0o777, b"", "usr/bin");
        push_tar_entry(&mut archive, "bin/", b'5', 0o755, b"", "");
        push_tar_entry(&mut archive, "bin/tool", b'0', 0o755, b"#!/bin/sh\n", "");
        // PAX long path (> 100 chars).
        let long_path = format!("deep/{}/file.txt", "a".repeat(110));
        let pax_rec = format!("{} path={}\n", long_path.len() + 10, long_path);
        // Compute exact PAX record length including decimal digits of length itself.
        let mut pax_len = format!(" path={}\n", long_path).len() + 3;
        while format!("{pax_len} path={long_path}\n").len() != pax_len {
            pax_len = format!("{pax_len} path={long_path}\n").len();
        }
        let pax_payload = format!("{pax_len} path={long_path}\n");
        let _ = pax_rec;
        push_tar_entry(&mut archive, "PaxHeaders/x", b'x', 0o644, pax_payload.as_bytes(), "");
        push_tar_entry(&mut archive, "truncated", b'0', 0o644, b"long-ok", "");
        // Two zero blocks for EOF.
        archive.resize(archive.len() + 1024, 0);

        let mut cursor = std::io::Cursor::new(archive);
        let extracted = tar_extract::extract_tar_to_root(&mut cursor, &root).unwrap();
        assert!(extracted >= 6);

        assert_eq!(
            std::fs::read_to_string(root.join("rodir/hello.txt")).unwrap(),
            "hello world"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("rodir/alias.txt")).unwrap(),
            "hello world"
        );
        assert_eq!(
            std::fs::symlink_metadata(root.join("rodir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        // Usrmerge symlink preserved and file landed inside usr/bin/tool.
        assert!(std::fs::symlink_metadata(root.join("bin"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(root.join("usr/bin/tool")).unwrap(),
            "#!/bin/sh\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(&long_path)).unwrap(),
            "long-ok"
        );

        // Restore write permission before cleanup.
        let _ = std::fs::set_permissions(root.join("rodir"), std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn tar_extract_rejects_parent_traversal() {
        let root = std::env::temp_dir().join(format!(
            "quicksand-init-tar-escape-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let mut archive = Vec::new();
        push_tar_entry(&mut archive, "../escape.txt", b'0', 0o644, b"bad", "");
        archive.resize(archive.len() + 1024, 0);

        let mut cursor = std::io::Cursor::new(archive);
        let err = tar_extract::extract_tar_to_root(&mut cursor, &root).unwrap_err();
        assert!(err.contains("escapes root"), "unexpected error: {}", err);

        let _ = std::fs::remove_dir_all(&root);
    }
}
