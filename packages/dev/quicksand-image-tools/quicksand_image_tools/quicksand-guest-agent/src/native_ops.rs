//! Guest operations the agent performs with syscalls instead of shelling out.
//!
//! Pristine images (booted with quicksand-kernel) carry no `sudo`, `mount`,
//! `resize2fs`, or `fstrim` binaries, and may have no shell at all. The host
//! therefore asks the agent to mount shares, grow the root filesystem, and
//! flush disks directly. Packaged images get the same endpoints; the host
//! falls back to shell commands only when the agent does not advertise them.
//!
//! Everything here is Linux-only. On other targets (the host-side unit test
//! build) the operations report themselves unsupported.

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct MountRequest {
    pub source: String,
    pub target: String,
    pub fstype: String,
    #[serde(default)]
    pub options: String,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct UnmountRequest {
    pub target: String,
    /// Detach lazily (MNT_DETACH) when the mount is busy.
    #[serde(default)]
    pub lazy: bool,
}

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct ResizeRequest {
    #[serde(default = "default_root")]
    pub mountpoint: String,
    #[serde(default = "default_root_device")]
    pub device: String,
}

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct FstrimRequest {
    #[serde(default = "default_root")]
    pub mountpoint: String,
}

fn default_root() -> String {
    "/".into()
}

fn default_root_device() -> String {
    "/dev/vda".into()
}

/// Parse a JSON params object into a request type with a readable error.
pub fn parse<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, String> {
    serde_json::from_value(params).map_err(|e| format!("Invalid request: {e}"))
}

/// Decode octal escape sequences used by `/proc/mounts` (e.g. `\040` -> `' '`).
fn unescape_proc_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'7').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_mount_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// Return true if the topmost mount at *target* in `/proc/mounts` already
/// matches *req*'s source, fstype, and readonly mode. Used to make mount
/// retries idempotent instead of stacking duplicate mounts on top of each other.
pub(crate) fn is_already_mounted_in_proc_mounts(
    proc_mounts: &str,
    req: &MountRequest,
    resolved_target: &str,
) -> bool {
    let target_norm = normalize_mount_path(resolved_target);
    let source_norm = if req.fstype == "cifs" {
        req.source.trim_end_matches('/')
    } else {
        req.source.as_str()
    };

    let mut top_match: Option<bool> = None;
    for line in proc_mounts.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (Some(src), Some(dst), Some(fs), Some(opts)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let dst_unescaped = unescape_proc_mount_field(dst);
        if normalize_mount_path(&dst_unescaped) != target_norm {
            continue;
        }
        let src_unescaped = unescape_proc_mount_field(src);
        let entry_src = if fs == "cifs" {
            src_unescaped.trim_end_matches('/')
        } else {
            src_unescaped.as_str()
        };
        let entry_ro = opts.split(',').any(|o| o == "ro");
        top_match = Some(fs == req.fstype && entry_src == source_norm && entry_ro == req.readonly);
    }
    top_match == Some(true)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    // <linux/fs.h>: BLKGETSIZE64 = _IOR(0x12, 114, size_t)
    const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;
    // <linux/fs.h>: FITRIM = _IOWR('X', 121, struct fstrim_range)
    const FITRIM: libc::c_ulong = 0xC018_5879;
    // <linux/ext4.h>: EXT4_IOC_RESIZE_FS = _IOW('f', 16, __u64)
    const EXT4_IOC_RESIZE_FS: libc::c_ulong = 0x4008_6610;

    #[repr(C)]
    struct FstrimRange {
        start: u64,
        len: u64,
        minlen: u64,
    }

    fn cstr(s: &str) -> Result<CString, String> {
        CString::new(s).map_err(|_| format!("Invalid string (contains NUL): {s:?}"))
    }

    fn errno_err(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }

    pub fn mount(req: &MountRequest) -> Result<Value, String> {
        std::fs::create_dir_all(&req.target)
            .map_err(|e| format!("mkdir {}: {e}", req.target))?;
        let resolved_target = std::fs::canonicalize(&req.target)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| req.target.clone());
        if let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") {
            if is_already_mounted_in_proc_mounts(&proc_mounts, req, &resolved_target) {
                return Ok(json!({
                    "mounted": true,
                    "target": req.target,
                    "already_mounted": true
                }));
            }
        }
        let source = cstr(&req.source)?;
        let target = cstr(&req.target)?;
        let fstype = cstr(&req.fstype)?;
        let options = cstr(&req.options)?;
        let flags: libc::c_ulong = if req.readonly { libc::MS_RDONLY } else { 0 };
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                options.as_ptr() as *const libc::c_void,
            )
        };
        if rc != 0 {
            return Err(errno_err(&format!(
                "mount -t {} {} {}",
                req.fstype, req.source, req.target
            )));
        }
        Ok(json!({"mounted": true, "target": req.target}))
    }

    pub fn unmount(req: &UnmountRequest) -> Result<Value, String> {
        let target = cstr(&req.target)?;
        let flags = if req.lazy { libc::MNT_DETACH } else { 0 };
        let rc = unsafe { libc::umount2(target.as_ptr(), flags) };
        if rc != 0 {
            return Err(errno_err(&format!("umount {}", req.target)));
        }
        Ok(json!({"unmounted": true, "target": req.target}))
    }

    /// Grow an ext4 filesystem to fill its (already resized) block device.
    pub fn resize_fs(req: &ResizeRequest) -> Result<Value, String> {
        let device = std::fs::File::open(&req.device)
            .map_err(|e| format!("open {}: {e}", req.device))?;
        let mut dev_bytes: u64 = 0;
        if unsafe { libc::ioctl(device.as_raw_fd(), BLKGETSIZE64 as _, &mut dev_bytes) } != 0 {
            return Err(errno_err("BLKGETSIZE64"));
        }

        let mountpoint = cstr(&req.mountpoint)?;
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(mountpoint.as_ptr(), &mut st) } != 0 {
            return Err(errno_err(&format!("statfs {}", req.mountpoint)));
        }
        let block_size = st.f_bsize as u64;
        let current_blocks = st.f_blocks as u64;
        if block_size == 0 {
            return Err("statfs reported a zero block size".into());
        }
        let new_blocks = dev_bytes / block_size;
        if new_blocks <= current_blocks {
            return Ok(json!({
                "resized": false,
                "blocks": current_blocks,
                "block_size": block_size,
                "reason": "filesystem already fills the device"
            }));
        }

        let dir = std::fs::File::open(&req.mountpoint)
            .map_err(|e| format!("open {}: {e}", req.mountpoint))?;
        let blocks: u64 = new_blocks;
        if unsafe { libc::ioctl(dir.as_raw_fd(), EXT4_IOC_RESIZE_FS as _, &blocks) } != 0 {
            return Err(errno_err("EXT4_IOC_RESIZE_FS"));
        }
        Ok(json!({
            "resized": true,
            "blocks": new_blocks,
            "block_size": block_size,
            "previous_blocks": current_blocks
        }))
    }

    pub fn sync() -> Value {
        unsafe { libc::sync() };
        json!({"synced": true})
    }

    pub fn fstrim(req: &FstrimRequest) -> Result<Value, String> {
        let dir = std::fs::File::open(&req.mountpoint)
            .map_err(|e| format!("open {}: {e}", req.mountpoint))?;
        let mut range = FstrimRange {
            start: 0,
            len: u64::MAX,
            minlen: 0,
        };
        if unsafe { libc::ioctl(dir.as_raw_fd(), FITRIM as _, &mut range) } != 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOTTY)) {
                return Ok(json!({"trimmed": false, "bytes": 0, "unsupported": true}));
            }
            return Err(format!("FITRIM: {err}"));
        }
        Ok(json!({"trimmed": true, "bytes": range.len}))
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    const UNSUPPORTED: &str = "native guest operations are only available on Linux guests";

    pub fn mount(_req: &MountRequest) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }

    pub fn unmount(_req: &UnmountRequest) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }

    pub fn resize_fs(_req: &ResizeRequest) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }

    pub fn sync() -> Value {
        json!({"synced": true})
    }

    pub fn fstrim(_req: &FstrimRequest) -> Result<Value, String> {
        Err(UNSUPPORTED.into())
    }
}

pub use imp::{fstrim, mount, resize_fs, sync, unmount};

#[cfg(test)]
mod tests {
    use super::*;

    fn req(source: &str, target: &str, fstype: &str, readonly: bool) -> MountRequest {
        MountRequest {
            source: source.into(),
            target: target.into(),
            fstype: fstype.into(),
            options: String::new(),
            readonly,
        }
    }

    #[test]
    fn proc_mounts_detects_matching_cifs_and_9p_mounts() {
        let mounts = "\
/dev/vda / ext4 rw,relatime 0 0
//10.0.2.100/share0 /mnt/work cifs rw,relatime,vers=3.0 0 0
pb9p0 /mnt/my\\040data 9p ro,trans=virtio 0 0
";
        assert!(is_already_mounted_in_proc_mounts(
            mounts,
            &req("//10.0.2.100/share0", "/mnt/work", "cifs", false),
            "/mnt/work",
        ));
        // Trailing slash difference on target/source still matches.
        assert!(is_already_mounted_in_proc_mounts(
            mounts,
            &req("//10.0.2.100/share0/", "/mnt/work/", "cifs", false),
            "/mnt/work/",
        ));
        // Escaped space in mountpoint matches.
        assert!(is_already_mounted_in_proc_mounts(
            mounts,
            &req("pb9p0", "/mnt/my data", "9p", true),
            "/mnt/my data",
        ));
        // Readonly mismatch does not match.
        assert!(!is_already_mounted_in_proc_mounts(
            mounts,
            &req("//10.0.2.100/share0", "/mnt/work", "cifs", true),
            "/mnt/work",
        ));
        // Different share does not match.
        assert!(!is_already_mounted_in_proc_mounts(
            mounts,
            &req("//10.0.2.100/other", "/mnt/work", "cifs", false),
            "/mnt/work",
        ));
    }
}
