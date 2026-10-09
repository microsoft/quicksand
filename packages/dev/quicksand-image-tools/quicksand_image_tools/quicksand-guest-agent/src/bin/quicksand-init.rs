//! quicksand-init: PID 1 for guests booted from the quicksand-kernel initramfs.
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
//!   2. load kernel modules listed in /modules/modules.load (virtio, ext4, 9p, cifs)
//!   3. create /dev/virtio-ports/<name> symlinks (normally udev's job)
//!   4. configure eth0 for QEMU user networking (10.0.2.15/24 via 10.0.2.2)
//!   5. mount /dev/vda on /newroot
//!   6. stage the agent on a tmpfs at /newroot/run/quicksand
//!   7. move /dev, /proc, /sys into the new root and switch root
//!   8. spawn the agent, reap zombies, restart it if it exits

// The init is Linux-only. On other targets (host-side `cargo test` builds)
// it compiles to a stub so the crate's test suite still builds.
#[cfg(target_os = "linux")]
mod imp {

use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const AGENT_SRC: &str = "/quicksand-guest-agent";
const AGENT_RUN_DIR: &str = "/run/quicksand";
const MODULES_DIR: &str = "/modules";
const NEWROOT: &str = "/newroot";

const GUEST_IP: &str = "10.0.2.15";
const GUEST_MASK: &str = "255.255.255.0";
const GUEST_GW: &str = "10.0.2.2";
const GUEST_DNS: &str = "10.0.2.3";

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

fn mount(src: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> Result<(), String> {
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

// ---------------------------------------------------------------------------
// Step 1: pseudo filesystems
// ---------------------------------------------------------------------------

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
    let _ = mount("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "mode=0755");
}

// ---------------------------------------------------------------------------
// Step 2: kernel modules
// ---------------------------------------------------------------------------

fn load_modules() {
    let list = match fs::read_to_string(format!("{}/modules.load", MODULES_DIR)) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("no module list ({}), assuming built-in drivers", e));
            return;
        }
    };
    let start = Instant::now();
    let mut loaded = 0;
    for rel in list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let path = format!("{}/{}", MODULES_DIR, rel);
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                log(&format!("module {}: open failed: {}", rel, e));
                continue;
            }
        };
        let params = cstr("");
        let rc = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), params.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                log(&format!("module {}: {}", rel, err));
            }
        } else {
            loaded += 1;
        }
    }
    log(&format!("loaded {} modules in {:?}", loaded, start.elapsed()));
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

// ---------------------------------------------------------------------------
// Step 3: device symlinks udev would normally create
// ---------------------------------------------------------------------------

fn link_virtio_ports() {
    let Ok(entries) = fs::read_dir("/sys/class/virtio-ports") else {
        return;
    };
    let _ = fs::create_dir_all("/dev/virtio-ports");
    for entry in entries.flatten() {
        let port = entry.file_name().to_string_lossy().to_string();
        let name_path = entry.path().join("name");
        if let Ok(name) = fs::read_to_string(&name_path) {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let link = format!("/dev/virtio-ports/{}", name);
            let _ = fs::remove_file(&link);
            match std::os::unix::fs::symlink(format!("../{}", port), &link) {
                Ok(()) => log(&format!("linked {} -> /dev/{}", link, port)),
                Err(e) => log(&format!("symlink {}: {}", link, e)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Step 4: networking via the classic ioctl interface (no netlink library)
// ---------------------------------------------------------------------------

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

    unsafe {
        let mut req = ifreq_for(iface);
        req.ifr_ifru.ifru_addr = sockaddr_in(GUEST_IP);
        check(libc::ioctl(sock, libc::SIOCSIFADDR as _, &req), "SIOCSIFADDR")?;

        let mut req = ifreq_for(iface);
        req.ifr_ifru.ifru_netmask = sockaddr_in(GUEST_MASK);
        check(libc::ioctl(sock, libc::SIOCSIFNETMASK as _, &req), "SIOCSIFNETMASK")?;

        let mut req = ifreq_for(iface);
        check(libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut req), "SIOCGIFFLAGS")?;
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        check(libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &req), "SIOCSIFFLAGS")?;

        // Default route via the slirp gateway.
        let mut rt: libc::rtentry = std::mem::zeroed();
        rt.rt_dst = sockaddr_in("0.0.0.0");
        rt.rt_genmask = sockaddr_in("0.0.0.0");
        rt.rt_gateway = sockaddr_in(GUEST_GW);
        rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
        check(libc::ioctl(sock, libc::SIOCADDRT as _, &rt), "SIOCADDRT")?;

        // Loopback up too; many programs expect it.
        let mut lo = ifreq_for("lo");
        if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut lo) == 0 {
            lo.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            let _ = libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &lo);
        }
        libc::close(sock);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Steps 5 to 7: root filesystem and switch_root
// ---------------------------------------------------------------------------

fn mount_root() -> Result<(), String> {
    if !wait_for("/dev/vda", Duration::from_secs(10)) {
        return Err("/dev/vda did not appear".into());
    }
    mount("/dev/vda", NEWROOT, "ext4", 0, "")
}

fn stage_agent() -> Result<(), String> {
    let run_dir = format!("{}{}", NEWROOT, AGENT_RUN_DIR);
    fs::create_dir_all(&run_dir).map_err(|e| format!("mkdir {}: {}", run_dir, e))?;
    mount("tmpfs", &run_dir, "tmpfs", libc::MS_NOSUID | libc::MS_NODEV, "mode=0755")?;
    let dst = format!("{}/quicksand-guest-agent", run_dir);
    fs::copy(AGENT_SRC, &dst).map_err(|e| format!("copy agent: {}", e))?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

    // Make the module tree available after switch_root (for on-demand loads).
    let mod_dst = format!("{}/modules", run_dir);
    copy_dir(Path::new(MODULES_DIR), Path::new(&mod_dst))?;

    // Resolver config for the slirp DNS. Only when the image has /etc.
    let etc = format!("{}/etc", NEWROOT);
    if Path::new(&etc).is_dir() {
        let _ = fs::write(format!("{}/resolv.conf", etc), format!("nameserver {}\n", GUEST_DNS));
        if !Path::new(&format!("{}/hosts", etc)).exists() {
            let _ = fs::write(format!("{}/hosts", etc), "127.0.0.1\tlocalhost\n");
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

fn switch_root() -> Result<(), String> {
    for sub in ["dev", "proc", "sys", "run"] {
        let _ = fs::create_dir_all(format!("{}/{}", NEWROOT, sub));
    }
    mount_move("/dev", &format!("{}/dev", NEWROOT))?;
    mount_move("/proc", &format!("{}/proc", NEWROOT))?;
    mount_move("/sys", &format!("{}/sys", NEWROOT))?;

    std::env::set_current_dir(NEWROOT).map_err(|e| format!("chdir: {}", e))?;
    mount(".", "/", "", libc::MS_MOVE, "")?;
    let dot = cstr(".");
    if unsafe { libc::chroot(dot.as_ptr()) } != 0 {
        return Err(format!("chroot: {}", std::io::Error::last_os_error()));
    }
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {}", e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 8: supervise the agent
// ---------------------------------------------------------------------------

fn run_agent_forever() -> ! {
    let agent = format!("{}/quicksand-guest-agent", AGENT_RUN_DIR);
    loop {
        log("starting guest agent");
        let mut child = match Command::new(&agent)
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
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
        loop {
            let mut status: libc::c_int = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
            if pid == agent_pid {
                log(&format!("agent exited with status {}; restarting", status));
                break;
            }
            if pid < 0 {
                thread::sleep(Duration::from_millis(100));
            }
        }
        let _ = child.wait();
        thread::sleep(Duration::from_millis(200));
    }
}

pub fn main() {
    let t0 = Instant::now();
    mount_pseudo_fs();
    log("quicksand-init starting");

    load_modules();
    link_virtio_ports();

    match configure_network("eth0") {
        Ok(()) => log(&format!("eth0 configured {}/24 via {}", GUEST_IP, GUEST_GW)),
        Err(e) => log(&format!("network setup failed: {}", e)),
    }

    if let Err(e) = mount_root() {
        log(&format!("FATAL: {}", e));
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }
    if let Err(e) = stage_agent() {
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
    eprintln!("quicksand-init only runs as PID 1 inside a Linux guest");
    std::process::exit(1);
}
