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
