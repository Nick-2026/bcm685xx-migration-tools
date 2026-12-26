// SPDX-License-Identifier: GPL-2.0-or-later

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::hash::{self, Sha256};
use crate::uenv::{self, UEnv};

pub const UBI_DEV_INDEX: u32 = 0;
pub const UBI_DEV_PATH: &str = "/dev/ubi0";
pub const UBI_SYSFS_DIR: &str = "/sys/class/ubi/ubi0";

pub const MIN_CUSTOM_VOL_ID: i32 = 20;
pub const MIN_STAGING_VOL_ID: i32 = 25;
pub const MAX_VOL_ID: i32 = 127;

pub const VOL_ID_TEWA_UBOOT: i32 = 20;
pub const VOL_ID_TEWA_MODE: i32 = 21;
pub const VOL_ID_TEWA_ENV: i32 = 22;
pub const VOL_ID_TEWA_ENV_R: i32 = 23;

pub const VOL_NAME_TEWA_UBOOT: &str = "tewa_uboot";
pub const VOL_NAME_TEWA_UBOOT_NEW: &str = "tewa_uboot.new";
pub const VOL_NAME_TEWA_UBOOT_OLD: &str = "tewa_uboot.old";
pub const VOL_NAME_TEWA_MODE: &str = "tewa_mode";
pub const VOL_NAME_TEWA_ENV: &str = "tewa_env";
pub const VOL_NAME_TEWA_ENV_R: &str = "tewa_env_r";

pub const STOCK_BACKUP_VOL_NAMES: &[&str] = &["bob", "data", "rootfs2", "frwk2"];
pub const RESERVED_STOCK_VOL_NAMES: &[&str] = &[
    "apps",
    "metadata1",
    "metadata2",
    "bootfs1",
    "rootfs1",
    "bootfs2",
    "rootfs2",
    "data",
    "bob",
    "frwk1",
    "frwk2",
];

const UBI_MAX_VOLUME_NAME: usize = 127;
const UBI_MAX_RNVOL: usize = 32;
const UBI_DYNAMIC_VOLUME: i8 = 3;
const UBI_STATIC_VOLUME: i8 = 4;

const IOC_NRBITS: u64 = 8;
const IOC_TYPEBITS: u64 = 8;
const IOC_SIZEBITS: u64 = 14;
const IOC_NRSHIFT: u64 = 0;
const IOC_TYPESHIFT: u64 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u64 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u64 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u64 = 1;

const UBI_IOC_MAGIC: u64 = b'o' as u64;
const UBI_VOL_IOC_MAGIC: u64 = b'O' as u64;

fn iow(magic: u64, nr: u64, size: usize) -> libc::Ioctl {
    ((IOC_WRITE << IOC_DIRSHIFT)
        | (magic << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | ((size as u64) << IOC_SIZESHIFT)) as libc::Ioctl
}

const UBI_IOCMKVOL_SIZE: usize = std::mem::size_of::<UbiMkvolReq>();
const UBI_IOCRNVOL_SIZE: usize = std::mem::size_of::<UbiRnvolReq>();

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiMkvolReq {
    vol_id: i32,
    alignment: i32,
    bytes: i64,
    vol_type: i8,
    flags: u8,
    name_len: i16,
    padding2: [i8; 4],
    name: [u8; UBI_MAX_VOLUME_NAME + 1],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiRnvolEnt {
    vol_id: i32,
    name_len: i16,
    padding2: [i8; 2],
    name: [u8; UBI_MAX_VOLUME_NAME + 1],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct UbiRnvolReq {
    count: i32,
    padding1: [i8; 12],
    ents: [UbiRnvolEnt; UBI_MAX_RNVOL],
}

impl Default for UbiMkvolReq {
    fn default() -> Self {
        Self {
            vol_id: 0,
            alignment: 1,
            bytes: 0,
            vol_type: UBI_DYNAMIC_VOLUME,
            flags: 0,
            name_len: 0,
            padding2: [0; 4],
            name: [0; UBI_MAX_VOLUME_NAME + 1],
        }
    }
}

impl Default for UbiRnvolEnt {
    fn default() -> Self {
        Self {
            vol_id: 0,
            name_len: 0,
            padding2: [0; 2],
            name: [0; UBI_MAX_VOLUME_NAME + 1],
        }
    }
}

impl Default for UbiRnvolReq {
    fn default() -> Self {
        Self {
            count: 0,
            padding1: [0; 12],
            ents: [UbiRnvolEnt::default(); UBI_MAX_RNVOL],
        }
    }
}

#[derive(Debug, Clone)]
pub struct UbiInfo {
    pub leb_size: u64,
    pub avail_eraseblocks: u64,
    pub total_eraseblocks: u64,
    pub bad_peb_count: u64,
    pub mtd_num: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct UbiVolume {
    pub vol_id: i32,
    pub name: String,
    pub vol_type: String,
    pub data_bytes: u64,
    pub reserved_ebs: u64,
    pub path: PathBuf,
}

impl UbiVolume {
    pub fn is_recommended_backup(&self) -> bool {
        STOCK_BACKUP_VOL_NAMES.contains(&self.name.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct PhaseAResult {
    pub uboot_vol_id: i32,
    pub uboot_reserved_pebs: u64,
    pub uboot_sha256: String,
    pub mode_vol_id: i32,
    pub env_vol_id: i32,
    pub env_r_vol_id: i32,
    pub env_seeded: bool,
}

fn read_sysfs_u64(dir: &Path, name: &str) -> io::Result<u64> {
    let text = fs::read_to_string(dir.join(name))?;
    text.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {e}")))
}

fn read_sysfs_string(dir: &Path, name: &str) -> io::Result<String> {
    let text = fs::read_to_string(dir.join(name))?;
    Ok(text.trim().to_string())
}

pub fn discover_ubi0() -> Result<(UbiInfo, Vec<UbiVolume>), String> {
    let base = Path::new(UBI_SYSFS_DIR);
    if !base.exists() {
        return Err(format!("{UBI_SYSFS_DIR} not found; is ubi0 attached?"));
    }
    let leb_size = read_sysfs_u64(base, "leb_size")
        .map_err(|e| format!("Reading ubi0 leb_size failed: {e}"))?;
    let avail_eraseblocks = read_sysfs_u64(base, "avail_eraseblocks")
        .map_err(|e| format!("Reading ubi0 avail_eraseblocks failed: {e}"))?;
    let total_eraseblocks = read_sysfs_u64(base, "total_eraseblocks")
        .map_err(|e| format!("Reading ubi0 total_eraseblocks failed: {e}"))?;
    let bad_peb_count = read_sysfs_u64(base, "bad_peb_count").unwrap_or(0);
    let mtd_num = read_sysfs_u64(base, "mtd_num").ok().map(|v| v as u32);

    let mut volumes = Vec::new();
    let entries = fs::read_dir("/sys/class/ubi")
        .map_err(|e| format!("Reading /sys/class/ubi failed: {e}"))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(fname_str) = fname.to_str() else {
            continue;
        };
        let Some(suffix) = fname_str.strip_prefix("ubi0_") else {
            continue;
        };
        let Ok(vol_id) = suffix.parse::<i32>() else {
            continue;
        };
        let dir = entry.path();
        let Ok(name) = read_sysfs_string(&dir, "name") else {
            continue;
        };
        let vol_type = read_sysfs_string(&dir, "type").unwrap_or_else(|_| "unknown".to_string());
        let data_bytes = read_sysfs_u64(&dir, "data_bytes").unwrap_or(0);
        let reserved_ebs = read_sysfs_u64(&dir, "reserved_ebs").unwrap_or(0);
        volumes.push(UbiVolume {
            vol_id,
            name,
            vol_type,
            data_bytes,
            reserved_ebs,
            path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
        });
    }
    volumes.sort_by_key(|v| v.vol_id);

    Ok((
        UbiInfo {
            leb_size,
            avail_eraseblocks,
            total_eraseblocks,
            bad_peb_count,
            mtd_num,
        },
        volumes,
    ))
}

pub fn assert_safe_vol_id(vol_id: i32, context: &str) -> Result<(), String> {
    if !(MIN_CUSTOM_VOL_ID..=MAX_VOL_ID).contains(&vol_id) {
        return Err(format!(
            "Refusing {context} on vol_id {vol_id}: custom volumes MUST use vol_id >= {MIN_CUSTOM_VOL_ID} (never touch stock 0..18)"
        ));
    }
    Ok(())
}

pub fn assert_safe_vol_name(name: &str) -> Result<(), String> {
    if RESERVED_STOCK_VOL_NAMES.contains(&name) {
        return Err(format!(
            "Refusing to modify reserved stock UBI volume \"{name}\""
        ));
    }
    if name.is_empty() || name.len() > UBI_MAX_VOLUME_NAME {
        return Err(format!("Invalid UBI volume name \"{name}\""));
    }
    Ok(())
}

pub fn uboot_reserved_pebs(image_len: usize, leb_size: u64) -> Result<u64, String> {
    if leb_size == 0 {
        return Err("Invalid UBI LEB size (0)".to_string());
    }
    let needed = (image_len as u64).div_ceil(leb_size);
    Ok(needed.max(10))
}

pub fn choose_free_vol_id(existing: &[UbiVolume], preferred: i32, min_id: i32) -> Result<i32, String> {
    if (min_id..=MAX_VOL_ID).contains(&preferred)
        && !existing.iter().any(|v| v.vol_id == preferred)
    {
        return Ok(preferred);
    }
    for id in min_id..=MAX_VOL_ID {
        if !existing.iter().any(|v| v.vol_id == id) {
            return Ok(id);
        }
    }
    Err(format!(
        "No free UBI volume IDs available in {min_id}..={MAX_VOL_ID}"
    ))
}

fn fill_name(dst: &mut [u8; UBI_MAX_VOLUME_NAME + 1], name: &str) -> Result<i16, String> {
    assert_safe_vol_name(name)?;
    dst.fill(0);
    dst[..name.len()].copy_from_slice(name.as_bytes());
    Ok(name.len() as i16)
}

fn open_ubi_ctrl() -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(UBI_DEV_PATH)
        .map_err(|e| format!("Opening {UBI_DEV_PATH} failed: {e}"))
}

fn mkvol(ctrl: &File, vol_id: i32, bytes: i64, static_vol: bool, name: &str) -> Result<(), String> {
    assert_safe_vol_id(vol_id, "UBI_IOCMKVOL")?;
    let mut req = UbiMkvolReq {
        vol_id,
        alignment: 1,
        bytes,
        vol_type: if static_vol {
            UBI_STATIC_VOLUME
        } else {
            UBI_DYNAMIC_VOLUME
        },
        flags: 0,
        ..Default::default()
    };
    req.name_len = fill_name(&mut req.name, name)?;
    let cmd = iow(UBI_IOC_MAGIC, 0, UBI_IOCMKVOL_SIZE);
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &req) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCMKVOL ({name}, vol_id={vol_id}, bytes={bytes}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn rmvol(ctrl: &File, vol_id: i32, name: &str) -> Result<(), String> {
    assert_safe_vol_id(vol_id, "UBI_IOCRMVOL")?;
    assert_safe_vol_name(name)?;
    let cmd = iow(UBI_IOC_MAGIC, 1, std::mem::size_of::<i32>());
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &vol_id) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCRMVOL ({name}, vol_id={vol_id}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn rnvol(ctrl: &File, renames: &[(i32, &str)]) -> Result<(), String> {
    if renames.is_empty() || renames.len() > UBI_MAX_RNVOL {
        return Err("Invalid UBI_IOCRNVOL entry count".to_string());
    }
    let mut req = UbiRnvolReq {
        count: renames.len() as i32,
        ..Default::default()
    };
    for (idx, &(vol_id, new_name)) in renames.iter().enumerate() {
        assert_safe_vol_id(vol_id, "UBI_IOCRNVOL")?;
        req.ents[idx].vol_id = vol_id;
        req.ents[idx].name_len = fill_name(&mut req.ents[idx].name, new_name)?;
    }
    let cmd = iow(UBI_IOC_MAGIC, 3, UBI_IOCRNVOL_SIZE);
    let rc = unsafe { libc::ioctl(ctrl.as_raw_fd(), cmd, &req) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCRNVOL failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn wait_for_vol_node(vol_id: i32) -> Result<PathBuf, String> {
    let path = PathBuf::from(format!("/dev/ubi0_{vol_id}"));
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if path.exists() {
            return Ok(path);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(format!(
        "Timed out waiting for {} to appear after UBI_IOCMKVOL",
        path.display()
    ))
}

fn vol_update_and_verify(vol_id: i32, name: &str, data: &[u8]) -> Result<String, String> {
    assert_safe_vol_id(vol_id, "UBI_IOCVOLUP")?;
    assert_safe_vol_name(name)?;
    let path = wait_for_vol_node(vol_id)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("Opening {} failed: {e}", path.display()))?;

    let update_len = data.len() as i64;
    let cmd = iow(UBI_VOL_IOC_MAGIC, 0, std::mem::size_of::<i64>());
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), cmd, &update_len) };
    if rc < 0 {
        return Err(format!(
            "UBI_IOCVOLUP ({name}, vol_id={vol_id}, len={update_len}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    file.write_all(data)
        .map_err(|e| format!("Writing UBI volume {name} failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("Flushing UBI volume {name} failed: {e}"))?;
    drop(file);

    let expected_sha = hash::sha256_hex(data);
    let actual_sha = sha256_volume(&path, data.len() as u64)
        .map_err(|e| format!("Readback SHA-256 on {} failed: {e}", path.display()))?;
    if actual_sha != expected_sha {
        return Err(format!(
            "UBI volume {name} (vol_id={vol_id}) readback SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        ));
    }
    Ok(actual_sha)
}

pub fn sha256_volume(path: &Path, length: u64) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    while done < length {
        let want = (length - done).min(buf.len() as u64) as usize;
        let count = file.read(&mut buf[..want])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "UBI volume read ended early",
            ));
        }
        hasher.update(&buf[..count]);
        done += count as u64;
    }
    Ok(hash::hex_lower(&hasher.finalize()))
}

pub fn install_phase_a_volumes(uboot_data: &[u8], stock_env: &UEnv) -> Result<PhaseAResult, String> {
    let (info, mut volumes) = discover_ubi0()?;
    let leb = info.leb_size;
    let ctrl = open_ubi_ctrl()?;

    // Clean up any stale staging/old volumes only if strictly vol_id >= 20.
    for stale_name in [VOL_NAME_TEWA_UBOOT_NEW, VOL_NAME_TEWA_UBOOT_OLD] {
        if let Some(stale) = volumes.iter().find(|v| v.name == stale_name).cloned() {
            assert_safe_vol_id(stale.vol_id, "cleanup stale volume")?;
            rmvol(&ctrl, stale.vol_id, stale_name)?;
            volumes.retain(|v| v.vol_id != stale.vol_id);
        }
    }

    // Refuse if any tewa_* name collides with a stock vol_id < 20.
    for target in [
        VOL_NAME_TEWA_UBOOT,
        VOL_NAME_TEWA_MODE,
        VOL_NAME_TEWA_ENV,
        VOL_NAME_TEWA_ENV_R,
    ] {
        if let Some(v) = volumes.iter().find(|v| v.name == target) {
            assert_safe_vol_id(v.vol_id, target)?;
        }
    }

    // Calculate upfront PEB requirement before creating anything.
    let (info, volumes) = discover_ubi0()?;
    let uboot_pebs = uboot_reserved_pebs(uboot_data.len(), leb)?;
    let existing_mode = volumes.iter().find(|v| v.name == VOL_NAME_TEWA_MODE).cloned();
    let existing_env = volumes.iter().find(|v| v.name == VOL_NAME_TEWA_ENV).cloned();
    let existing_env_r = volumes
        .iter()
        .find(|v| v.name == VOL_NAME_TEWA_ENV_R)
        .cloned();
    let existing_uboot = volumes
        .iter()
        .find(|v| v.name == VOL_NAME_TEWA_UBOOT)
        .cloned();

    let need_pebs = uboot_pebs
        + u64::from(existing_mode.is_none())
        + u64::from(existing_env.is_none())
        + u64::from(existing_env_r.is_none());
    if info.avail_eraseblocks < need_pebs {
        return Err(format!(
            "Not enough free UBI PEBs on ubi0: need {need_pebs} PEBs, available {} PEBs",
            info.avail_eraseblocks
        ));
    }

    // 1. Atomic staging install of static `tewa_uboot`.
    let staging_id = if existing_uboot.is_some() {
        choose_free_vol_id(&volumes, MIN_STAGING_VOL_ID, MIN_STAGING_VOL_ID)?
    } else {
        choose_free_vol_id(&volumes, VOL_ID_TEWA_UBOOT, MIN_CUSTOM_VOL_ID)?
    };
    let uboot_bytes = (uboot_pebs * leb) as i64;
    mkvol(&ctrl, staging_id, uboot_bytes, true, VOL_NAME_TEWA_UBOOT_NEW)?;

    let uboot_sha256 = match vol_update_and_verify(staging_id, VOL_NAME_TEWA_UBOOT_NEW, uboot_data)
    {
        Ok(sha) => sha,
        Err(err) => {
            let _ = rmvol(&ctrl, staging_id, VOL_NAME_TEWA_UBOOT_NEW);
            return Err(err);
        }
    };

    let rename_res = if let Some(old) = existing_uboot {
        rnvol(
            &ctrl,
            &[
                (old.vol_id, VOL_NAME_TEWA_UBOOT_OLD),
                (staging_id, VOL_NAME_TEWA_UBOOT),
            ],
        )
        .and_then(|()| rmvol(&ctrl, old.vol_id, VOL_NAME_TEWA_UBOOT_OLD))
    } else {
        rnvol(&ctrl, &[(staging_id, VOL_NAME_TEWA_UBOOT)])
    };
    if let Err(err) = rename_res {
        let _ = rmvol(&ctrl, staging_id, VOL_NAME_TEWA_UBOOT_NEW);
        return Err(err);
    }

    // Refresh list after tewa_uboot creation/swap.
    let (_, volumes) = discover_ubi0()?;

    // 2. Ensure `tewa_mode` (vol_id=21, dynamic, 1 LEB, initialized to 4 zero bytes).
    let mode_vol_id = if let Some(existing) = existing_mode {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_TEWA_MODE)?;
        if existing.vol_type != "dynamic" {
            return Err(format!(
                "Existing tewa_mode (vol_id={}) is not dynamic ({})",
                existing.vol_id, existing.vol_type
            ));
        }
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_MODE, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_TEWA_MODE)?;
        id
    };
    vol_update_and_verify(mode_vol_id, VOL_NAME_TEWA_MODE, &[0u8; 4])?;

    // Refresh list before creating env volumes.
    let (_, volumes) = discover_ubi0()?;

    // 3. Ensure `tewa_env` (vol_id=22) and `tewa_env_r` (vol_id=23), dynamic, 1 LEB each.
    let mut env_seeded = false;
    let env_vol_id = if let Some(existing) = existing_env {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_TEWA_ENV)?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_ENV, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_TEWA_ENV)?;
        let blob = uenv::encode_tewa_redundant_env(stock_env, 1)?;
        vol_update_and_verify(id, VOL_NAME_TEWA_ENV, &blob)?;
        env_seeded = true;
        id
    };

    let (_, volumes) = discover_ubi0()?;
    let env_r_vol_id = if let Some(existing) = existing_env_r {
        assert_safe_vol_id(existing.vol_id, VOL_NAME_TEWA_ENV_R)?;
        existing.vol_id
    } else {
        let id = choose_free_vol_id(&volumes, VOL_ID_TEWA_ENV_R, MIN_CUSTOM_VOL_ID)?;
        mkvol(&ctrl, id, leb as i64, false, VOL_NAME_TEWA_ENV_R)?;
        let blob = uenv::encode_tewa_redundant_env(stock_env, 0)?;
        vol_update_and_verify(id, VOL_NAME_TEWA_ENV_R, &blob)?;
        env_seeded = true;
        id
    };

    Ok(PhaseAResult {
        uboot_vol_id: staging_id,
        uboot_reserved_pebs: uboot_pebs,
        uboot_sha256,
        mode_vol_id,
        env_vol_id,
        env_r_vol_id,
        env_seeded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_linux_ubi_user_h() {
        assert_eq!(UBI_IOCMKVOL_SIZE, 152);
        assert_eq!(UBI_IOCRNVOL_SIZE, 4368);
        assert_eq!(iow(UBI_IOC_MAGIC, 0, UBI_IOCMKVOL_SIZE), 0x4098_6f00);
        assert_eq!(iow(UBI_IOC_MAGIC, 1, 4), 0x4004_6f01);
        assert_eq!(iow(UBI_IOC_MAGIC, 3, UBI_IOCRNVOL_SIZE), 0x5110_6f03);
        assert_eq!(iow(UBI_VOL_IOC_MAGIC, 0, 8), 0x4008_4f00);
    }

    #[test]
    fn refuses_stock_volume_ids_and_names() {
        for id in [0, 1, 2, 3, 4, 5, 6, 10, 13, 17, 18, 19, -1] {
            assert!(assert_safe_vol_id(id, "test").is_err());
        }
        assert!(assert_safe_vol_id(20, "test").is_ok());
        assert!(assert_safe_vol_id(25, "test").is_ok());
        for name in RESERVED_STOCK_VOL_NAMES {
            assert!(assert_safe_vol_name(name).is_err());
        }
        assert!(assert_safe_vol_name("tewa_uboot").is_ok());
    }

    #[test]
    fn computes_uboot_reserved_pebs_with_minimum_ten() {
        assert_eq!(uboot_reserved_pebs(737_680, 126_976).unwrap(), 10);
        assert_eq!(uboot_reserved_pebs(1_269_761, 126_976).unwrap(), 11);
    }

    #[test]
    fn picks_preferred_or_free_staging_vol_id() {
        let vol = |vol_id: i32, name: &str| UbiVolume {
            vol_id,
            name: name.to_string(),
            vol_type: "static".to_string(),
            data_bytes: 0,
            reserved_ebs: 1,
            path: PathBuf::from(format!("/dev/ubi0_{vol_id}")),
        };
        let list = vec![vol(0, "apps"), vol(20, "tewa_uboot"), vol(25, "other")];
        assert_eq!(choose_free_vol_id(&list, 25, 25).unwrap(), 26);
        assert_eq!(choose_free_vol_id(&[vol(0, "apps")], 20, 20).unwrap(), 20);
    }
}
