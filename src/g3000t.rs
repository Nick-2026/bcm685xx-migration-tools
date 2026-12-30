// SPDX-License-Identifier: GPL-2.0-or-later
//! Sony NSD-G3000T (MARINER / Broadcom BCM68580_B0 / `968580XREF`) migration engine.
//!
//! Safety invariants:
//! - Hard write-lock prevents touching `flash_map` (`mtd1`), `kfs_info_2`/`lib_info_2`
//!   (`mtd6`/`mtd7`), `kfs_2`/`lib_2` (`mtd10`/`mtd11` stock 2024), `pcbasn` (`mtd13`),
//!   `protect` (`mtd14`), `configuration` (`mtd15`), `app_data` (`mtd16`),
//!   `bluetooth` (`mtd17`), or `reserved_bbt` (`mtd18`).
//! - Pre-flash backups of `mtd0`, `mtd2`, and `mtd12` are written & `fsync`ed to `/tmp`
//!   before erasing a single NAND block.
//! - Stage-1 `mtd0` flashing always splices and preserves the router's live `cfe-v`
//!   (`0x010570`), primary 1024-byte `NVRAM_DATA` (`0x010580`), and all `"nVrAmDaT"`
//!   mirror copies with verified Broadcom CRC-32.

use std::collections::BTreeMap;

use crate::filestruct::{self, FILESTRUCT_VOL_ID};
use crate::hash::{self, bcm_crc32};

pub const MTD0_SIZE: usize = 0x20_0000; // 2 MiB
pub const PEB_SIZE: usize = 0x2_0000; // 128 KiB
pub const PAGE_SIZE: usize = 0x800; // 2048 B
pub const VID_HDR_OFFSET: usize = 0x800; // 2048 B (-O 2048)
pub const DATA_OFFSET: usize = 0x1000; // 4096 B
pub const LEB_SIZE: usize = PEB_SIZE - DATA_OFFSET; // 126,976 B (0x1f000)

pub const CFE_VER_OFFSET: usize = 0x01_0570;
pub const CFE_VER_LEN: usize = 10;
pub const CFE_VER_MAGIC: &[u8; 5] = b"cfe-v";

pub const NVRAM_PRIMARY_OFFSET: usize = 0x01_0580;
pub const NVRAM_SIZE: usize = 0x400; // 1024 B
pub const NVRAM_CRC_OFFSET: usize = 0x3fc;
pub const NVRAM_MIRROR_MAGIC: &[u8; 8] = b"nVrAmDaT";
pub const CANONICAL_NVRAM_MIRRORS: &[usize] =
    &[0x31808, 0x51808, 0x72008, 0x92008, 0xb2808, 0xd2808];

pub const SBI_PRIMARY_OFFSET: usize = 0x01_1400;
pub const SBI_MAGIC_1: u32 = 0x0002_ce92;
pub const SBI_MAGIC_2: u32 = 0x0002_3769;
pub const SBI_UNAUTH_HDR_MIN_LEN: usize = 0x1c; // 28 B
pub const SBI_TOTAL_HDR_LEN: usize = 0x3c; // 60 B (28 B unauth + 32 B auth)

pub const BOOTFLAG_MAGIC: &[u8; 7] = b"eRcOmM.";
pub const BOOTFLAG_BTN_OFFSET: usize = 0x100;
pub const BOOTFLAG_BTN_LEN: usize = 3;

pub const G3000T_ENV_SIZE: usize = 0x4000; // 16 KiB CONFIG_ENV_REDUNDANT
pub const G3000T_VOL_ID_ENV: i32 = 1;
pub const G3000T_VOL_ID_ENV_R: i32 = 2;
pub const G3000T_VOL_ID_MODE: i32 = 3;
pub const G3000T_VOL_NAME_ENV: &str = "uboot_env";
pub const G3000T_VOL_NAME_ENV_R: &str = "uboot_env_r";
pub const G3000T_VOL_NAME_MODE: &str = "uboot_mode";
pub const G3000T_VOL_NAME_CFE: &str = "filestruct_cfe.bin";

pub const G3000T_MTD0_BACKUP_PATH: &str = "/tmp/g3000t-mtd0-backup.bin";
pub const G3000T_MTD2_BACKUP_PATH: &str = "/tmp/g3000t-mtd2-backup.bin";
pub const G3000T_MTD12_BACKUP_PATH: &str = "/tmp/g3000t-mtd12-backup.bin";

/// Partitions strictly protected by a hard write-lock on Sony NSD-G3000T.
pub const HARD_LOCKED_MTDS: &[&str] = &[
    "flash_map",
    "kfs_info_2",
    "lib_info_2",
    "kfs_2",
    "lib_2",
    "pcbasn",
    "protect",
    "configuration",
    "app_data",
    "bluetooth",
    "reserved_bbt",
];

/// Only partitions ever permitted as write targets during G3000T migration/bootflag/rollback.
pub const ALLOWED_WRITE_MTDS: &[&str] = &["cferom", "cferam1", "cferam2", "kfs_1", "bootflag"];

/// Partitions highlighted as recommended backups in the G3000T Web Wizard.
pub const RECOMMENDED_BACKUP_MTDS: &[&str] = &[
    "cferom",
    "flash_map",
    "cferam1",
    "cferam2",
    "bootflag",
    "pcbasn",
    "protect",
    "configuration",
];

pub fn assert_writable_g3000t_mtd(name: &str) -> Result<(), String> {
    if HARD_LOCKED_MTDS.contains(&name) {
        return Err(format!(
            "HARD WRITE LOCK: refusing any erase/write on protected G3000T partition \"{name}\""
        ));
    }
    if !ALLOWED_WRITE_MTDS.contains(&name) {
        return Err(format!(
            "HARD WRITE LOCK: partition \"{name}\" is not in the G3000T allowlist ({})",
            ALLOWED_WRITE_MTDS.join(", ")
        ));
    }
    Ok(())
}

pub fn is_recommended_backup_mtd(name: &str) -> bool {
    RECOMMENDED_BACKUP_MTDS.contains(&name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BcmNvram {
    pub raw: [u8; NVRAM_SIZE],
    pub version: u32,
    pub bootline: String,
    pub board_id: String,
    pub num_mac_addrs: u32,
    pub base_mac: [u8; 6],
    pub stored_crc: u32,
    pub calc_crc: u32,
}

impl BcmNvram {
    pub fn mac_string(&self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.base_mac[0],
            self.base_mac[1],
            self.base_mac[2],
            self.base_mac[3],
            self.base_mac[4],
            self.base_mac[5]
        )
    }

    pub fn crc_valid(&self) -> bool {
        self.stored_crc == self.calc_crc
    }
}

#[derive(Debug, Clone)]
pub struct Mtd0NvramScan {
    pub cfe_ver: Option<[u8; CFE_VER_LEN]>,
    pub primary: Option<BcmNvram>,
    /// Data offsets (right after the 8-byte `"nVrAmDaT"` magic) of all CRC-valid mirrors.
    pub mirror_offsets: Vec<usize>,
}

impl Mtd0NvramScan {
    pub fn best_nvram(&self) -> Option<&BcmNvram> {
        self.primary.as_ref().filter(|n| n.crc_valid())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbiHeaderInfo {
    pub offset: usize,
    pub version: u32,
    pub mode: u32,
    pub hdr_len: u32,
    pub total_len: u32,
    pub hdr_crc: u32,
    pub auth_hdr_len: u32,
}

#[derive(Debug, Clone)]
pub struct Stage1PlanInfo {
    pub input_kind: &'static str,
    pub primary_sbi: SbiHeaderInfo,
    pub nvram_board_id: String,
    pub nvram_mac: String,
    pub nvram_crc: u32,
    pub cfe_ver_preserved: bool,
    pub mirrors_updated: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootflagAction {
    Slot1,
    Slot2,
    Try1,
    Try2,
}

impl BootflagAction {
    pub fn from_cli_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "slot1" | "1" | "kfs1" | "kfs_1" => Ok(Self::Slot1),
            "slot2" | "2" | "kfs2" | "kfs_2" => Ok(Self::Slot2),
            "try1" | "once1" => Ok(Self::Try1),
            "try2" | "once2" => Ok(Self::Try2),
            other => Err(format!(
                "Invalid --set-bootflag value \"{other}\"; expected slot1, slot2, try1, or try2"
            )),
        }
    }

    pub fn suffix_bytes(self) -> [u8; 3] {
        match self {
            Self::Slot1 => *b"011",
            Self::Slot2 => *b"022",
            Self::Try1 => *b"122",
            Self::Try2 => *b"211",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Slot1 => "slot1 (eRcOmM.011)",
            Self::Slot2 => "slot2 (eRcOmM.022)",
            Self::Try1 => "try1 (eRcOmM.122)",
            Self::Try2 => "try2 (eRcOmM.211)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootflagState {
    pub try_once: char,
    pub default_slot: char,
    pub last_booted: char,
    pub button_flags: [u8; BOOTFLAG_BTN_LEN],
    pub block_index: usize,
}

impl BootflagState {
    pub fn magic_string(&self) -> String {
        format!(
            "eRcOmM.{}{}{}",
            self.try_once, self.default_slot, self.last_booted
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpStatus {
    VerifiedUnsecure(String),
    VerifiedSecure(String),
    Unverified(String),
}

fn le32(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn c_string_lossy(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

/// Parse and CRC-verify a 1024-byte Broadcom `NVRAM_DATA` structure.
pub fn parse_nvram_block(data: &[u8]) -> Result<BcmNvram, String> {
    if data.len() < NVRAM_SIZE {
        return Err(format!(
            "NVRAM_DATA block too short ({} B; expected {NVRAM_SIZE} B)",
            data.len()
        ));
    }
    let mut raw = [0u8; NVRAM_SIZE];
    raw.copy_from_slice(&data[..NVRAM_SIZE]);

    let stored_crc = u32::from_le_bytes(raw[NVRAM_CRC_OFFSET..NVRAM_SIZE].try_into().unwrap());
    let mut zeroed = raw;
    zeroed[NVRAM_CRC_OFFSET..NVRAM_SIZE].fill(0);
    let calc_crc = bcm_crc32(&zeroed);

    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let bootline = c_string_lossy(&raw[4..0x104]);
    let board_id = c_string_lossy(&raw[0x104..0x114]);
    let num_mac_addrs = u32::from_le_bytes(raw[0x11c..0x120].try_into().unwrap());
    let mut base_mac = [0u8; 6];
    base_mac.copy_from_slice(&raw[0x120..0x126]);

    Ok(BcmNvram {
        raw,
        version,
        bootline,
        board_id,
        num_mac_addrs,
        base_mac,
        stored_crc,
        calc_crc,
    })
}

/// Scan a 2 MiB `mtd0` (`cferom`) image for `cfe-v`, primary `NVRAM_DATA` (`0x10580`),
/// and all CRC-valid `"nVrAmDaT"` mirrors (filtering out `.rodata` string occurrences).
pub fn scan_mtd0_nvram(mtd0: &[u8]) -> Mtd0NvramScan {
    let cfe_ver = mtd0
        .get(CFE_VER_OFFSET..CFE_VER_OFFSET + CFE_VER_LEN)
        .filter(|s| s.starts_with(CFE_VER_MAGIC))
        .map(|s| {
            let mut arr = [0u8; CFE_VER_LEN];
            arr.copy_from_slice(s);
            arr
        });

    let primary = mtd0
        .get(NVRAM_PRIMARY_OFFSET..NVRAM_PRIMARY_OFFSET + NVRAM_SIZE)
        .and_then(|s| parse_nvram_block(s).ok())
        .filter(|nv| nv.crc_valid());

    let mut mirror_offsets = Vec::new();
    let mut pos = 0usize;
    while pos + NVRAM_MIRROR_MAGIC.len() + NVRAM_SIZE <= mtd0.len() {
        let Some(rel) = mtd0[pos..]
            .windows(NVRAM_MIRROR_MAGIC.len())
            .position(|w| w == NVRAM_MIRROR_MAGIC)
        else {
            break;
        };
        let tag_off = pos + rel;
        let data_off = tag_off + NVRAM_MIRROR_MAGIC.len();
        if data_off + NVRAM_SIZE <= mtd0.len()
            && let Ok(nv) = parse_nvram_block(&mtd0[data_off..data_off + NVRAM_SIZE])
            && nv.crc_valid()
        {
            mirror_offsets.push(data_off);
        }
        pos = tag_off + NVRAM_MIRROR_MAGIC.len();
    }

    Mtd0NvramScan {
        cfe_ver,
        primary,
        mirror_offsets,
    }
}

/// Validate a Broadcom 60-byte SBI header (`SbiUnauthHdrBeginning` + `SbiAuthHdrBeginning`)
/// at `offset` inside `buf`.
pub fn validate_sbi_header_at(buf: &[u8], offset: usize) -> Result<SbiHeaderInfo, String> {
    if offset + SBI_TOTAL_HDR_LEN > buf.len() {
        return Err(format!(
            "Buffer too short for 60-byte SBI header at 0x{offset:x}"
        ));
    }
    let m1 = le32(buf, offset).unwrap();
    let m2 = le32(buf, offset + 4).unwrap();
    if m1 != SBI_MAGIC_1 || m2 != SBI_MAGIC_2 {
        return Err(format!(
            "SBI header magic mismatch at 0x{offset:x}: got 0x{m1:08x}/0x{m2:08x}, expected 0x{SBI_MAGIC_1:08x}/0x{SBI_MAGIC_2:08x}"
        ));
    }
    let version = le32(buf, offset + 8).unwrap();
    let mode = le32(buf, offset + 12).unwrap();
    let hdr_len = le32(buf, offset + 16).unwrap();
    let total_len = le32(buf, offset + 20).unwrap();
    let stored_crc = le32(buf, offset + 24).unwrap();
    let auth_hdr_len = le32(buf, offset + 0x20).unwrap();

    if (hdr_len as usize) < SBI_UNAUTH_HDR_MIN_LEN || (total_len as usize) < SBI_TOTAL_HDR_LEN {
        return Err(format!(
            "Invalid SBI lengths at 0x{offset:x}: hdr_len=0x{hdr_len:x}, total_len=0x{total_len:x}"
        ));
    }
    if offset + (total_len as usize) > buf.len() {
        return Err(format!(
            "SBI total_len (0x{total_len:x}) at 0x{offset:x} exceeds image length (0x{:x})",
            buf.len()
        ));
    }
    let calc_crc = bcm_crc32(&buf[offset..offset + 0x18]);
    if stored_crc != calc_crc {
        return Err(format!(
            "SBI header CRC32 mismatch at 0x{offset:x}: stored 0x{stored_crc:08x}, calc 0x{calc_crc:08x}"
        ));
    }

    Ok(SbiHeaderInfo {
        offset,
        version,
        mode,
        hdr_len,
        total_len,
        hdr_crc: stored_crc,
        auth_hdr_len,
    })
}

/// Find the first valid Broadcom 60-byte SBI header in `buf` (checking canonical offsets first).
pub fn find_sbi_header(buf: &[u8]) -> Result<SbiHeaderInfo, String> {
    for &off in &[0usize, SBI_PRIMARY_OFFSET, 0x1_0000usize, 0x3_2400usize] {
        if off + SBI_TOTAL_HDR_LEN <= buf.len()
            && let Ok(info) = validate_sbi_header_at(buf, off)
        {
            return Ok(info);
        }
    }
    let needle = [
        SBI_MAGIC_1.to_le_bytes()[0],
        SBI_MAGIC_1.to_le_bytes()[1],
        SBI_MAGIC_1.to_le_bytes()[2],
        SBI_MAGIC_1.to_le_bytes()[3],
        SBI_MAGIC_2.to_le_bytes()[0],
        SBI_MAGIC_2.to_le_bytes()[1],
        SBI_MAGIC_2.to_le_bytes()[2],
        SBI_MAGIC_2.to_le_bytes()[3],
    ];
    let mut pos = 0usize;
    while pos + SBI_TOTAL_HDR_LEN <= buf.len() {
        let Some(rel) = buf[pos..].windows(8).position(|w| w == needle) else {
            break;
        };
        let off = pos + rel;
        if let Ok(info) = validate_sbi_header_at(buf, off) {
            return Ok(info);
        }
        pos = off + 4;
    }
    Err("Stage-1 image does not contain a valid Broadcom 60-byte SBI header (magic 0x0002ce92 / 0x00023769 + CRC32)".to_string())
}

/// Prepare a 2 MiB `mtd0` Stage-1 flash image from user-supplied `stage1_input`
/// (either a full 2 MiB `mtd0` dump or a standalone SBI `cferom`/`u-boot-tpl` binary)
/// while automatically splicing & preserving the router's live `cfe-v`, primary `NVRAM_DATA`
/// (`0x10580`), and all `"nVrAmDaT"` mirrors!
pub fn prepare_stage1_mtd0(
    live_mtd0: &[u8],
    stage1_input: &[u8],
) -> Result<(Vec<u8>, Stage1PlanInfo), String> {
    if live_mtd0.len() != MTD0_SIZE {
        return Err(format!(
            "Live mtd0 size {} bytes != expected {MTD0_SIZE} bytes (2 MiB)",
            live_mtd0.len()
        ));
    }
    if stage1_input.len() < SBI_TOTAL_HDR_LEN || stage1_input.len() > MTD0_SIZE {
        return Err(format!(
            "Stage-1 image size {} bytes out of range ({SBI_TOTAL_HDR_LEN}..={MTD0_SIZE} bytes)",
            stage1_input.len()
        ));
    }

    // 1. Extract live router's NVRAM (primary 0x10580, or fallback to first valid mirror).
    let live_scan = scan_mtd0_nvram(live_mtd0);
    let live_nvram = if let Some(nv) = live_scan.primary {
        nv
    } else if let Some(&mirror_off) = live_scan.mirror_offsets.first() {
        parse_nvram_block(&live_mtd0[mirror_off..mirror_off + NVRAM_SIZE])?
    } else {
        return Err(
            "Refusing Stage-1 preparation: live mtd0 contains no CRC-valid Broadcom NVRAM_DATA"
                .to_string(),
        );
    };

    // 2. Validate Stage-1 input SBI header and build candidate 2 MiB image.
    let sbi_in = find_sbi_header(stage1_input)?;
    let (mut out, input_kind, sbi_range) = if stage1_input.len() == MTD0_SIZE {
        (
            stage1_input.to_vec(),
            "raw 2 MiB mtd0 image",
            sbi_in.offset..(sbi_in.offset + sbi_in.total_len as usize),
        )
    } else if sbi_in.offset == 0 {
        // Standalone SBI payload (`cferom` / `u-boot-tpl`) -> place at 0x011400, preserving
        // the live BootROM stub [0x010000..0x011400] and 64 KiB zero prefix [0..0x010000].
        let sbi_len = sbi_in.total_len as usize;
        if SBI_PRIMARY_OFFSET + stage1_input.len() > MTD0_SIZE {
            return Err(format!(
                "Standalone SBI Stage-1 ({} bytes) does not fit at 0x{SBI_PRIMARY_OFFSET:x} inside 2 MiB mtd0",
                stage1_input.len()
            ));
        }
        let mut buf = vec![0xffu8; MTD0_SIZE];
        buf[..SBI_PRIMARY_OFFSET].copy_from_slice(&live_mtd0[..SBI_PRIMARY_OFFSET]);
        buf[SBI_PRIMARY_OFFSET..SBI_PRIMARY_OFFSET + stage1_input.len()]
            .copy_from_slice(stage1_input);
        (
            buf,
            "standalone Broadcom SBI Stage-1",
            SBI_PRIMARY_OFFSET..(SBI_PRIMARY_OFFSET + sbi_len),
        )
    } else {
        // Pre-padded partial mtd0 image (e.g., BootROM stub + SBI at 0x11400).
        let mut buf = vec![0xffu8; MTD0_SIZE];
        buf[..stage1_input.len()].copy_from_slice(stage1_input);
        (
            buf,
            "pre-padded Stage-1 image",
            sbi_in.offset..(sbi_in.offset + sbi_in.total_len as usize),
        )
    };

    // 3. Splice live `cfe-v` (0x10570) and primary `NVRAM_DATA` (0x10580).
    let mut cfe_ver_preserved = false;
    if let Some(ver) = live_scan.cfe_ver {
        out[CFE_VER_OFFSET..CFE_VER_OFFSET + CFE_VER_LEN].copy_from_slice(&ver);
        cfe_ver_preserved = true;
    }
    out[NVRAM_PRIMARY_OFFSET..NVRAM_PRIMARY_OFFSET + NVRAM_SIZE].copy_from_slice(&live_nvram.raw);

    // 4. Splice all existing valid `"nVrAmDaT"` mirrors in the candidate image AND
    //    populate any canonical mirror slots (`0x31808..0xd2808`) that sit in erased `0xff` space.
    let mut mirror_targets: Vec<usize> = scan_mtd0_nvram(&out).mirror_offsets;
    for &data_off in CANONICAL_NVRAM_MIRRORS {
        let tag_off = data_off - NVRAM_MIRROR_MAGIC.len();
        let end_off = data_off + NVRAM_SIZE;
        let overlaps_sbi = tag_off < sbi_range.end && end_off > sbi_range.start;
        if !overlaps_sbi
            && end_off <= MTD0_SIZE
            && !mirror_targets.contains(&data_off)
            && out[tag_off..end_off].iter().all(|&b| b == 0xff)
        {
            mirror_targets.push(data_off);
        }
    }
    mirror_targets.sort_unstable();
    mirror_targets.dedup();

    for &data_off in &mirror_targets {
        let tag_off = data_off - NVRAM_MIRROR_MAGIC.len();
        out[tag_off..data_off].copy_from_slice(NVRAM_MIRROR_MAGIC);
        out[data_off..data_off + NVRAM_SIZE].copy_from_slice(&live_nvram.raw);
    }

    // 5. Self-verify prepared 2 MiB image before returning!
    let verified_sbi = find_sbi_header(&out)?;
    let verified_scan = scan_mtd0_nvram(&out);
    let verified_primary = verified_scan
        .primary
        .ok_or_else(|| "Internal error: prepared mtd0 failed primary NVRAM CRC verify".to_string())?;
    if verified_primary.raw != live_nvram.raw {
        return Err("Internal error: prepared mtd0 primary NVRAM mismatch".to_string());
    }
    for &m in &mirror_targets {
        if !verified_scan.mirror_offsets.contains(&m) {
            return Err(format!(
                "Internal error: prepared mtd0 mirror at 0x{m:x} failed CRC verify"
            ));
        }
    }

    let info = Stage1PlanInfo {
        input_kind,
        primary_sbi: verified_sbi,
        nvram_board_id: live_nvram.board_id.clone(),
        nvram_mac: live_nvram.mac_string(),
        nvram_crc: live_nvram.stored_crc,
        cfe_ver_preserved,
        mirrors_updated: mirror_targets,
    };
    Ok((out, info))
}

/// Parse a 128 KiB `mtd12` (`bootflag`) PEB.
pub fn parse_bootflag_block(block: &[u8], block_index: usize) -> Result<BootflagState, String> {
    if block.len() < BOOTFLAG_BTN_OFFSET + BOOTFLAG_BTN_LEN {
        return Err("bootflag block too short".to_string());
    }
    if !block.starts_with(b"eRcOmM") {
        return Err(format!(
            "bootflag block {block_index} missing \"eRcOmM\" magic (got {:02x?})",
            &block[..10.min(block.len())]
        ));
    }
    let try_once = block[7] as char;
    let default_slot = block[8] as char;
    let last_booted = block[9] as char;
    if !matches!(try_once, '0' | '1' | '2')
        || !matches!(default_slot, '1' | '2')
        || !matches!(last_booted, '1' | '2')
    {
        return Err(format!(
            "bootflag block {block_index} has unexpected slot bytes: {:?}/{:?}/{:?}",
            try_once, default_slot, last_booted
        ));
    }
    Ok(BootflagState {
        try_once,
        default_slot,
        last_booted,
        button_flags: [
            block[BOOTFLAG_BTN_OFFSET],
            block[BOOTFLAG_BTN_OFFSET + 1],
            block[BOOTFLAG_BTN_OFFSET + 2],
        ],
        block_index,
    })
}

/// Update ONLY bytes `0..10` (`eRcOmM.<try><def><last>`) of a 128 KiB `mtd12` PEB,
/// strictly preserving bytes `0x100..0x102` (hardware button flags) and all other bytes.
pub fn patch_bootflag_block(orig_peb: &[u8], action: BootflagAction) -> Result<Vec<u8>, String> {
    if orig_peb.len() != PEB_SIZE {
        return Err(format!(
            "bootflag PEB size {} != expected {PEB_SIZE}",
            orig_peb.len()
        ));
    }
    let mut out = orig_peb.to_vec();
    out[0..7].copy_from_slice(BOOTFLAG_MAGIC);
    out[7..10].copy_from_slice(&action.suffix_bytes());

    if out[BOOTFLAG_BTN_OFFSET..BOOTFLAG_BTN_OFFSET + BOOTFLAG_BTN_LEN]
        != orig_peb[BOOTFLAG_BTN_OFFSET..BOOTFLAG_BTN_OFFSET + BOOTFLAG_BTN_LEN]
        || out[10..] != orig_peb[10..]
    {
        return Err("Internal error: bootflag patch altered bytes outside 0..10".to_string());
    }
    Ok(out)
}

/// Encode a standard U-Boot `CONFIG_ENV_REDUNDANT` 16 KiB (`0x4000`) image for Sony G3000T
/// (`g3000t_env` / `g3000t_env_r`) carrying base MAC, `httpd_dhcp=1`, and `g3000t_boot_default=recovery`.
pub fn encode_g3000t_redundant_env(base_mac: Option<[u8; 6]>, flags: u8) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(&[u8], Vec<u8>)> = Vec::new();
    if let Some(m) = base_mac {
        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        );
        entries.push((b"ethaddr", mac.into_bytes()));
    }
    entries.push((b"boot_default", b"recovery".to_vec()));
    entries.push((b"bootcmd", b"bcm_boot".to_vec()));
    entries.push((b"httpd_dhcp", b"1".to_vec()));
    entries.push((b"httpd_dhcp_end", b"192.168.1.199".to_vec()));
    entries.push((b"httpd_dhcp_start", b"192.168.1.100".to_vec()));
    entries.push((b"ipaddr", b"192.168.1.1".to_vec()));
    entries.push((b"loadaddr", b"0x08000000".to_vec()));
    entries.push((b"netmask", b"255.255.255.0".to_vec()));

    let mut buf = vec![0u8; G3000T_ENV_SIZE];
    buf[4] = flags;
    let mut pos = 5usize;
    for (k, v) in entries {
        let needed = k.len() + 1 + v.len() + 1;
        if pos + needed + 1 > buf.len() {
            return Err("G3000T redundant U-Boot env overflow".to_string());
        }
        buf[pos..pos + k.len()].copy_from_slice(k);
        pos += k.len();
        buf[pos] = b'=';
        pos += 1;
        buf[pos..pos + v.len()].copy_from_slice(&v);
        pos += v.len();
        buf[pos] = 0;
        pos += 1;
    }
    let crc = hash::crc32(&buf[5..]);
    buf[0..4].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

/// Volume specification for pure-Rust raw UBI image formatting (`-m 2048 -p 128KiB -s 2048 -O 2048`).
#[derive(Debug, Clone)]
pub struct RawUbiVolumeSpec<'a> {
    pub vol_id: u32,
    pub name: &'a str,
    pub is_static: bool,
    pub reserved_pebs: u32,
    pub data: &'a [u8],
}

const UBI_VTBL_VOL_ID: u32 = 0x7fff_efff;
const UBI_VTBL_RECORD_SIZE: usize = 172;
const UBI_MAX_VOLUMES: usize = 128;

fn build_ubi_ec_hdr(image_seq: u32) -> [u8; 64] {
    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"UBI#");
    hdr[4] = 1; // version
    // ec = 0 at [8..16]
    hdr[16..20].copy_from_slice(&(VID_HDR_OFFSET as u32).to_be_bytes());
    hdr[20..24].copy_from_slice(&(DATA_OFFSET as u32).to_be_bytes());
    hdr[24..28].copy_from_slice(&image_seq.to_be_bytes());
    let crc = bcm_crc32(&hdr[..60]);
    hdr[60..64].copy_from_slice(&crc.to_be_bytes());
    hdr
}

#[allow(clippy::too_many_arguments)]
fn build_ubi_vid_hdr(
    vol_type: u8,
    compat: u8,
    vol_id: u32,
    lnum: u32,
    data_size: u32,
    used_ebs: u32,
    data_crc: u32,
    sqnum: u64,
) -> [u8; 64] {
    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"UBI!");
    hdr[4] = 1; // version
    hdr[5] = vol_type; // 1 = dynamic, 2 = static
    hdr[6] = 0; // copy_flag
    hdr[7] = compat; // 5 = UBI_COMPAT_DELETE for layout vol, 0 for normal
    hdr[8..12].copy_from_slice(&vol_id.to_be_bytes());
    hdr[12..16].copy_from_slice(&lnum.to_be_bytes());
    hdr[16..20].copy_from_slice(&data_size.to_be_bytes());
    hdr[20..24].copy_from_slice(&used_ebs.to_be_bytes());
    hdr[24..28].copy_from_slice(&0u32.to_be_bytes()); // data_pad
    hdr[28..32].copy_from_slice(&data_crc.to_be_bytes());
    hdr[40..48].copy_from_slice(&sqnum.to_be_bytes());
    let crc = bcm_crc32(&hdr[..60]);
    hdr[60..64].copy_from_slice(&crc.to_be_bytes());
    hdr
}

/// Note: Linux UBI `struct ubi_vid_hdr` byte offsets (verified against `include/mtd/ubi-media.h`):
/// - +0x00: magic ("UBI!")
/// - +0x04: version (1)
/// - +0x05: vol_type (1=dynamic, 2=static)
/// - +0x06: copy_flag
/// - +0x07: compat
/// - +0x08: vol_id (be32)
/// - +0x0c: lnum (be32)
/// - +0x10: padding1[4] (0)
/// - +0x14: data_size (be32)
/// - +0x18: used_ebs (be32)
/// - +0x1c: data_pad (be32)
/// - +0x20: data_crc (be32)
/// - +0x24: padding2[4]
/// - +0x28: sqnum (be64)
/// - +0x30: padding3[12]
/// - +0x3c: hdr_crc (be32)
#[allow(clippy::too_many_arguments)]
fn build_ubi_vid_hdr_exact(
    vol_type: u8,
    compat: u8,
    vol_id: u32,
    lnum: u32,
    data_size: u32,
    used_ebs: u32,
    data_crc: u32,
    sqnum: u64,
) -> [u8; 64] {
    let _ = build_ubi_vid_hdr; // keep structure clear
    let mut hdr = [0u8; 64];
    hdr[0..4].copy_from_slice(b"UBI!");
    hdr[4] = 1;
    hdr[5] = vol_type;
    hdr[6] = 0;
    hdr[7] = compat;
    hdr[8..12].copy_from_slice(&vol_id.to_be_bytes());
    hdr[12..16].copy_from_slice(&lnum.to_be_bytes());
    // [16..20] padding1 = 0
    hdr[20..24].copy_from_slice(&data_size.to_be_bytes());
    hdr[24..28].copy_from_slice(&used_ebs.to_be_bytes());
    hdr[28..32].copy_from_slice(&0u32.to_be_bytes());
    hdr[32..36].copy_from_slice(&data_crc.to_be_bytes());
    // [36..40] padding2 = 0
    hdr[40..48].copy_from_slice(&sqnum.to_be_bytes());
    // [48..60] padding3 = 0
    let crc = bcm_crc32(&hdr[..60]);
    hdr[60..64].copy_from_slice(&crc.to_be_bytes());
    hdr
}

/// Format a list of 128 KiB PEBs forming a valid UBI image matching `-m 2048 -p 128KiB -s 2048 -O 2048`
/// (`VID @ 2048`, `DATA @ 4096`, `LEB = 126,976 B`).
///
/// The returned `Vec<[u8; PEB_SIZE]>` contains:
/// - PEB 0 & PEB 1: dual UBI layout volume table (`vol_id = 0x7fffefff`, `lnum = 0, 1`)
/// - PEB 2..: volume data PEBs (static volumes set `used_ebs`, `data_size`, `data_crc`)
/// - Remaining PEBs in the target MTD (when written) receive fresh EC-only headers so Linux UBI
///   sees the full free pool (`avail_eraseblocks`)!
pub fn format_raw_ubi_pebs(
    volumes: &[RawUbiVolumeSpec<'_>],
    image_seq: u32,
) -> Result<Vec<Vec<u8>>, String> {
    let ec_hdr = build_ubi_ec_hdr(image_seq);

    // Build 128-record VTBL (128 * 172 = 22,016 B, padded to LEB_SIZE with 0x00).
    let mut vtbl = vec![0u8; LEB_SIZE];
    for idx in 0..UBI_MAX_VOLUMES {
        let rec_off = idx * UBI_VTBL_RECORD_SIZE;
        let rec = &mut vtbl[rec_off..rec_off + UBI_VTBL_RECORD_SIZE];
        let crc = bcm_crc32(&rec[..168]);
        rec[168..172].copy_from_slice(&crc.to_be_bytes());
    }

    for spec in volumes {
        if spec.vol_id as usize >= UBI_MAX_VOLUMES {
            return Err(format!("Invalid UBI vol_id {}", spec.vol_id));
        }
        if spec.name.is_empty() || spec.name.len() > 127 {
            return Err(format!("Invalid UBI volume name {:?}", spec.name));
        }
        let min_ebs = spec.data.len().div_ceil(LEB_SIZE).max(1) as u32;
        let reserved = spec.reserved_pebs.max(min_ebs);
        let rec_off = (spec.vol_id as usize) * UBI_VTBL_RECORD_SIZE;
        let rec = &mut vtbl[rec_off..rec_off + UBI_VTBL_RECORD_SIZE];
        rec.fill(0);
        rec[0..4].copy_from_slice(&reserved.to_be_bytes());
        rec[4..8].copy_from_slice(&1u32.to_be_bytes()); // alignment = 1
        rec[8..12].copy_from_slice(&0u32.to_be_bytes()); // data_pad = 0
        rec[12] = if spec.is_static { 2 } else { 1 }; // vol_type
        rec[13] = 0; // upd_marker
        rec[14..16].copy_from_slice(&(spec.name.len() as u16).to_be_bytes());
        rec[16..16 + spec.name.len()].copy_from_slice(spec.name.as_bytes());
        let crc = bcm_crc32(&rec[..168]);
        rec[168..172].copy_from_slice(&crc.to_be_bytes());
    }

    let mut pebs = Vec::new();
    let mut sqnum = 1u64;

    // Layout volume PEBs (lnum 0 and 1).
    for lnum in 0u32..2 {
        let mut peb = vec![0xffu8; PEB_SIZE];
        peb[0..64].copy_from_slice(&ec_hdr);
        let vid = build_ubi_vid_hdr_exact(1, 5, UBI_VTBL_VOL_ID, lnum, 0, 0, 0, sqnum);
        sqnum += 1;
        peb[VID_HDR_OFFSET..VID_HDR_OFFSET + 64].copy_from_slice(&vid);
        peb[DATA_OFFSET..DATA_OFFSET + LEB_SIZE].copy_from_slice(&vtbl);
        pebs.push(peb);
    }

    // Data PEBs for each volume.
    for spec in volumes {
        let used_ebs = if spec.data.is_empty() {
            0usize
        } else {
            spec.data.len().div_ceil(LEB_SIZE)
        };
        for lnum in 0..used_ebs {
            let start = lnum * LEB_SIZE;
            let end = (start + LEB_SIZE).min(spec.data.len());
            let chunk = &spec.data[start..end];
            let mut peb = vec![0xffu8; PEB_SIZE];
            peb[0..64].copy_from_slice(&ec_hdr);

            let (vol_type, data_size, used_ebs_field, data_crc) = if spec.is_static {
                let dsz = chunk.len() as u32;
                let dcrc = bcm_crc32(chunk);
                (2u8, dsz, used_ebs as u32, dcrc)
            } else {
                (1u8, 0u32, 0u32, 0u32)
            };
            let vid = build_ubi_vid_hdr_exact(
                vol_type,
                0,
                spec.vol_id,
                lnum as u32,
                data_size,
                used_ebs_field,
                data_crc,
                sqnum,
            );
            sqnum += 1;
            peb[VID_HDR_OFFSET..VID_HDR_OFFSET + 64].copy_from_slice(&vid);
            peb[DATA_OFFSET..DATA_OFFSET + chunk.len()].copy_from_slice(chunk);
            pebs.push(peb);
        }
    }

    Ok(pebs)
}

/// Build an EC-only empty UBI PEB (so unused PEBs in a formatted partition become free UBI pool).
pub fn build_empty_ubi_peb(image_seq: u32) -> Vec<u8> {
    let mut peb = vec![0xffu8; PEB_SIZE];
    peb[0..64].copy_from_slice(&build_ubi_ec_hdr(image_seq));
    peb
}

/// Self-verify a formatted raw UBI image by parsing EC/VID/VTBL CRCs and reconstructing volumes.
pub fn parse_raw_ubi_for_verify(image: &[u8]) -> Result<BTreeMap<String, (u32, Vec<u8>)>, String> {
    if !image.len().is_multiple_of(PEB_SIZE) || image.len() < PEB_SIZE * 2 {
        return Err("Invalid UBI image size".to_string());
    }
    let be32 = |s: &[u8], off: usize| u32::from_be_bytes(s[off..off + 4].try_into().unwrap());
    let be64 = |s: &[u8], off: usize| u64::from_be_bytes(s[off..off + 8].try_into().unwrap());

    let mut blocks: BTreeMap<(u32, u32), (u64, u8, u32, u32, Vec<u8>)> = BTreeMap::new();
    for peb in image.chunks_exact(PEB_SIZE) {
        if !peb.starts_with(b"UBI#") {
            continue;
        }
        if bcm_crc32(&peb[..60]) != be32(peb, 60) {
            return Err("UBI EC header CRC mismatch".to_string());
        }
        let vid_off = be32(peb, 16) as usize;
        let data_off = be32(peb, 20) as usize;
        let vid = &peb[vid_off..vid_off + 64];
        if vid.iter().all(|&b| b == 0xff) {
            continue;
        }
        if !vid.starts_with(b"UBI!") {
            return Err("Invalid UBI VID magic".to_string());
        }
        if bcm_crc32(&vid[..60]) != be32(vid, 60) {
            return Err("UBI VID header CRC mismatch".to_string());
        }
        let vtype = vid[5];
        let vol_id = be32(vid, 8);
        let lnum = be32(vid, 12);
        let data_size = be32(vid, 20);
        let used_ebs = be32(vid, 24);
        let data_crc = be32(vid, 32);
        let sqnum = be64(vid, 40);
        let payload = peb[data_off..].to_vec();
        if vtype == 2 {
            let sz = (data_size as usize).min(payload.len());
            if bcm_crc32(&payload[..sz]) != data_crc {
                return Err(format!(
                    "UBI static data CRC mismatch on vol {vol_id} lnum {lnum}"
                ));
            }
        }
        blocks.insert((vol_id, lnum), (sqnum, vtype, data_size, used_ebs, payload));
    }

    let vtbl = &blocks
        .get(&(UBI_VTBL_VOL_ID, 0))
        .ok_or_else(|| "Missing UBI VTBL".to_string())?
        .4;
    let mut out = BTreeMap::new();
    for (vid_idx, rec) in vtbl
        .chunks_exact(UBI_VTBL_RECORD_SIZE)
        .take(UBI_MAX_VOLUMES)
        .enumerate()
    {
        if bcm_crc32(&rec[..168]) != be32(rec, 168) {
            return Err(format!("UBI VTBL CRC mismatch at record {vid_idx}"));
        }
        let reserved = i32::from_be_bytes(rec[0..4].try_into().unwrap());
        if reserved <= 0 {
            continue;
        }
        let vtype = rec[12];
        let nlen = u16::from_be_bytes(rec[14..16].try_into().unwrap()) as usize;
        let name = std::str::from_utf8(&rec[16..16 + nlen])
            .map_err(|_| "Invalid VTBL name".to_string())?
            .to_string();
        let mut data = Vec::new();
        if vtype == 2 {
            let used = blocks
                .get(&(vid_idx as u32, 0))
                .map(|b| b.3)
                .unwrap_or(0);
            for lnum in 0..used {
                let blk = blocks
                    .get(&(vid_idx as u32, lnum))
                    .ok_or_else(|| format!("Missing static LEB {lnum} for {name}"))?;
                let sz = (blk.2 as usize).min(blk.4.len());
                data.extend_from_slice(&blk.4[..sz]);
            }
        } else {
            for lnum in 0..(reserved as u32) {
                if let Some(blk) = blocks.get(&(vid_idx as u32, lnum)) {
                    data.extend_from_slice(&blk.4);
                }
            }
        }
        out.insert(name, (vid_idx as u32, data));
    }
    Ok(out)
}

/// Build the `cferam1`/`cferam2` UBI PEB sequence containing `filestruct_cfe.bin` (`vol_id=10`, `cferam.000`).
pub fn build_cferam_ubi_pebs(uboot_data: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let filestruct_cfe = filestruct::build_filestruct_cfe(uboot_data)?;
    let reserved = filestruct_cfe.len().div_ceil(LEB_SIZE).max(2) as u32;
    let pebs = format_raw_ubi_pebs(
        &[RawUbiVolumeSpec {
            vol_id: FILESTRUCT_VOL_ID as u32,
            name: G3000T_VOL_NAME_CFE,
            is_static: true,
            reserved_pebs: reserved,
            data: &filestruct_cfe,
        }],
        0x3721_9685,
    )?;
    Ok((filestruct_cfe, pebs))
}

/// Build the `kfs_1` (`mtd8`) OpenWrt U-Boot control UBI PEBs (`g3000t_env`, `g3000t_env_r`, `g3000t_mode`).
pub fn build_kfs1_control_ubi_pebs(base_mac: Option<[u8; 6]>) -> Result<Vec<Vec<u8>>, String> {
    let env0 = encode_g3000t_redundant_env(base_mac, 1)?;
    let env1 = encode_g3000t_redundant_env(base_mac, 0)?;
    let mode = [0u8; 4];
    format_raw_ubi_pebs(
        &[
            RawUbiVolumeSpec {
                vol_id: G3000T_VOL_ID_ENV as u32,
                name: G3000T_VOL_NAME_ENV,
                is_static: false,
                reserved_pebs: 2,
                data: &env0,
            },
            RawUbiVolumeSpec {
                vol_id: G3000T_VOL_ID_ENV_R as u32,
                name: G3000T_VOL_NAME_ENV_R,
                is_static: false,
                reserved_pebs: 2,
                data: &env1,
            },
            RawUbiVolumeSpec {
                vol_id: G3000T_VOL_ID_MODE as u32,
                name: G3000T_VOL_NAME_MODE,
                is_static: false,
                reserved_pebs: 2,
                data: &mode,
            },
        ],
        0x6858_0001,
    )
}

#[cfg(target_os = "linux")]
pub mod live {
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::Path;

    use serde::Serialize;

    use super::*;
    use crate::board::BoardProfile;
    use crate::display::format_size;
    use crate::image;
    use crate::install::kernel_release;
    use crate::mtd::{self, MtdDevice};
    use crate::ubi;

    #[derive(Debug, Clone, Serialize)]
    pub struct G3000tInstallReport {
        pub ok: bool,
        pub message: String,
        pub board: String,
        pub uboot_size: usize,
        pub uboot_sha256: String,
        pub uboot_banner: String,
        pub uboot_model: Option<String>,
        pub filestruct_cfe_size: usize,
        pub filestruct_cfe_sha256: String,
        pub stage1_flashed: bool,
        pub stage1_sha256: Option<String>,
        pub nvram_board_id: String,
        pub nvram_mirrors: usize,
        pub cferam2_method: String,
        pub cferam1_method: String,
        pub kfs1_seeded: bool,
        pub mtd0_backup_path: String,
        pub mtd0_backup_sha256: String,
        pub mtd2_backup_path: String,
        pub mtd2_backup_sha256: String,
        pub mtd12_backup_path: String,
        pub mtd12_backup_sha256: String,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct BootflagReport {
        pub ok: bool,
        pub message: String,
        pub old_magic: String,
        pub new_magic: String,
        pub button_flags_hex: String,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct G3000tSimpleReport {
        pub ok: bool,
        pub message: String,
    }

    pub fn backup_exists() -> bool {
        Path::new(G3000T_MTD0_BACKUP_PATH).is_file()
            || Path::new(G3000T_MTD2_BACKUP_PATH).is_file()
            || Path::new(G3000T_MTD12_BACKUP_PATH).is_file()
    }

    fn require_root() -> Result<(), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("This operation requires root privileges".to_string());
        }
        Ok(())
    }

    fn write_backup_file(path: &str, data: &[u8]) -> Result<String, String> {
        let mut file =
            File::create(path).map_err(|e| format!("Creating backup {path} failed: {e}"))?;
        file.write_all(data)
            .map_err(|e| format!("Writing backup {path} failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("Syncing backup {path} failed: {e}"))?;
        let meta = fs::metadata(path).map_err(|e| format!("Stat backup {path} failed: {e}"))?;
        if meta.len() != data.len() as u64 {
            return Err(format!(
                "Backup {path} size mismatch: wrote {}, expected {}",
                meta.len(),
                data.len()
            ));
        }
        Ok(hash::sha256_hex(data))
    }

    /// Read-only inspection of Broadcom SoC OTP secure-boot status.
    /// NEVER writes to `/dev/otp` or any OTP register.
    pub fn check_otp_status() -> OtpStatus {
        // 1. Check Broadcom proc/sysfs OTP status files if exposed by stock kernel.
        for path in [
            "/proc/brcm/otp",
            "/sys/kernel/debug/otp/mode",
            "/sys/firmware/devicetree/base/brcm_otp_mode",
        ] {
            if let Ok(text) = fs::read_to_string(path) {
                let lower = text.to_ascii_lowercase();
                if lower.contains("mfg") || lower.contains("fld") || lower.contains("secure") {
                    if !lower.contains("unsecure") && !lower.contains("non-secure") {
                        return OtpStatus::VerifiedSecure(format!(
                            "{path} reports secure OTP mode ({})",
                            text.trim()
                        ));
                    }
                }
                if lower.contains("unsecure") || lower.contains("non-secure") {
                    return OtpStatus::VerifiedUnsecure(format!(
                        "{path} reports unsecure OTP mode"
                    ));
                }
            }
        }

        // 2. Check /sys/firmware/devicetree/base for secure-boot / sotp-key indicators.
        let dt_base = Path::new("/sys/firmware/devicetree/base");
        if dt_base.exists() {
            if dt_base.join("brcm_sotp").exists() || dt_base.join("brcm_sec_mode").exists() {
                if let Ok(raw) = fs::read(dt_base.join("brcm_sec_mode"))
                    && raw.iter().any(|&b| b != 0)
                {
                    return OtpStatus::VerifiedSecure(
                        "Device Tree /brcm_sec_mode indicates secure OTP".to_string(),
                    );
                }
            }
        }

        // 3. Check whether /dev/otp exists (Broadcom chardev uses vendor ioctls, not plain read).
        if Path::new("/dev/otp").exists() {
            return OtpStatus::Unverified(
                "/dev/otp present (ioctl-only Broadcom driver; confirm unsecure OTP via `otpcfg get mode` or pass --force-otp-unverified)"
                    .to_string(),
            );
        }

        OtpStatus::Unverified(
            "/dev/otp not exposed; cannot cryptographically confirm SoC OTP unsecure state automatically (pass --force-otp-unverified after verifying)"
                .to_string(),
        )
    }

    fn verify_g3000t_nand_geometry(dev: &MtdDevice) -> Result<(), String> {
        if dev.erase_size != PEB_SIZE as u64 || dev.write_size != PAGE_SIZE as u64 || !dev.is_nand()
        {
            return Err(format!(
                "{} ({}) does not match Sony G3000T NAND geometry (expected erase=128KiB page=2048B NAND; got erase={} page={} type={})",
                dev.partition.path.display(),
                dev.partition.name,
                dev.erase_size,
                dev.write_size,
                dev.mtd_type
            ));
        }
        Ok(())
    }

    fn read_mtd_full(dev: &MtdDevice) -> Result<Vec<u8>, String> {
        let size = dev.partition.size as usize;
        let mut buf = vec![0xffu8; size];
        let peb_count = size / PEB_SIZE;
        for peb_idx in 0..peb_count {
            let off = (peb_idx * PEB_SIZE) as u64;
            if dev.is_bad(off).unwrap_or(false) {
                continue;
            }
            dev.read_exact_at(off, &mut buf[peb_idx * PEB_SIZE..(peb_idx + 1) * PEB_SIZE])
                .map_err(|e| {
                    format!(
                        "Reading {} ({}) PEB {peb_idx} failed: {e}",
                        dev.partition.path.display(),
                        dev.partition.name
                    )
                })?;
        }
        Ok(buf)
    }

    /// Write a contiguous buffer (`len <= partition.size`, multiple of PEB_SIZE) into an MTD,
    /// requiring every PEB in `0..peb_count` to be good (for fixed-offset `mtd0`) and
    /// verifying SHA-256 readback of every PEB!
    fn write_mtd_fixed_pebs_verified(dev: &MtdDevice, image: &[u8]) -> Result<String, String> {
        assert_writable_g3000t_mtd(&dev.partition.name)?;
        verify_g3000t_nand_geometry(dev)?;
        if image.len() as u64 != dev.partition.size || !image.len().is_multiple_of(PEB_SIZE) {
            return Err(format!(
                "Image size {} does not match {} ({}) size {}",
                image.len(),
                dev.partition.path.display(),
                dev.partition.name,
                dev.partition.size
            ));
        }
        let peb_count = image.len() / PEB_SIZE;
        for peb_idx in 0..peb_count {
            dev.check_eraseblock_good((peb_idx * PEB_SIZE) as u64)?;
        }
        let mut hasher = hash::Sha256::new();
        for peb_idx in 0..peb_count {
            let off = (peb_idx * PEB_SIZE) as u64;
            let expected = &image[peb_idx * PEB_SIZE..(peb_idx + 1) * PEB_SIZE];
            dev.write_eraseblock(off, expected).map_err(|e| {
                format!(
                    "Writing {} ({}) PEB {peb_idx} @ 0x{off:x} failed: {e}",
                    dev.partition.path.display(),
                    dev.partition.name
                )
            })?;
            let mut rb = vec![0u8; PEB_SIZE];
            dev.read_exact_at(off, &mut rb)
                .map_err(|e| format!("SHA-256 readback PEB {peb_idx} failed: {e}"))?;
            if hash::sha256(&rb) != hash::sha256(expected) {
                return Err(format!(
                    "PEB {peb_idx} SHA-256 readback mismatch on {} ({})",
                    dev.partition.path.display(),
                    dev.partition.name
                ));
            }
            hasher.update(&rb);
        }
        Ok(hash::hex_lower(&hasher.finalize()))
    }

    /// Write raw UBI PEBs (plus EC-only free PEBs across the rest of the MTD) skipping bad PEBs
    /// via `MEMGETBADBLOCK` and readback SHA-256 verifying every written PEB.
    fn write_raw_ubi_to_mtd(
        dev: &MtdDevice,
        data_pebs: &[Vec<u8>],
        image_seq: u32,
        fill_free_ec: bool,
    ) -> Result<usize, String> {
        assert_writable_g3000t_mtd(&dev.partition.name)?;
        verify_g3000t_nand_geometry(dev)?;
        let total_pebs = (dev.partition.size as usize) / PEB_SIZE;

        let mut good_pebs = Vec::new();
        for idx in 0..total_pebs {
            let off = (idx * PEB_SIZE) as u64;
            match dev.is_bad(off) {
                Ok(false) => good_pebs.push(idx),
                Ok(true) => continue,
                Err(e) => {
                    return Err(format!(
                        "MEMGETBADBLOCK failed on {} PEB {idx}: {e}",
                        dev.partition.path.display()
                    ));
                }
            }
        }
        if good_pebs.len() < data_pebs.len() {
            return Err(format!(
                "{} ({}) has only {} good PEBs; need at least {}",
                dev.partition.path.display(),
                dev.partition.name,
                good_pebs.len(),
                data_pebs.len()
            ));
        }

        let empty_ec = build_empty_ubi_peb(image_seq);
        let mut written = 0usize;
        for (slot, &peb_idx) in good_pebs.iter().enumerate() {
            let off = (peb_idx * PEB_SIZE) as u64;
            let peb_bytes = if slot < data_pebs.len() {
                &data_pebs[slot]
            } else if fill_free_ec {
                &empty_ec
            } else {
                break;
            };
            dev.write_eraseblock(off, peb_bytes).map_err(|e| {
                format!(
                    "Writing UBI PEB {peb_idx} on {} ({}) failed: {e}",
                    dev.partition.path.display(),
                    dev.partition.name
                )
            })?;
            let mut rb = vec![0u8; PEB_SIZE];
            dev.read_exact_at(off, &mut rb)
                .map_err(|e| format!("Readback verify PEB {peb_idx} failed: {e}"))?;
            if hash::sha256(&rb) != hash::sha256(peb_bytes) {
                return Err(format!(
                    "UBI PEB {peb_idx} SHA-256 mismatch on {} ({})",
                    dev.partition.path.display(),
                    dev.partition.name
                ));
            }
            written += 1;
        }
        Ok(written)
    }

    fn read_bootflag_live(dev: &MtdDevice) -> Result<(BootflagState, Vec<u8>), String> {
        verify_g3000t_nand_geometry(dev)?;
        let peb_count = (dev.partition.size as usize) / PEB_SIZE;
        for peb_idx in 0..peb_count {
            let off = (peb_idx * PEB_SIZE) as u64;
            if dev.is_bad(off).unwrap_or(true) {
                continue;
            }
            let mut buf = vec![0u8; PEB_SIZE];
            dev.read_exact_at(off, &mut buf)
                .map_err(|e| format!("Reading bootflag PEB {peb_idx} failed: {e}"))?;
            if let Ok(state) = parse_bootflag_block(&buf, peb_idx) {
                return Ok((state, buf));
            }
        }
        Err("No valid \"eRcOmM\" bootflag block found in mtd12".to_string())
    }

    /// Read-only full diagnostic check for Sony NSD-G3000T.
    pub fn check_system() -> Result<String, String> {
        let mut out = String::new();
        let euid = unsafe { libc::geteuid() };
        out.push_str(&format!(
            "board: {}\nkernel: {}\nuid: {euid}\n",
            BoardProfile::SonyG3000t.display_name(),
            kernel_release().unwrap_or_else(|| "unknown".to_string())
        ));

        let all_mtd =
            mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let physical = mtd::physical_partitions(&all_mtd);
        let gluebi_count = all_mtd.len() - physical.len();
        out.push_str(&format!(
            "physical MTD partitions: {} (skipped {gluebi_count} gluebi)\n",
            physical.len()
        ));
        for p in &physical {
            let lock_tag = if HARD_LOCKED_MTDS.contains(&p.name.as_str()) {
                " [LOCKED]"
            } else if ALLOWED_WRITE_MTDS.contains(&p.name.as_str()) {
                " [migration-target]"
            } else {
                ""
            };
            out.push_str(&format!(
                "  mtd{}: \"{}\" size={} erase={} writable={}{lock_tag}\n",
                p.index,
                p.name,
                format_size(p.size),
                format_size(p.erase_size),
                if p.writeable() { "yes" } else { "no" }
            ));
        }

        // Inspect mtd0 cferom + NVRAM_DATA + mirrors.
        match mtd::find_named_physical(&all_mtd, "cferom") {
            Ok(cferom) => {
                out.push_str(&format!(
                    "mtd0 (cferom) writable: {}\n",
                    if cferom.writeable() { "yes" } else { "no" }
                ));
                match MtdDevice::open_readonly(cferom) {
                    Ok(dev) => match read_mtd_full(&dev) {
                        Ok(raw) => {
                            let scan = scan_mtd0_nvram(&raw);
                            if let Some(ver) = scan.cfe_ver {
                                out.push_str(&format!(
                                    "cfe-v @ 0x010570: {:02x?}\n",
                                    &ver
                                ));
                            } else {
                                out.push_str("cfe-v @ 0x010570: not found\n");
                            }
                            if let Some(nv) = &scan.primary {
                                out.push_str(&format!(
                                    "NVRAM_DATA @ 0x010580: ver={} board_id=\"{}\" num_macs={} mac={} crc=0x{:08x} (VALID)\n",
                                    nv.version,
                                    nv.board_id,
                                    nv.num_mac_addrs,
                                    nv.mac_string(),
                                    nv.stored_crc
                                ));
                            } else {
                                out.push_str("NVRAM_DATA @ 0x010580: INVALID or missing\n");
                            }
                            let m_list: Vec<String> = scan
                                .mirror_offsets
                                .iter()
                                .map(|o| format!("0x{o:06x}"))
                                .collect();
                            out.push_str(&format!(
                                "nVrAmDaT mirrors ({}): {}\n",
                                scan.mirror_offsets.len(),
                                if m_list.is_empty() {
                                    "none".to_string()
                                } else {
                                    m_list.join(", ")
                                }
                            ));
                            match find_sbi_header(&raw) {
                                Ok(sbi) => out.push_str(&format!(
                                    "mtd0 SBI header: offset=0x{:06x} len=0x{:x} crc=0x{:08x} (VALID)\n",
                                    sbi.offset, sbi.total_len, sbi.hdr_crc
                                )),
                                Err(e) => out.push_str(&format!("mtd0 SBI header: {e}\n")),
                            }
                        }
                        Err(e) => out.push_str(&format!("mtd0 read: ERROR: {e}\n")),
                    },
                    Err(e) => out.push_str(&format!("mtd0 open: ERROR: {e}\n")),
                }
            }
            Err(e) => out.push_str(&format!("cferom: ERROR: {e}\n")),
        }

        // Inspect mtd12 bootflag.
        match mtd::find_named_physical(&all_mtd, "bootflag") {
            Ok(bf) => match MtdDevice::open_readonly(bf) {
                Ok(dev) => match read_bootflag_live(&dev) {
                    Ok((state, _)) => out.push_str(&format!(
                        "bootflag (mtd12 blk {}): {} (try_once='{}', default='{}', last_booted='{}', btn_flags=[{:02x},{:02x},{:02x}])\n",
                        state.block_index,
                        state.magic_string(),
                        state.try_once,
                        state.default_slot,
                        state.last_booted,
                        state.button_flags[0],
                        state.button_flags[1],
                        state.button_flags[2]
                    )),
                    Err(e) => out.push_str(&format!("bootflag parse: ERROR: {e}\n")),
                },
                Err(e) => out.push_str(&format!("bootflag open: ERROR: {e}\n")),
            },
            Err(e) => out.push_str(&format!("bootflag: ERROR: {e}\n")),
        }

        // OTP status check.
        match check_otp_status() {
            OtpStatus::VerifiedUnsecure(m) => out.push_str(&format!("SoC OTP status: UNSECURE ({m})\n")),
            OtpStatus::VerifiedSecure(m) => out.push_str(&format!("SoC OTP status: SECURE ({m})\n")),
            OtpStatus::Unverified(m) => out.push_str(&format!("SoC OTP status: UNVERIFIED ({m})\n")),
        }

        // All attached UBI devices (`ubi0..ubi17`).
        match ubi::discover_all_ubi() {
            Ok(devs) => {
                out.push_str(&format!("attached UBI devices: {}\n", devs.len()));
                for d in devs {
                    let mtd_str = d
                        .info
                        .mtd_num
                        .map(|n| format!("mtd{n}"))
                        .unwrap_or_else(|| "unknown".to_string());
                    out.push_str(&format!(
                        "  ubi{} ({mtd_str}): leb={} avail_pebs={} total_pebs={} bad_pebs={}\n",
                        d.dev_index,
                        format_size(d.info.leb_size),
                        d.info.avail_eraseblocks,
                        d.info.total_eraseblocks,
                        d.info.bad_peb_count
                    ));
                    for v in d.volumes {
                        out.push_str(&format!(
                            "    ubi{}_{}: \"{}\" type={} data={} reserved_ebs={}\n",
                            d.dev_index,
                            v.vol_id,
                            v.name,
                            v.vol_type,
                            format_size(v.data_bytes),
                            v.reserved_ebs
                        ));
                    }
                }
            }
            Err(e) => out.push_str(&format!("UBI discovery: ERROR: {e}\n")),
        }

        Ok(out)
    }

    pub fn dry_run(
        uboot: Option<&[u8]>,
        stage1: Option<&[u8]>,
        force_otp_unverified: bool,
    ) -> Result<String, String> {
        let mut out = String::new();
        out.push_str("board: Sony NSD-G3000T (BCM68580_B0)\n");

        if let Some(data) = uboot {
            let img = image::validate_uboot_for_board(data, BoardProfile::SonyG3000t)?;
            let (fs_cfe, pebs) = build_cferam_ubi_pebs(data)?;
            out.push_str(&format!(
                "u-boot.bin: OK ({}, sha256={}, banner=\"{}\", model={:?})\n",
                format_size(img.size as u64),
                img.sha256,
                img.banner,
                img.model
            ));
            out.push_str(&format!(
                "filestruct_cfe.bin: OK ({} B -> {} UBI PEBs, vol_id={FILESTRUCT_VOL_ID})\n",
                fs_cfe.len(),
                pebs.len()
            ));
        }

        let all_mtd =
            mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let cferom_part = mtd::find_named_physical(&all_mtd, "cferom")?;
        let cferom_dev = MtdDevice::open_readonly(cferom_part)
            .map_err(|e| format!("Opening cferom read-only failed: {e}"))?;
        verify_g3000t_nand_geometry(&cferom_dev)?;
        let live_mtd0 = read_mtd_full(&cferom_dev)?;
        let scan = scan_mtd0_nvram(&live_mtd0);
        let nv = scan
            .primary
            .as_ref()
            .ok_or_else(|| "mtd0 missing CRC-valid primary NVRAM_DATA @ 0x010580".to_string())?;
        out.push_str(&format!(
            "mtd0 NVRAM: OK (board_id=\"{}\", mac={}, mirrors={})\n",
            nv.board_id,
            nv.mac_string(),
            scan.mirror_offsets.len()
        ));

        if let Some(s1) = stage1 {
            match check_otp_status() {
                OtpStatus::VerifiedSecure(reason) => {
                    return Err(format!("Refusing Stage-1 dry-run: {reason}"));
                }
                OtpStatus::Unverified(reason) if !force_otp_unverified => {
                    return Err(format!(
                        "OTP mode unverified: {reason}. Pass --force-otp-unverified to acknowledge."
                    ));
                }
                OtpStatus::Unverified(reason) => {
                    out.push_str(&format!(
                        "OTP check: overridden via --force-otp-unverified ({reason})\n"
                    ));
                }
                OtpStatus::VerifiedUnsecure(reason) => {
                    out.push_str(&format!("OTP check: OK ({reason})\n"));
                }
            }
            let (_, plan) = prepare_stage1_mtd0(&live_mtd0, s1)?;
            out.push_str(&format!(
                "stage1 mtd0 plan: OK ({}, SBI @ 0x{:06x} len=0x{:x}, spliced NVRAM board=\"{}\" crc=0x{:08x}, mirrors={})\n",
                plan.input_kind,
                plan.primary_sbi.offset,
                plan.primary_sbi.total_len,
                plan.nvram_board_id,
                plan.nvram_crc,
                plan.mirrors_updated.len()
            ));
        }

        let kfs1_part = mtd::find_named_physical(&all_mtd, "kfs_1")?;
        if let Ok(devs) = ubi::discover_all_ubi() {
            for d in devs {
                if d.info.mtd_num == Some(kfs1_part.index) && ubi::is_ubi_device_mounted(d.dev_index)
                {
                    return Err(format!(
                        "mtd{} (kfs_1) is currently mounted via ubi{}! Boot from stock slot 2 (kfs_2) before migrating kfs_1.",
                        kfs1_part.index, d.dev_index
                    ));
                }
            }
        }
        out.push_str("kfs_1 (mtd8) check: OK (not mounted; stock 2024 kfs_2/lib_2 untouched)\n");
        out.push_str("dry-run complete: no flash or UBI changes were made\n");
        Ok(out)
    }

    /// Update a `cferam1`/`cferam2` partition with `filestruct_cfe.bin` (`vol_id=10`),
    /// using live `UBI_IOCVOLUP` if attached with `vol_id=10`, or raw UBI format otherwise.
    fn write_cferam_partition(
        part: &mtd::Partition,
        filestruct_cfe: &[u8],
        ubi_pebs: &[Vec<u8>],
    ) -> Result<String, String> {
        assert_writable_g3000t_mtd(&part.name)?;
        if let Ok(devs) = ubi::discover_all_ubi() {
            if let Some(d) = devs.into_iter().find(|d| d.info.mtd_num == Some(part.index)) {
                if d.volumes.iter().any(|v| v.vol_id == FILESTRUCT_VOL_ID) {
                    let sha = ubi::update_existing_vol_and_verify(
                        d.dev_index,
                        FILESTRUCT_VOL_ID,
                        G3000T_VOL_NAME_CFE,
                        filestruct_cfe,
                    )?;
                    return Ok(format!(
                        "UBI_IOCVOLUP on ubi{}_{FILESTRUCT_VOL_ID} (sha256={sha})",
                        d.dev_index
                    ));
                }
                ubi::detach_ubi_device(d.dev_index)?;
            }
        }
        let dev = MtdDevice::open(part.clone())
            .map_err(|e| format!("Opening {} ({}) RW failed: {e}", part.path.display(), part.name))?;
        let written = write_raw_ubi_to_mtd(&dev, ubi_pebs, 0x3721_9685, false)?;
        Ok(format!(
            "raw UBI format ({written} PEBs written & SHA-256 verified)"
        ))
    }

    /// Full Sony NSD-G3000T in-system migration:
    /// - Validates `u-boot.bin` strictly for BCM6858 / Sony G3000T.
    /// - Optionally validates & splices live NVRAM into Stage-1 (`mtd0`).
    /// - Backs up & `fsync`s `mtd0`, `mtd2`, and `mtd12` before any erase.
    /// - Writes `filestruct_cfe.bin` (`cferam.000`, `vol_id=10`) to `mtd3` (`cferam2`) first, then `mtd2` (`cferam1`).
    /// - Formats `mtd8` (`kfs_1`) with `g3000t_env`, `g3000t_env_r`, and `g3000t_mode`.
    /// - If `stage1` is supplied, writes & PEB SHA-256 verifies `mtd0`.
    pub fn install(
        uboot: &[u8],
        stage1: Option<&[u8]>,
        force_otp_unverified: bool,
    ) -> Result<G3000tInstallReport, String> {
        require_root()?;
        let img = image::validate_uboot_for_board(uboot, BoardProfile::SonyG3000t)?;

        let all_mtd =
            mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let mtd0_part = mtd::find_named_physical(&all_mtd, "cferom")?;
        let mtd2_part = mtd::find_named_physical(&all_mtd, "cferam1")?;
        let mtd3_part = mtd::find_named_physical(&all_mtd, "cferam2")?;
        let mtd8_part = mtd::find_named_physical(&all_mtd, "kfs_1")?;
        let mtd12_part = mtd::find_named_physical(&all_mtd, "bootflag")?;

        for p in [&mtd2_part, &mtd3_part, &mtd8_part] {
            assert_writable_g3000t_mtd(&p.name)?;
            if !p.writeable() {
                return Err(format!(
                    "{} ({}) is read-only (MTD_WRITEABLE clear)",
                    p.path.display(),
                    p.name
                ));
            }
        }
        if stage1.is_some() && !mtd0_part.writeable() {
            return Err(format!(
                "{} (cferom) is read-only (MTD_WRITEABLE clear); cannot flash Stage-1",
                mtd0_part.path.display()
            ));
        }

        // Refuse if kfs_1 (mtd8) is currently mounted as active rootfs!
        if let Ok(devs) = ubi::discover_all_ubi() {
            for d in devs {
                if d.info.mtd_num == Some(mtd8_part.index) {
                    if ubi::is_ubi_device_mounted(d.dev_index) {
                        return Err(format!(
                            "Refusing to format mtd{} (kfs_1): currently mounted via ubi{}! Boot from stock slot 2 (kfs_2) first.",
                            mtd8_part.index, d.dev_index
                        ));
                    }
                    ubi::detach_ubi_device(d.dev_index)?;
                }
            }
        }

        // Read & verify live mtd0, mtd2, mtd12 BEFORE erasing anything.
        let mtd0_ro = MtdDevice::open_readonly(mtd0_part.clone())
            .map_err(|e| format!("Opening mtd0 read-only failed: {e}"))?;
        verify_g3000t_nand_geometry(&mtd0_ro)?;
        let live_mtd0 = read_mtd_full(&mtd0_ro)?;
        drop(mtd0_ro);

        let live_scan = scan_mtd0_nvram(&live_mtd0);
        let live_nvram = live_scan
            .primary
            .as_ref()
            .ok_or_else(|| "Live mtd0 has no CRC-valid primary NVRAM_DATA @ 0x010580".to_string())?;

        // Prepare Stage-1 if requested (checking OTP gate FIRST!).
        let prepared_stage1 = if let Some(s1_bytes) = stage1 {
            match check_otp_status() {
                OtpStatus::VerifiedSecure(reason) => {
                    return Err(format!(
                        "HARD REFUSAL: SoC OTP is secure ({reason}); refusing to flash unsecure Stage-1 to mtd0"
                    ));
                }
                OtpStatus::Unverified(reason) if !force_otp_unverified => {
                    return Err(format!(
                        "Refusing Stage-1 flash to mtd0 because SoC OTP unsecure status could not be automatically verified ({reason}). Verify OTP first and pass --force-otp-unverified (or check the UI acknowledgement)."
                    ));
                }
                OtpStatus::VerifiedUnsecure(_) | OtpStatus::Unverified(_) => {}
            }
            Some(prepare_stage1_mtd0(&live_mtd0, s1_bytes)?)
        } else {
            None
        };

        let mtd2_ro = MtdDevice::open_readonly(mtd2_part.clone())
            .map_err(|e| format!("Opening mtd2 read-only failed: {e}"))?;
        let live_mtd2 = read_mtd_full(&mtd2_ro)?;
        drop(mtd2_ro);

        let mtd12_ro = MtdDevice::open_readonly(mtd12_part.clone())
            .map_err(|e| format!("Opening mtd12 read-only failed: {e}"))?;
        let live_mtd12 = read_mtd_full(&mtd12_ro)?;
        drop(mtd12_ro);

        // Build & self-verify filestruct_cfe.bin and kfs_1 control UBI BEFORE touching flash.
        let (filestruct_cfe, cferam_pebs) = build_cferam_ubi_pebs(uboot)?;
        let kfs1_pebs = build_kfs1_control_ubi_pebs(Some(live_nvram.base_mac))?;
        let filestruct_cfe_sha256 = hash::sha256_hex(&filestruct_cfe);

        // Save and fsync all 3 backups before erasing a single block!
        let mtd0_backup_sha256 = write_backup_file(G3000T_MTD0_BACKUP_PATH, &live_mtd0)?;
        let mtd2_backup_sha256 = write_backup_file(G3000T_MTD2_BACKUP_PATH, &live_mtd2)?;
        let mtd12_backup_sha256 = write_backup_file(G3000T_MTD12_BACKUP_PATH, &live_mtd12)?;

        // Step A: Write `filestruct_cfe.bin` to `mtd3` (`cferam2`) FIRST, then `mtd2` (`cferam1`).
        let cferam2_method = write_cferam_partition(&mtd3_part, &filestruct_cfe, &cferam_pebs)?;
        let cferam1_method = write_cferam_partition(&mtd2_part, &filestruct_cfe, &cferam_pebs)?;

        // Step B: Prepare `mtd8` (`kfs_1`) with `g3000t_env`, `g3000t_env_r`, `g3000t_mode`.
        let mtd8_rw = MtdDevice::open(mtd8_part.clone())
            .map_err(|e| format!("Opening mtd8 (kfs_1) RW failed: {e}"))?;
        let _kfs1_written = write_raw_ubi_to_mtd(&mtd8_rw, &kfs1_pebs, 0x6858_0001, true)?;
        drop(mtd8_rw);

        // Step C: If Stage-1 supplied, write & PEB SHA-256 verify `mtd0`.
        let (stage1_flashed, stage1_sha256, mirrors_count) =
            if let Some((mtd0_img, plan_info)) = prepared_stage1 {
                let mtd0_rw = MtdDevice::open(mtd0_part)
                    .map_err(|e| format!("Opening mtd0 (cferom) RW failed: {e}"))?;
                let sha = write_mtd_fixed_pebs_verified(&mtd0_rw, &mtd0_img)?;
                (true, Some(sha), plan_info.mirrors_updated.len())
            } else {
                (false, None, live_scan.mirror_offsets.len())
            };

        unsafe { libc::sync() };

        let message = format!(
            "Sony NSD-G3000T migration complete! U-Boot {} ({}) packed into filestruct_cfe.bin ({} B) \
             and written to cferam2 then cferam1; kfs_1 seeded with g3000t_env/g3000t_env_r/g3000t_mode; \
             Stage-1 mtd0 {}; stock 2024 kfs_2/lib_2/protect/flash_map untouched. \
             Backups saved to /tmp/g3000t-mtd{{0,2,12}}-backup.bin.",
            format_size(img.size as u64),
            img.banner,
            filestruct_cfe.len(),
            if stage1_flashed {
                "flashed & PEB SHA-256 verified with live NVRAM preserved"
            } else {
                "left unchanged (no --stage1 supplied)"
            }
        );

        Ok(G3000tInstallReport {
            ok: true,
            message,
            board: BoardProfile::SonyG3000t.cli_id().to_string(),
            uboot_size: img.size,
            uboot_sha256: img.sha256,
            uboot_banner: img.banner,
            uboot_model: img.model,
            filestruct_cfe_size: filestruct_cfe.len(),
            filestruct_cfe_sha256,
            stage1_flashed,
            stage1_sha256,
            nvram_board_id: live_nvram.board_id.clone(),
            nvram_mirrors: mirrors_count,
            cferam2_method,
            cferam1_method,
            kfs1_seeded: true,
            mtd0_backup_path: G3000T_MTD0_BACKUP_PATH.to_string(),
            mtd0_backup_sha256,
            mtd2_backup_path: G3000T_MTD2_BACKUP_PATH.to_string(),
            mtd2_backup_sha256,
            mtd12_backup_path: G3000T_MTD12_BACKUP_PATH.to_string(),
            mtd12_backup_sha256,
        })
    }

    /// Safely update `mtd12` (`bootflag`) bytes `7..9` while strictly preserving `0x100..0x102`.
    pub fn set_bootflag(action: BootflagAction) -> Result<BootflagReport, String> {
        require_root()?;
        let all_mtd =
            mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let bf_part = mtd::find_named_physical(&all_mtd, "bootflag")?;
        assert_writable_g3000t_mtd(&bf_part.name)?;
        if !bf_part.writeable() {
            return Err(format!(
                "{} (bootflag) is read-only",
                bf_part.path.display()
            ));
        }
        let dev = MtdDevice::open(bf_part)
            .map_err(|e| format!("Opening bootflag RW failed: {e}"))?;
        let (old_state, orig_peb) = read_bootflag_live(&dev)?;
        let patched = patch_bootflag_block(&orig_peb, action)?;

        if !Path::new(G3000T_MTD12_BACKUP_PATH).is_file() {
            let full = read_mtd_full(&dev)?;
            let _ = write_backup_file(G3000T_MTD12_BACKUP_PATH, &full);
        }

        let off = (old_state.block_index * PEB_SIZE) as u64;
        dev.write_eraseblock(off, &patched)
            .map_err(|e| format!("Writing bootflag block {} failed: {e}", old_state.block_index))?;
        let new_state = parse_bootflag_block(&patched, old_state.block_index)?;
        unsafe { libc::sync() };

        Ok(BootflagReport {
            ok: true,
            message: format!(
                "Updated mtd12 bootflag (PEB {}) {} -> {} (preserved 0x100..0x102 = {:02x}{:02x}{:02x}, 128 KiB readback verified)",
                old_state.block_index,
                old_state.magic_string(),
                new_state.magic_string(),
                new_state.button_flags[0],
                new_state.button_flags[1],
                new_state.button_flags[2],
            ),
            old_magic: old_state.magic_string(),
            new_magic: new_state.magic_string(),
            button_flags_hex: format!(
                "{:02x}{:02x}{:02x}",
                new_state.button_flags[0],
                new_state.button_flags[1],
                new_state.button_flags[2]
            ),
        })
    }

    /// Restore backed-up `mtd0`, `mtd2`, and `mtd12` (or set `mtd12` to `eRcOmM.022`) with verification.
    pub fn rollback() -> Result<G3000tSimpleReport, String> {
        require_root()?;
        let all_mtd =
            mtd::discover_partitions().map_err(|e| format!("Reading /proc/mtd failed: {e}"))?;
        let mut steps = Vec::new();

        // 1. Restore mtd2 (cferam1) if backup exists.
        if Path::new(G3000T_MTD2_BACKUP_PATH).is_file() {
            let bak2 = fs::read(G3000T_MTD2_BACKUP_PATH)
                .map_err(|e| format!("Reading {G3000T_MTD2_BACKUP_PATH} failed: {e}"))?;
            let mtd2_part = mtd::find_named_physical(&all_mtd, "cferam1")?;
            if let Ok(devs) = ubi::discover_all_ubi()
                && let Some(d) = devs.into_iter().find(|d| d.info.mtd_num == Some(mtd2_part.index))
            {
                ubi::detach_ubi_device(d.dev_index)?;
            }
            let dev2 = MtdDevice::open(mtd2_part)
                .map_err(|e| format!("Opening mtd2 RW failed: {e}"))?;
            let sha = write_mtd_fixed_pebs_verified(&dev2, &bak2)?;
            steps.push(format!("mtd2 restored (sha256={sha})"));
        }

        // 2. Restore mtd0 (cferom) if backup exists (verifying NVRAM + SBI before writing!).
        if Path::new(G3000T_MTD0_BACKUP_PATH).is_file() {
            let bak0 = fs::read(G3000T_MTD0_BACKUP_PATH)
                .map_err(|e| format!("Reading {G3000T_MTD0_BACKUP_PATH} failed: {e}"))?;
            if bak0.len() != MTD0_SIZE {
                return Err(format!(
                    "Backup {G3000T_MTD0_BACKUP_PATH} has invalid size {} (expected {MTD0_SIZE})",
                    bak0.len()
                ));
            }
            find_sbi_header(&bak0)?;
            if scan_mtd0_nvram(&bak0).primary.is_none() {
                return Err(format!(
                    "Backup {G3000T_MTD0_BACKUP_PATH} has invalid primary NVRAM_DATA; refusing restore"
                ));
            }
            let mtd0_part = mtd::find_named_physical(&all_mtd, "cferom")?;
            let dev0 = MtdDevice::open(mtd0_part)
                .map_err(|e| format!("Opening mtd0 RW failed: {e}"))?;
            let sha = write_mtd_fixed_pebs_verified(&dev0, &bak0)?;
            steps.push(format!("mtd0 restored (sha256={sha})"));
        }

        // 3. Restore mtd12 (bootflag) to backup OR set safe stock slot 2 (`eRcOmM.022`).
        if Path::new(G3000T_MTD12_BACKUP_PATH).is_file() {
            let bak12 = fs::read(G3000T_MTD12_BACKUP_PATH)
                .map_err(|e| format!("Reading {G3000T_MTD12_BACKUP_PATH} failed: {e}"))?;
            let mtd12_part = mtd::find_named_physical(&all_mtd, "bootflag")?;
            let dev12 = MtdDevice::open(mtd12_part)
                .map_err(|e| format!("Opening mtd12 RW failed: {e}"))?;
            let sha = write_mtd_fixed_pebs_verified(&dev12, &bak12)?;
            steps.push(format!("mtd12 restored from backup (sha256={sha})"));
        } else {
            let bf = set_bootflag(BootflagAction::Slot2)?;
            steps.push(bf.message);
        }

        unsafe { libc::sync() };

        Ok(G3000tSimpleReport {
            ok: true,
            message: format!("Sony NSD-G3000T rollback complete: {}", steps.join("; ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_nvram(board_id: &str, mac: [u8; 6]) -> [u8; NVRAM_SIZE] {
        let mut nv = [0u8; NVRAM_SIZE];
        nv[0..4].copy_from_slice(&6u32.to_le_bytes());
        let bootline = b"e=192.168.1.1:ffffff00 r=f f=vmlinux";
        nv[4..4 + bootline.len()].copy_from_slice(bootline);
        let bid = board_id.as_bytes();
        nv[0x104..0x104 + bid.len()].copy_from_slice(bid);
        nv[0x11c..0x120].copy_from_slice(&11u32.to_le_bytes());
        nv[0x120..0x126].copy_from_slice(&mac);
        let crc = bcm_crc32(&nv);
        nv[NVRAM_CRC_OFFSET..NVRAM_SIZE].copy_from_slice(&crc.to_le_bytes());
        nv
    }

    fn synthetic_sbi(payload_len: usize, fill: u8) -> Vec<u8> {
        let total = SBI_TOTAL_HDR_LEN + payload_len;
        let mut sbi = vec![fill; total];
        sbi[0..4].copy_from_slice(&SBI_MAGIC_1.to_le_bytes());
        sbi[4..8].copy_from_slice(&SBI_MAGIC_2.to_le_bytes());
        sbi[8..12].copy_from_slice(&1u32.to_le_bytes());
        sbi[12..16].copy_from_slice(&1u32.to_le_bytes());
        sbi[16..20].copy_from_slice(&(SBI_UNAUTH_HDR_MIN_LEN as u32).to_le_bytes());
        sbi[20..24].copy_from_slice(&(total as u32).to_le_bytes());
        let crc = bcm_crc32(&sbi[..0x18]);
        sbi[24..28].copy_from_slice(&crc.to_le_bytes());
        sbi[28..32].copy_from_slice(&1u32.to_le_bytes());
        sbi[32..36].copy_from_slice(&0x20u32.to_le_bytes());
        sbi
    }

    fn synthetic_mtd0(board_id: &str, mac: [u8; 6], sbi_fill: u8) -> Vec<u8> {
        let mut mtd0 = vec![0xffu8; MTD0_SIZE];
        mtd0[..0x10000].fill(0);
        mtd0[0x10000..0x10020].fill(0xaa);
        mtd0[CFE_VER_OFFSET..CFE_VER_OFFSET + CFE_VER_LEN]
            .copy_from_slice(b"cfe-v\x01\x00\x26\xa3\xf3");
        let nv = synthetic_nvram(board_id, mac);
        mtd0[NVRAM_PRIMARY_OFFSET..NVRAM_PRIMARY_OFFSET + NVRAM_SIZE].copy_from_slice(&nv);
        let sbi = synthetic_sbi(0x10000, sbi_fill);
        mtd0[SBI_PRIMARY_OFFSET..SBI_PRIMARY_OFFSET + sbi.len()].copy_from_slice(&sbi);
        for &m_off in CANONICAL_NVRAM_MIRRORS {
            mtd0[m_off - 8..m_off].copy_from_slice(NVRAM_MIRROR_MAGIC);
            mtd0[m_off..m_off + NVRAM_SIZE].copy_from_slice(&nv);
        }
        mtd0
    }

    #[test]
    fn enforces_hard_write_lock_on_protected_partitions() {
        for locked in HARD_LOCKED_MTDS {
            assert!(assert_writable_g3000t_mtd(locked).is_err());
        }
        for allowed in ALLOWED_WRITE_MTDS {
            assert!(assert_writable_g3000t_mtd(allowed).is_ok());
        }
        assert!(assert_writable_g3000t_mtd("unknown_part").is_err());
    }

    #[test]
    fn splices_live_nvram_and_mirrors_into_stage1_mtd0() {
        let live_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let live_mtd0 = synthetic_mtd0("968580XREF", live_mac, 0x11);
        let scan = scan_mtd0_nvram(&live_mtd0);
        assert_eq!(scan.mirror_offsets, CANONICAL_NVRAM_MIRRORS);
        assert_eq!(scan.primary.as_ref().unwrap().mac_string(), "02:11:22:33:44:55");

        // Case 1: Full 2 MiB Stage-1 with different dummy NVRAM -> live NVRAM must replace it everywhere!
        let stage1_full = synthetic_mtd0("DUMMYBOARD", [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01], 0x22);
        let (out1, info1) = prepare_stage1_mtd0(&live_mtd0, &stage1_full).unwrap();
        assert_eq!(info1.nvram_board_id, "968580XREF");
        assert_eq!(info1.nvram_mac, "02:11:22:33:44:55");
        assert_eq!(info1.mirrors_updated.len(), 6);
        assert!(info1.cfe_ver_preserved);
        let check1 = scan_mtd0_nvram(&out1);
        assert_eq!(check1.primary.as_ref().unwrap().base_mac, live_mac);
        assert_eq!(out1[SBI_PRIMARY_OFFSET + SBI_TOTAL_HDR_LEN], 0x22);

        // Case 2: Standalone SBI binary -> splices into 0x11400 and preserves live stub + NVRAM + mirrors!
        let stage1_sbi = synthetic_sbi(0x12000, 0x33);
        let (out2, info2) = prepare_stage1_mtd0(&live_mtd0, &stage1_sbi).unwrap();
        assert_eq!(info2.primary_sbi.offset, SBI_PRIMARY_OFFSET);
        assert_eq!(out2[SBI_PRIMARY_OFFSET + SBI_TOTAL_HDR_LEN], 0x33);
        let check2 = scan_mtd0_nvram(&out2);
        assert_eq!(check2.primary.as_ref().unwrap().base_mac, live_mac);
        assert_eq!(check2.mirror_offsets, CANONICAL_NVRAM_MIRRORS);
    }

    #[test]
    fn bootflag_patch_strictly_preserves_button_flags_and_tail() {
        let mut peb = vec![0xffu8; PEB_SIZE];
        peb[0..10].copy_from_slice(b"eRcOmM.022");
        peb[0x100..0x103].copy_from_slice(&[0x01, 0x00, 0x02]);
        let st = parse_bootflag_block(&peb, 0).unwrap();
        assert_eq!(st.magic_string(), "eRcOmM.022");
        assert_eq!(st.button_flags, [0x01, 0x00, 0x02]);

        let patched = patch_bootflag_block(&peb, BootflagAction::Try1).unwrap();
        assert_eq!(&patched[0..10], b"eRcOmM.122");
        assert_eq!(&patched[0x100..0x103], &[0x01, 0x00, 0x02]);
        assert_eq!(&patched[10..], &peb[10..]);
    }

    #[test]
    fn raw_ubi_cferam_and_kfs1_round_trip_verify() {
        let fake_uboot = vec![0x5au8; 300_000];
        let (fs_cfe, cfe_pebs) = build_cferam_ubi_pebs(&fake_uboot).unwrap();
        let raw_cfe_ubi: Vec<u8> = cfe_pebs.concat();
        let parsed_cfe = parse_raw_ubi_for_verify(&raw_cfe_ubi).unwrap();
        let (vid, data) = parsed_cfe.get(G3000T_VOL_NAME_CFE).unwrap();
        assert_eq!(*vid, FILESTRUCT_VOL_ID as u32);
        assert_eq!(data, &fs_cfe);
        let entries = filestruct::parse_filestruct(data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "cferam.000");
        assert_eq!(entries[0].data, fake_uboot);

        let kfs1_pebs = build_kfs1_control_ubi_pebs(Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]))
            .unwrap();
        let raw_kfs1_ubi: Vec<u8> = kfs1_pebs.concat();
        let parsed_kfs1 = parse_raw_ubi_for_verify(&raw_kfs1_ubi).unwrap();
        let (env_vid, env_raw) = parsed_kfs1.get(G3000T_VOL_NAME_ENV).unwrap();
        assert_eq!(*env_vid, G3000T_VOL_ID_ENV as u32);
        let env_crc = u32::from_le_bytes(env_raw[0..4].try_into().unwrap());
        assert_eq!(env_crc, hash::crc32(&env_raw[5..G3000T_ENV_SIZE]));
        assert!(env_raw[5..G3000T_ENV_SIZE]
            .windows(b"ethaddr=02:aa:bb:cc:dd:ee\0".len())
            .any(|w| w == b"ethaddr=02:aa:bb:cc:dd:ee\0"));
        assert!(env_raw[5..G3000T_ENV_SIZE]
            .windows(b"boot_default=recovery\0".len())
            .any(|w| w == b"boot_default=recovery\0"));
        assert_eq!(
            parsed_kfs1.get(G3000T_VOL_NAME_ENV_R).unwrap().0,
            G3000T_VOL_ID_ENV_R as u32
        );
        assert_eq!(
            parsed_kfs1.get(G3000T_VOL_NAME_MODE).unwrap().0,
            G3000T_VOL_ID_MODE as u32
        );
    }
}
