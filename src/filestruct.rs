// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust Broadcom `filestruct` container (`filestruct_cfe.bin` / `filestruct_full.bin`)
//! and `vmlinux.lz` 20-byte `BRCM` header parser & builder.
//!
//! Container record layout (big-endian):
//! ```text
//!   [0..4]   be32 total_len   // 16 + (strlen(name) + 1) + data_len (0x00000000 = EOF)
//!   [4..8]   be32 data_ptr    // 8 + (strlen(name) + 1)
//!   [8..12]  be32 data_len    // payload byte length
//!   [12..16] be32 hdr_crc     // bcm_crc32(&rec[0..12]) (IEEE reflected, init 0xffffffff, no XOR)
//!   [16..]   name\0           // NUL-terminated ASCII filename
//!   [...]    payload          // data_len bytes
//!   [end-4..end] be32 data_crc // bcm_crc32(name_with_nul || payload)
//! ```

use crate::hash::{bcm_crc32, bcm_crc32_update};
use crate::lzma;

pub const FILESTRUCT_VOL_ID: i32 = 10;
pub const CFERAM_FILENAME: &str = "cferam.000";
pub const DTB_FILENAME_6858: &str = "96858.dtb";
pub const NOCOMPRLIST_FILENAME: &str = "nocomprlist";
pub const VMLINUX_LZ_FILENAME: &str = "vmlinux.lz";

pub const DEFAULT_NOCOMPRLIST: &[u8] = b"/vmlinux.lz\n/kernel_cksum\n/96858.dtb\n";

pub const BRCM_MAGIC: &[u8; 4] = b"BRCM";
pub const VMLINUX_LZ_HEADER_SIZE: usize = 20;
pub const VMLINUX_ADDR_MASK: u32 = 0x00ff_ffff;
/// Native safe load/entry address below CFE RAM (`0x01000000`) and patched FDT (`0x00f00000`).
pub const G3000T_VMLINUX_LOAD_ADDR: u32 = 0x0008_0000;
/// Maximum decompressed `vmlinux.lz` size when loaded at `0x00080000` (fits below `0x00f00000`).
pub const G3000T_MAX_VMLINUX_UNCOMP: usize = 0x00e8_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilestructEntry {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmlinuxLzHeader {
    pub load_addr: u32,
    pub entry_point: u32,
    pub comp_len: u32,
    pub comp_type: u32,
}

fn be32(buf: &[u8], off: usize) -> Result<u32, String> {
    let raw = buf
        .get(off..off + 4)
        .ok_or_else(|| format!("filestruct truncated reading u32 at 0x{off:x}"))?;
    Ok(u32::from_be_bytes(raw.try_into().unwrap()))
}

fn le32(buf: &[u8], off: usize) -> Result<u32, String> {
    let raw = buf
        .get(off..off + 4)
        .ok_or_else(|| format!("vmlinux.lz truncated reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes(raw.try_into().unwrap()))
}

/// Parse all records from a Broadcom `filestruct` container (`filestruct_cfe.bin` or `filestruct_full.bin`).
pub fn parse_filestruct(raw: &[u8]) -> Result<Vec<FilestructEntry>, String> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos + 4 <= raw.len() {
        let total_len = be32(raw, pos)? as usize;
        if total_len == 0 {
            return Ok(entries);
        }
        if total_len < 16 {
            return Err(format!(
                "filestruct record at 0x{pos:x} has invalid total_len {total_len}"
            ));
        }
        let rec_end = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(total_len))
            .ok_or_else(|| format!("filestruct length overflow at 0x{pos:x}"))?;
        if rec_end > raw.len() {
            return Err(format!(
                "filestruct record at 0x{pos:x} extends past EOF (end 0x{rec_end:x} > 0x{:x})",
                raw.len()
            ));
        }

        let data_ptr = be32(raw, pos + 4)? as usize;
        let data_len = be32(raw, pos + 8)? as usize;
        let stored_hdr_crc = be32(raw, pos + 12)?;

        if data_ptr < 9 || data_ptr > total_len {
            return Err(format!(
                "filestruct record at 0x{pos:x} has invalid data_ptr 0x{data_ptr:x} (total_len 0x{total_len:x})"
            ));
        }
        if data_len > total_len {
            return Err(format!(
                "filestruct record at 0x{pos:x} has data_len 0x{data_len:x} > total_len 0x{total_len:x}"
            ));
        }

        let calc_hdr_crc = bcm_crc32(&raw[pos..pos + 12]);
        if stored_hdr_crc != calc_hdr_crc {
            return Err(format!(
                "filestruct header CRC mismatch at 0x{pos:x}: stored 0x{stored_hdr_crc:08x}, calc 0x{calc_hdr_crc:08x}"
            ));
        }

        let name_start = pos + 16;
        let payload_start = pos + 8 + data_ptr;
        let payload_end = payload_start
            .checked_add(data_len)
            .ok_or_else(|| format!("filestruct payload overflow at 0x{pos:x}"))?;
        if payload_end + 4 != rec_end {
            return Err(format!(
                "filestruct record framing mismatch at 0x{pos:x}: payload_end+4 (0x{:x}) != rec_end (0x{rec_end:x})",
                payload_end + 4
            ));
        }

        let name_field = &raw[name_start..payload_start];
        let nul_pos = name_field
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| format!("filestruct filename at 0x{pos:x} missing NUL terminator"))?;
        let name = std::str::from_utf8(&name_field[..nul_pos])
            .map_err(|_| format!("filestruct filename at 0x{pos:x} is not valid UTF-8"))?
            .to_string();

        let stored_data_crc = be32(raw, payload_end)?;
        let calc_data_crc = bcm_crc32(&raw[name_start..payload_end]);
        if stored_data_crc != calc_data_crc {
            return Err(format!(
                "filestruct data CRC mismatch for \"{name}\" at 0x{pos:x}: stored 0x{stored_data_crc:08x}, calc 0x{calc_data_crc:08x}"
            ));
        }

        entries.push(FilestructEntry {
            name,
            data: raw[payload_start..payload_end].to_vec(),
        });
        pos = rec_end;
    }

    Err("filestruct stream missing trailing 0x00000000 EOF marker".to_string())
}

/// Build a Broadcom `filestruct` container from `(name, payload)` pairs.
pub fn build_filestruct(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    let mut total_cap = 4usize;
    for &(name, data) in entries {
        total_cap += 20 + name.len() + 1 + data.len();
    }
    let mut out = Vec::with_capacity(total_cap);

    for &(name, data) in entries {
        if name.is_empty() || name.bytes().any(|b| b <= 0x1f || b > 0x7e) {
            return Err(format!("Invalid filestruct entry name {name:?}"));
        }
        let name_with_nul = name.len() + 1;
        let data_ptr = u32::try_from(8 + name_with_nul)
            .map_err(|_| "filestruct data_ptr overflow".to_string())?;
        let data_len =
            u32::try_from(data.len()).map_err(|_| "filestruct data_len overflow".to_string())?;
        let total_len = u32::try_from(16 + name_with_nul + data.len())
            .map_err(|_| "filestruct total_len overflow".to_string())?;

        let mut hdr = [0u8; 12];
        hdr[0..4].copy_from_slice(&total_len.to_be_bytes());
        hdr[4..8].copy_from_slice(&data_ptr.to_be_bytes());
        hdr[8..12].copy_from_slice(&data_len.to_be_bytes());
        let hdr_crc = bcm_crc32(&hdr);

        let crc = bcm_crc32_update(0xffff_ffffu32, name.as_bytes());
        let crc = bcm_crc32_update(crc, &[0u8]);
        let data_crc = bcm_crc32_update(crc, data);

        out.extend_from_slice(&hdr);
        out.extend_from_slice(&hdr_crc.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        out.extend_from_slice(data);
        out.extend_from_slice(&data_crc.to_be_bytes());
    }

    out.extend_from_slice(&0u32.to_be_bytes());
    Ok(out)
}

/// Build `filestruct_cfe.bin` carrying a single `"cferam.000"` payload (e.g., U-Boot Stage-2).
pub fn build_filestruct_cfe(cferam_payload: &[u8]) -> Result<Vec<u8>, String> {
    build_filestruct(&[(CFERAM_FILENAME, cferam_payload)])
}

/// Build `filestruct_full.bin` carrying `96858.dtb` + `nocomprlist` + `vmlinux.lz`.
pub fn build_filestruct_full(
    dtb: &[u8],
    nocomprlist: Option<&[u8]>,
    vmlinux_lz: &[u8],
) -> Result<Vec<u8>, String> {
    let list = nocomprlist.unwrap_or(DEFAULT_NOCOMPRLIST);
    build_filestruct(&[
        (DTB_FILENAME_6858, dtb),
        (NOCOMPRLIST_FILENAME, list),
        (VMLINUX_LZ_FILENAME, vmlinux_lz),
    ])
}

/// Parse the 20-byte little-endian `BRCM` header of `vmlinux.lz` and return `(header, compressed_payload)`.
pub fn parse_vmlinux_lz(raw: &[u8]) -> Result<(VmlinuxLzHeader, &[u8]), String> {
    if raw.len() < VMLINUX_LZ_HEADER_SIZE {
        return Err(format!(
            "vmlinux.lz too short ({} bytes; need >= {VMLINUX_LZ_HEADER_SIZE})",
            raw.len()
        ));
    }
    if &raw[12..16] != BRCM_MAGIC {
        return Err(format!(
            "vmlinux.lz missing \"BRCM\" magic at +0x0c (got {:02x?})",
            &raw[12..16]
        ));
    }
    let load_addr = le32(raw, 0)?;
    let entry_point = le32(raw, 4)?;
    let comp_len = le32(raw, 8)?;
    let comp_type = le32(raw, 16)?;

    let body = &raw[VMLINUX_LZ_HEADER_SIZE..];
    if (comp_len as usize) > body.len() {
        return Err(format!(
            "vmlinux.lz comp_len ({comp_len}) exceeds available payload ({})",
            body.len()
        ));
    }
    let stream = &body[..comp_len as usize];
    if comp_type == 0 {
        lzma::parse_lzma_alone_header(stream)?;
    }

    Ok((
        VmlinuxLzHeader {
            load_addr,
            entry_point,
            comp_len,
            comp_type,
        },
        stream,
    ))
}

/// Wrap an already LZMA-alone-compressed stream in a 20-byte LE `BRCM` header.
///
/// Rejects addresses outside `[0x00000000, 0x00ffffff]` because CFE masks `load_addr` and
/// `entry_point` with `& 0x00ffffff`.
pub fn build_vmlinux_lz_from_compressed(
    load_addr: u32,
    entry_point: u32,
    comp_type: u32,
    compressed_stream: &[u8],
) -> Result<Vec<u8>, String> {
    if (load_addr & !VMLINUX_ADDR_MASK) != 0 || (entry_point & !VMLINUX_ADDR_MASK) != 0 {
        return Err(format!(
            "vmlinux.lz load_addr (0x{load_addr:08x}) and entry_point (0x{entry_point:08x}) must fit in 24-bit CFE mask 0x{VMLINUX_ADDR_MASK:08x} (use 0x{G3000T_VMLINUX_LOAD_ADDR:08x})"
        ));
    }
    if comp_type == 0 {
        lzma::parse_lzma_alone_header(compressed_stream)?;
    }
    let comp_len = u32::try_from(compressed_stream.len())
        .map_err(|_| "vmlinux.lz compressed payload exceeds u32".to_string())?;
    let mut out = Vec::with_capacity(VMLINUX_LZ_HEADER_SIZE + compressed_stream.len());
    out.extend_from_slice(&load_addr.to_le_bytes());
    out.extend_from_slice(&entry_point.to_le_bytes());
    out.extend_from_slice(&comp_len.to_le_bytes());
    out.extend_from_slice(BRCM_MAGIC);
    out.extend_from_slice(&comp_type.to_le_bytes());
    out.extend_from_slice(compressed_stream);
    Ok(out)
}

/// Compress a raw binary (e.g., U-Boot or Linux Image) into `vmlinux.lz` with 20-byte LE `BRCM` header.
pub fn build_vmlinux_lz(
    load_addr: u32,
    entry_point: u32,
    raw_payload: &[u8],
) -> Result<Vec<u8>, String> {
    if raw_payload.is_empty() || raw_payload.len() > G3000T_MAX_VMLINUX_UNCOMP {
        return Err(format!(
            "Raw payload size {} bytes out of CFE vmlinux.lz range (1..={G3000T_MAX_VMLINUX_UNCOMP})",
            raw_payload.len()
        ));
    }
    let compressed = lzma::encode_lzma_alone(raw_payload);
    build_vmlinux_lz_from_compressed(load_addr, entry_point, 0, &compressed)
}

/// Parse and decompress a `vmlinux.lz` payload back to `(header, raw_bytes)`.
pub fn unpack_vmlinux_lz(raw: &[u8], max_output: usize) -> Result<(VmlinuxLzHeader, Vec<u8>), String> {
    let (hdr, stream) = parse_vmlinux_lz(raw)?;
    if hdr.comp_type != 0 {
        return Err(format!(
            "Unsupported vmlinux.lz compression type {} (only 0 = LZMA supported)",
            hdr.comp_type
        ));
    }
    let decoded = lzma::decode_lzma_alone(stream, max_output)?;
    Ok((hdr, decoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_filestruct_cfe_and_full_byte_for_byte() {
        let cfe_payload = b"synthetic-uboot-stage2-binary";
        let cfe_fs = build_filestruct_cfe(cfe_payload).unwrap();
        let parsed = parse_filestruct(&cfe_fs).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "cferam.000");
        assert_eq!(parsed[0].data, cfe_payload);

        // Verify exact header field math for "cferam.000" (len 10 -> data_ptr = 8 + 11 = 19 = 0x13).
        assert_eq!(be32(&cfe_fs, 4).unwrap(), 0x13);
        assert_eq!(be32(&cfe_fs, 8).unwrap() as usize, cfe_payload.len());
        assert_eq!(
            be32(&cfe_fs, 0).unwrap() as usize,
            16 + 11 + cfe_payload.len()
        );
        assert_eq!(&cfe_fs[cfe_fs.len() - 4..], &[0, 0, 0, 0]);

        let dtb = b"\xd0\x0d\xfe\xedSYNTHETIC-DTB";
        let raw_bin = vec![0x42u8; 4096];
        let vmlinux = build_vmlinux_lz(
            G3000T_VMLINUX_LOAD_ADDR,
            G3000T_VMLINUX_LOAD_ADDR,
            &raw_bin,
        )
        .unwrap();
        let full = build_filestruct_full(dtb, None, &vmlinux).unwrap();
        let entries = parse_filestruct(&full).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "96858.dtb");
        assert_eq!(entries[0].data, dtb);
        assert_eq!(entries[1].name, "nocomprlist");
        assert_eq!(entries[1].data, DEFAULT_NOCOMPRLIST);
        assert_eq!(entries[2].name, "vmlinux.lz");
        assert_eq!(entries[2].data, vmlinux);

        // Rebuild from parsed entries must be byte-for-byte identical.
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.data.as_slice()))
            .collect();
        let rebuilt = build_filestruct(&refs).unwrap();
        assert_eq!(rebuilt, full);

        // Unpack vmlinux.lz back to original raw bytes.
        let (hdr, unpacked) = unpack_vmlinux_lz(&entries[2].data, 1024 * 1024).unwrap();
        assert_eq!(hdr.load_addr, G3000T_VMLINUX_LOAD_ADDR);
        assert_eq!(hdr.entry_point, G3000T_VMLINUX_LOAD_ADDR);
        assert_eq!(hdr.comp_type, 0);
        assert_eq!(unpacked, raw_bin);
    }

    #[test]
    fn rejects_corrupt_header_and_data_crcs_and_bad_load_addr() {
        let mut cfe_fs = build_filestruct_cfe(b"payload-data").unwrap();
        // Corrupt header CRC.
        cfe_fs[12] ^= 0x01;
        assert!(parse_filestruct(&cfe_fs).is_err());
        cfe_fs[12] ^= 0x01;

        // Corrupt data payload -> data_crc fails.
        cfe_fs[28] ^= 0x80;
        assert!(parse_filestruct(&cfe_fs).is_err());

        // CFE masks vmlinux.lz load_addr with 0x00ffffff -> 0x01000000 MUST be rejected!
        assert!(build_vmlinux_lz(0x0100_0000, 0x0100_0000, b"test-image").is_err());
    }
}
