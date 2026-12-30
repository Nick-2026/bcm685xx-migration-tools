// SPDX-License-Identifier: GPL-2.0-or-later
//! Pure-Rust FiberHome HG5382A3 OEM U-Boot UDP 13456 (`FHBD` multi-pkg) rescue client.
//!
//! Hardware-level Ethernet fallback protocol verified against FiberHome HG5382A3
//! OEM U-Boot (listens for ~11 s after `fh_get_hwcfg is 7d` on LAN2 `192.168.1.1:13456`).
//!
//! Capabilities:
//! - `probe`: sends a harmless 0-descriptor packet to verify Ethernet reachability
//! - `shell`: rewrites ONLY `loader` PEB 2 & PEB 5 uEnv to `bootcmd=printenv` + `bootdelay=0`
//!   so OEM U-Boot drops to the interactive `=>` prompt (SPL/MCB siblings preserved 100%)
//! - `restore-uenv`: writes ONLY `loader` PEB 2 & PEB 5 from a verified 2 MiB `loader` backup

use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use crate::hash;
use crate::uenv::{self, LoaderKind, PEB2_OFFSET, PEB5_OFFSET, PEB_SIZE};

pub const FHBD_MAGIC: &[u8; 4] = b"FHBD";
pub const FHBD_UDP_PORT: u16 = 13456;
pub const FHBD_DEFAULT_TARGET: &str = "192.168.1.1:13456";
pub const FHBD_CPU_TYPE: &[u8] = b"BCM6856X";
pub const FHBD_PRODUCT_TYPE: u8 = 1;
pub const FHBD_HWCFG_HG5382A3: u32 = 0x7d;

pub const FHBD_TX_HDR_LEN: usize = 0x50; // 80 bytes
pub const FHBD_IMG_HDR_LEN: usize = 0x870; // 2160 bytes
pub const FHBD_DESC_OFFSET: usize = 0x60;
pub const FHBD_DESC_LEN: usize = 64;
pub const FHBD_MAX_DESCS: usize = 4;
pub const FHBD_CHUNK_LEN: usize = 1024;

#[derive(Debug, Clone)]
pub struct FhbdPartDesc {
    pub name: String,
    pub start_block: u32,
    pub end_block: u32,
    pub payload: Vec<u8>,
}

/// Build an `FHBD` multi-pkg image body (`0x870` header + concatenated payloads)
/// with big-endian header CRC32 (`@0x868`) and payload CRC32 (`@0x86c`).
pub fn build_fhbd_image(hwcfg: u32, parts: &[FhbdPartDesc]) -> Result<Vec<u8>, String> {
    if parts.len() > FHBD_MAX_DESCS {
        return Err(format!(
            "FHBD supports at most {FHBD_MAX_DESCS} descriptors (got {})",
            parts.len()
        ));
    }

    let mut total_payload = 0usize;
    for part in parts {
        if part.end_block < part.start_block {
            return Err(format!(
                "Invalid block range [{}, {}] for {}",
                part.start_block, part.end_block, part.name
            ));
        }
        let expected_len = ((part.end_block - part.start_block + 1) as usize) * PEB_SIZE;
        if part.payload.len() != expected_len {
            return Err(format!(
                "Part {} payload size {} != expected {} bytes for blocks {}..={}",
                part.name,
                part.payload.len(),
                expected_len,
                part.start_block,
                part.end_block
            ));
        }
        total_payload += part.payload.len();
    }

    let mut img = vec![0u8; FHBD_IMG_HDR_LEN + total_payload];
    img[0x2e] = FHBD_PRODUCT_TYPE;
    img[0x2f] = 0x01; // hwcfg_mask: slot 0
    img[0x30..0x34].copy_from_slice(&hwcfg.to_be_bytes());
    img[0x50..0x50 + FHBD_CPU_TYPE.len()].copy_from_slice(FHBD_CPU_TYPE);

    let mut cursor = FHBD_IMG_HDR_LEN;
    for (i, part) in parts.iter().enumerate() {
        let d = FHBD_DESC_OFFSET + i * FHBD_DESC_LEN;
        img[d] = 1; // valid
        let name_bytes = part.name.as_bytes();
        let copy_len = name_bytes.len().min(10);
        img[d + 1..d + 1 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        img[d + 0x0c..d + 0x10].copy_from_slice(&(part.payload.len() as u32).to_be_bytes());
        img[d + 0x10..d + 0x14].copy_from_slice(&1u32.to_be_bytes()); // range mask bit 0
        img[d + 0x20..d + 0x24].copy_from_slice(&part.start_block.to_be_bytes());
        img[d + 0x24..d + 0x28].copy_from_slice(&part.end_block.to_be_bytes());

        img[cursor..cursor + part.payload.len()].copy_from_slice(&part.payload);
        cursor += part.payload.len();
    }

    let head_crc = hash::crc32(&img[..0x868]);
    let data_crc = hash::crc32(&img[FHBD_IMG_HDR_LEN..]);
    img[0x868..0x86c].copy_from_slice(&head_crc.to_be_bytes());
    img[0x86c..0x870].copy_from_slice(&data_crc.to_be_bytes());
    Ok(img)
}

/// Build a harmless 0-descriptor probe image (verifies UDP 13456 reachability without writing flash).
pub fn build_safe_probe_image(hwcfg: u32) -> Result<Vec<u8>, String> {
    build_fhbd_image(hwcfg, &[])
}

/// Build a 2-block (`PEB 2` & `PEB 5`) rescue image that drops HG5382A3 OEM U-Boot into `=>` shell.
pub fn build_loader_shell_image(loader_2mib: &[u8], hwcfg: u32) -> Result<Vec<u8>, String> {
    let plan = uenv::plan_shell_loader(loader_2mib)?;
    if plan.kind != LoaderKind::FiberhomeHg5382a3 {
        return Err("Refusing HG5382A3 UDP rescue: loader does not match HG5382A3 uEnv layout (0xb5000)".to_string());
    }
    build_fhbd_image(
        hwcfg,
        &[
            FhbdPartDesc {
                name: "uenv_peb2".to_string(),
                start_block: 2,
                end_block: 2,
                payload: plan.peb2,
            },
            FhbdPartDesc {
                name: "uenv_peb5".to_string(),
                start_block: 5,
                end_block: 5,
                payload: plan.peb5,
            },
        ],
    )
}

/// Build a 2-block (`PEB 2` & `PEB 5`) rescue image directly from a verified HG5382A3 2 MiB loader backup.
pub fn build_loader_uenv_restore_image(loader_2mib: &[u8], hwcfg: u32) -> Result<Vec<u8>, String> {
    let (check, _, _) = uenv::inspect_loader(loader_2mib)?;
    if check.kind != LoaderKind::FiberhomeHg5382a3 {
        return Err("Refusing HG5382A3 UDP rescue: loader does not match HG5382A3 uEnv layout (0xb5000)".to_string());
    }
    build_fhbd_image(
        hwcfg,
        &[
            FhbdPartDesc {
                name: "uenv_peb2".to_string(),
                start_block: 2,
                end_block: 2,
                payload: loader_2mib[PEB2_OFFSET..PEB2_OFFSET + PEB_SIZE].to_vec(),
            },
            FhbdPartDesc {
                name: "uenv_peb5".to_string(),
                start_block: 5,
                end_block: 5,
                payload: loader_2mib[PEB5_OFFSET..PEB5_OFFSET + PEB_SIZE].to_vec(),
            },
        ],
    )
}

/// Build one 80-byte-header UDP datagram for chunk `seq`.
pub fn encode_fhbd_packet(hwcfg: u32, image_size: u32, seq: u32, chunk: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; FHBD_TX_HDR_LEN + chunk.len()];
    pkt[0x00..0x04].copy_from_slice(FHBD_MAGIC);
    pkt[0x08..0x08 + FHBD_CPU_TYPE.len()].copy_from_slice(FHBD_CPU_TYPE);
    pkt[0x1a] = FHBD_PRODUCT_TYPE;
    pkt[0x1b] = 0x01; // mask slot 0
    pkt[0x1c..0x20].copy_from_slice(&hwcfg.to_be_bytes());
    pkt[0x3c..0x40].copy_from_slice(&seq.to_be_bytes());
    pkt[0x40..0x44].copy_from_slice(&(chunk.len() as u32).to_be_bytes());
    pkt[0x44..0x48].copy_from_slice(&image_size.to_be_bytes());
    pkt[FHBD_TX_HDR_LEN..].copy_from_slice(chunk);
    pkt
}

/// Stream an `FHBD` image to FiberHome HG5382A3 OEM U-Boot over UDP 13456 (`rounds` repetitions).
pub fn send_fhbd_image(
    target: &str,
    hwcfg: u32,
    image: &[u8],
    rounds: u32,
    delay_ms: u64,
) -> Result<usize, String> {
    let sock = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("Failed to bind local UDP socket: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(20))).ok();

    let total_chunks = image.len().div_ceil(FHBD_CHUNK_LEN);
    let image_size = u32::try_from(image.len())
        .map_err(|_| "FHBD image exceeds 4 GiB".to_string())?;
    let mut sent_pkts = 0usize;
    let mut ack_seen = false;
    let mut rx = [0u8; 64];

    for round in 1..=rounds.max(1) {
        println!(
            "Sending FHBD round {round}/{} ({} bytes, {total_chunks} packets) -> {target} (hwcfg=0x{hwcfg:x})...",
            rounds.max(1),
            image.len()
        );
        for (idx, chunk) in image.chunks(FHBD_CHUNK_LEN).enumerate() {
            let pkt = encode_fhbd_packet(hwcfg, image_size, idx as u32, chunk);
            sock.send_to(&pkt, target)
                .map_err(|e| format!("UDP send failed on seq {idx}: {e}"))?;
            sent_pkts += 1;
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            if let Ok((n, _)) = sock.recv_from(&mut rx)
                && n >= 4
                && &rx[..4] == FHBD_MAGIC
                && !ack_seen
            {
                ack_seen = true;
                println!("  Device acknowledged FHBD header ({n} bytes)!");
            }
        }
        if round < rounds.max(1) {
            thread::sleep(Duration::from_millis(300));
        }
    }

    Ok(sent_pkts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uenv::*;

    fn synthetic_hg_loader() -> Vec<u8> {
        let mut loader = vec![0x55u8; LOADER_SIZE];
        loader[HG_SPL1_OFFSET..HG_SPL1_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[HG_MCB1_OFFSET..HG_MCB1_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_SPL2_OFFSET..HG_SPL2_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        loader[HG_MCB2_OFFSET..HG_MCB2_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_MCB3_OFFSET..HG_MCB3_OFFSET + 4].copy_from_slice(&MCB_MAGIC.to_le_bytes());
        loader[HG_SPL3_OFFSET..HG_SPL3_OFFSET + 4].copy_from_slice(&SPL_HEADER_MAGIC.to_le_bytes());
        let env = UEnv {
            env_size: UENV_ENV_SIZE as u32,
            crc: 0,
            entries: vec![
                (b"boardid".to_vec(), b"968560REF".to_vec()),
                (b"bootcmd".to_vec(), b"printenv;run once;sdk boot_img".to_vec()),
            ],
        };
        let (rec, _, _) = env.encode().unwrap();
        loader[UENV0_OFFSET..UENV0_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader[HG_UENV1_OFFSET..HG_UENV1_OFFSET + UENV_RECORD_SIZE].copy_from_slice(&rec);
        loader
    }

    #[test]
    fn builds_valid_fhbd_probe_and_shell_rescue_images() {
        let probe = build_safe_probe_image(FHBD_HWCFG_HG5382A3).unwrap();
        assert_eq!(probe.len(), FHBD_IMG_HDR_LEN);
        assert_eq!(probe[0x2e], 1);
        assert_eq!(probe[0x2f], 1);
        assert_eq!(u32::from_be_bytes(probe[0x30..0x34].try_into().unwrap()), 0x7d);
        assert_eq!(
            u32::from_be_bytes(probe[0x868..0x86c].try_into().unwrap()),
            hash::crc32(&probe[..0x868])
        );
        assert_eq!(
            u32::from_be_bytes(probe[0x86c..0x870].try_into().unwrap()),
            hash::crc32(&[])
        );

        let loader = synthetic_hg_loader();
        let img = build_loader_shell_image(&loader, FHBD_HWCFG_HG5382A3).unwrap();
        assert_eq!(img.len(), FHBD_IMG_HDR_LEN + 2 * PEB_SIZE);
        // Descriptor 0: PEB 2..2; Descriptor 1: PEB 5..5
        assert_eq!(img[FHBD_DESC_OFFSET], 1);
        assert_eq!(
            u32::from_be_bytes(img[FHBD_DESC_OFFSET + 0x20..FHBD_DESC_OFFSET + 0x24].try_into().unwrap()),
            2
        );
        assert_eq!(img[FHBD_DESC_OFFSET + FHBD_DESC_LEN], 1);
        assert_eq!(
            u32::from_be_bytes(
                img[FHBD_DESC_OFFSET + FHBD_DESC_LEN + 0x20..FHBD_DESC_OFFSET + FHBD_DESC_LEN + 0x24]
                    .try_into()
                    .unwrap()
            ),
            5
        );
        assert_eq!(
            u32::from_be_bytes(img[0x868..0x86c].try_into().unwrap()),
            hash::crc32(&img[..0x868])
        );
        assert_eq!(
            u32::from_be_bytes(img[0x86c..0x870].try_into().unwrap()),
            hash::crc32(&img[FHBD_IMG_HDR_LEN..])
        );

        let pkt = encode_fhbd_packet(FHBD_HWCFG_HG5382A3, img.len() as u32, 0, &img[..1024]);
        assert_eq!(pkt.len(), FHBD_TX_HDR_LEN + 1024);
        assert_eq!(&pkt[..4], b"FHBD");
        assert_eq!(&pkt[8..16], b"BCM6856X");
        assert_eq!(pkt[0x1a], 1);
        assert_eq!(u32::from_be_bytes(pkt[0x1c..0x20].try_into().unwrap()), 0x7d);
    }
}
