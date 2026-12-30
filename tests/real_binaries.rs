// SPDX-License-Identifier: GPL-2.0-or-later
//! Optional integration tests against local device backups and built U-Boot images.
//!
//! Private hardware backups are never stored in Git. To run these tests against
//! your own backups, set:
//!   - `BCM685XX_TEST_LOADER_LIVE=/path/to/loader-stock-2mib.bin`
//!   - `BCM685XX_TEST_LOADER_POST=/path/to/loader-post-saveenv-2mib.bin`
//!   - `BCM685XX_TEST_UBOOT_BIN=/path/to/u-boot.bin`

use std::env;
use std::fs;
use std::path::PathBuf;

use bcm685xx_migration_tools::{board::BoardProfile, filestruct, g3000t, hash, image, uenv};

fn env_path(var: &str) -> Option<PathBuf> {
    let val = env::var(var).ok()?;
    let p = PathBuf::from(val);
    if p.exists() { Some(p) } else { None }
}

#[test]
fn verifies_real_stock_and_post_saveenv_loader_crcs() {
    let (Some(loader_live), Some(loader_post)) = (
        env_path("BCM685XX_TEST_LOADER_LIVE"),
        env_path("BCM685XX_TEST_LOADER_POST"),
    ) else {
        eprintln!("skipping optional real-binary loader CRC test (set BCM685XX_TEST_LOADER_LIVE and BCM685XX_TEST_LOADER_POST)");
        return;
    };

    let live = fs::read(&loader_live).expect("read live loader");
    let (live_info, live_env0, live_env1) =
        uenv::inspect_loader(&live).expect("inspect live loader");
    assert_eq!(live_info.copy0_crc, live_info.copy1_crc);
    assert!(live_info.copies_match);
    assert!(!live_info.already_migrated);
    assert_eq!(live_info.bootcmd, uenv::STOCK_BOOTCMD);
    let live_eth = live_env0.get(b"ethaddr").expect("live loader has ethaddr");
    assert!(!live_eth.is_empty());
    assert_eq!(live_env0.entries, live_env1.entries);

    let post = fs::read(&loader_post).expect("read post-saveenv loader");
    let (post_info, post_env0, _) =
        uenv::inspect_loader(&post).expect("inspect post-saveenv loader");
    assert_eq!(post_info.copy0_crc, post_info.copy1_crc);
    assert!(post_info.copies_match);
    assert!(post_info.already_migrated);
    assert_eq!(post_info.bootcmd, uenv::TEWA_BOOTCMD);
    assert_eq!(
        post_env0.get(b"stock_boot"),
        Some(uenv::STOCK_BOOTCMD.as_bytes())
    );
    assert_eq!(
        post_env0.get(b"tewa_once"),
        Some(uenv::TEWA_ONCE.as_bytes())
    );
    assert_eq!(post_env0.get(b"tewa_go"), Some(uenv::TEWA_GO.as_bytes()));
    assert_eq!(post_env0.get(b"tewa_chk"), Some(uenv::TEWA_CHK.as_bytes()));
    assert_eq!(
        post_env0.get(b"tewa_chain"),
        Some(uenv::TEWA_CHAIN.as_bytes())
    );
    assert_eq!(post_env0.get(b"ethaddr"), Some(live_eth));
}

#[test]
fn patches_real_loader_preserves_siblings_and_round_trips_uninstall() {
    let Some(loader_live) = env_path("BCM685XX_TEST_LOADER_LIVE") else {
        eprintln!("skipping optional real-binary loader patch test (set BCM685XX_TEST_LOADER_LIVE)");
        return;
    };
    let live = fs::read(&loader_live).expect("read live loader");
    let (orig_info, orig_env0, _) = uenv::inspect_loader(&live).unwrap();
    let orig_eth = orig_env0.get(b"ethaddr").expect("ethaddr present").to_vec();

    // Plan install on real live loader.
    let plan = uenv::plan_install(&live).expect("plan_install on live loader");
    assert_eq!(plan.old_copy0_crc, orig_info.copy0_crc);
    assert_eq!(plan.old_copy1_crc, orig_info.copy1_crc);
    assert!(plan.new_active_bytes < uenv::UENV_MAX_ACTIVE_BYTES);
    assert_eq!(plan.new_bootcmd, uenv::BCM_BOOTCMD);

    // Apply PEB 5 then PEB 2 to a copy of the live 2 MiB loader.
    let mut migrated = live.clone();
    migrated[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan.peb5);
    migrated[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&plan.peb2);

    // Every single byte outside the two uEnv slots (0x040000..0x044008 and 0x0af000..0x0b3008)
    // — including MCB1, SPL2, TPL1, MCB2, MCB3, SPL3 — MUST be identical byte-for-byte!
    assert_eq!(
        &migrated[..uenv::UENV0_OFFSET],
        &live[..uenv::UENV0_OFFSET]
    );
    assert_eq!(
        &migrated[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::UENV1_OFFSET],
        &live[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::UENV1_OFFSET]
    );
    assert_eq!(
        &migrated[uenv::UENV1_OFFSET + uenv::UENV_RECORD_SIZE..],
        &live[uenv::UENV1_OFFSET + uenv::UENV_RECORD_SIZE..]
    );

    // Verify all zero padding in the encoded payload tail.
    let rec0 = &migrated[uenv::UENV0_OFFSET..uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE];
    let rec1 = &migrated[uenv::UENV1_OFFSET..uenv::UENV1_OFFSET + uenv::UENV_RECORD_SIZE];
    assert_eq!(rec0, rec1);
    assert!(
        rec0[uenv::UENV_HEADER_SIZE + plan.new_active_bytes..]
            .iter()
            .all(|&b| b == 0)
    );

    // Verify inspect_loader recognizes the migrated image and preserves raw ethaddr bytes.
    let (mig_info, mig_env0, _) = uenv::inspect_loader(&migrated).unwrap();
    assert!(mig_info.already_migrated);
    assert!(mig_info.copies_match);
    assert_eq!(mig_info.copy0_crc, plan.new_crc);
    assert_eq!(mig_env0.get(b"ethaddr"), Some(orig_eth.as_slice()));
    for (k, v) in &orig_env0.entries {
        if k != b"bootcmd" {
            assert_eq!(mig_env0.get(k), Some(v.as_slice()));
        }
    }

    // Verify redundant uboot_env seed strips trailing `\n` from ethaddr.
    let trimmed_eth: Vec<u8> = orig_eth
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect();
    let mut expected_kv = b"ethaddr=".to_vec();
    expected_kv.extend_from_slice(&trimmed_eth);
    expected_kv.push(0);
    let env_seed = uenv::encode_redundant_env(&plan.base_env, "recovery", 1).unwrap();
    let seed_crc = u32::from_le_bytes(env_seed[0..4].try_into().unwrap());
    assert_eq!(seed_crc, hash::crc32(&env_seed[5..]));
    assert!(
        env_seed[5..]
            .windows(expected_kv.len())
            .any(|w| w == expected_kv.as_slice())
    );

    // Round-trip uninstall back to stock bootcmd and remove tewa_* keys.
    let unplan = uenv::plan_uninstall(&migrated).expect("plan_uninstall on migrated loader");
    assert_eq!(unplan.new_bootcmd, uenv::STOCK_BOOTCMD);

    let mut restored = migrated.clone();
    restored[uenv::PEB5_OFFSET..uenv::PEB5_OFFSET + uenv::PEB_SIZE].copy_from_slice(&unplan.peb5);
    restored[uenv::PEB2_OFFSET..uenv::PEB2_OFFSET + uenv::PEB_SIZE].copy_from_slice(&unplan.peb2);

    let (rest_info, rest_env0, _) = uenv::inspect_loader(&restored).unwrap();
    assert!(!rest_info.already_migrated);
    assert!(rest_info.copies_match);
    assert_eq!(rest_info.bootcmd, uenv::STOCK_BOOTCMD);
    assert_eq!(rest_env0.entries, orig_env0.entries);
    assert_eq!(
        &restored[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::UENV1_OFFSET],
        &live[uenv::UENV0_OFFSET + uenv::UENV_RECORD_SIZE..uenv::UENV1_OFFSET]
    );
    assert_eq!(
        &restored[uenv::UENV1_OFFSET + uenv::UENV_RECORD_SIZE..],
        &live[uenv::UENV1_OFFSET + uenv::UENV_RECORD_SIZE..]
    );
}

#[test]
fn validates_real_dualboot_uboot_and_rejects_bogus_images() {
    let Some(uboot_bin) = env_path("BCM685XX_TEST_UBOOT_BIN") else {
        eprintln!("skipping optional real-binary U-Boot test (set BCM685XX_TEST_UBOOT_BIN)");
        return;
    };
    let data = fs::read(&uboot_bin).expect("read u-boot.bin");
    let info = image::validate_uboot(&data).expect("validate real u-boot.bin");
    assert_eq!(info.size, data.len());
    assert!(info.banner.starts_with("U-Boot "));
    assert!(info.compatible.iter().any(|c| c.contains("bcm96856") || c.contains("bcm6856")));

    // Flipping entry instruction must fail.
    let mut bad_entry = data.clone();
    bad_entry[0..4].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    assert!(image::validate_uboot(&bad_entry).is_err());

    // Corrupting FDT magic must fail.
    let mut bad_fdt = data.clone();
    for w in bad_fdt.chunks_exact_mut(4) {
        if w == [0xd0, 0x0d, 0xfe, 0xed] {
            w[0] = 0x00;
        }
    }
    assert!(image::validate_uboot(&bad_fdt).is_err());

    // Truncating below 64 KiB must fail.
    assert!(image::validate_uboot(&data[..32 * 1024]).is_err());
    // Oversized image > 1.2 MiB must fail.
    let mut too_big = data;
    too_big.resize(image::MAX_UBOOT_SIZE + 1, 0);
    assert!(image::validate_uboot(&too_big).is_err());
}

#[test]
fn parses_and_rebuilds_real_g3000t_filestruct_and_mtd0_if_configured() {
    if let Some(cfe_path) = env_path("BCM685XX_TEST_G3000T_FILESTRUCT_CFE") {
        let raw = fs::read(&cfe_path).expect("read filestruct_cfe.bin");
        let entries = filestruct::parse_filestruct(&raw).expect("parse filestruct_cfe.bin");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "cferam.000");
        let rebuilt = filestruct::build_filestruct_cfe(&entries[0].data).unwrap();
        assert_eq!(rebuilt, raw, "filestruct_cfe.bin rebuild must match byte-for-byte");
    }

    if let Some(full_path) = env_path("BCM685XX_TEST_G3000T_FILESTRUCT_FULL") {
        let raw = fs::read(&full_path).expect("read filestruct_full.bin");
        let entries = filestruct::parse_filestruct(&raw).expect("parse filestruct_full.bin");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "96858.dtb");
        assert_eq!(entries[1].name, "nocomprlist");
        assert_eq!(entries[2].name, "vmlinux.lz");
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.data.as_slice()))
            .collect();
        let rebuilt = filestruct::build_filestruct(&refs).unwrap();
        assert_eq!(rebuilt, raw, "filestruct_full.bin rebuild must match byte-for-byte");
        let (hdr, _stream) = filestruct::parse_vmlinux_lz(&entries[2].data).unwrap();
        assert_eq!(hdr.load_addr, filestruct::G3000T_VMLINUX_LOAD_ADDR);
        assert_eq!(hdr.entry_point, filestruct::G3000T_VMLINUX_LOAD_ADDR);
        assert_eq!(hdr.comp_type, 0);
    }

    if let Some(mtd0_path) = env_path("BCM685XX_TEST_G3000T_MTD0") {
        let raw = fs::read(&mtd0_path).expect("read g3000t mtd0");
        let mtd0 = &raw[..g3000t::MTD0_SIZE];
        let scan = g3000t::scan_mtd0_nvram(mtd0);
        let nv = scan.primary.as_ref().expect("primary NVRAM_DATA @ 0x10580");
        assert!(nv.crc_valid());
        assert_eq!(nv.version, 6);
        assert_eq!(nv.board_id, "968580XREF");
        assert_eq!(scan.mirror_offsets, g3000t::CANONICAL_NVRAM_MIRRORS);
        let sbi = g3000t::find_sbi_header(mtd0).expect("SBI header in mtd0");
        assert_eq!(sbi.offset, g3000t::SBI_PRIMARY_OFFSET);
        let (prepared, plan) = g3000t::prepare_stage1_mtd0(mtd0, mtd0).unwrap();
        assert_eq!(prepared, mtd0);
        assert_eq!(plan.mirrors_updated, g3000t::CANONICAL_NVRAM_MIRRORS);
    }
}

#[test]
fn validates_cross_board_uboot_matrix_if_configured() {
    let Some(out_dir) = env_path("BCM685XX_TEST_UBOOT_OUTPUT_DIR") else {
        eprintln!("skipping optional U-Boot output matrix test (set BCM685XX_TEST_UBOOT_OUTPUT_DIR)");
        return;
    };
    let cases = [
        ("tewa-1108v", BoardProfile::Tewa1108v),
        ("fiberhome-hg5382a3", BoardProfile::FiberhomeHg5382a3),
        ("sony-g3000t", BoardProfile::SonyG3000t),
    ];
    for (dir_name, expected_board) in cases {
        let bin = fs::read(out_dir.join(dir_name).join("u-boot.bin")).expect("read u-boot.bin");
        let info = image::validate_uboot_for_board(&bin, expected_board)
            .unwrap_or_else(|e| panic!("{dir_name}/u-boot.bin failed for {expected_board:?}: {e}"));
        assert!(info.banner.starts_with("U-Boot "));
        for (_, other_board) in cases {
            if other_board != expected_board {
                assert!(
                    image::validate_uboot_for_board(&bin, other_board).is_err(),
                    "{dir_name}/u-boot.bin MUST be rejected for {other_board:?}"
                );
            }
        }
    }
}
