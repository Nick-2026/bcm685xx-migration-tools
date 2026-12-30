# bcm685xx-migration-tools

100% pure-source Rust solderless (no-disassembly) privileged migration utility
for stock **Broadcom BCM685xx** optical gateways:

- **Tianyi TEWA-1108V (`BCM68560_B1`)** — Broadcom U-Boot 2019.07 `loader` + `image` UBI (stock Linux 4.19)
- **Sony NSD-G3000T / MARINER (`BCM68580_B0`, `968580XREF`)** — Broadcom CFE + 19-MTD `SCFLMAPOK` layout (stock Linux 4.1.52)

Compiles to a single static `aarch64-unknown-linux-musl` binary targeting **ARMv8.0-A (`cortex-a53`, zero LSE instructions)** with **zero proprietary blobs, zero `.ko` modules, and zero prebuilt U-Boot images**.

## Features

- **Automatic Board Profile Detection (`--board tewa-1108v | sony-g3000t`)**:
  - Auto-detects `tewa-1108v` (`loader` + `image` MTDs) or `sony-g3000t` (`cferom`, `flash_map`, `cferam1`, `kfs_1`, `kfs_2`, `bootflag`, `protect`) from `/proc/mtd` (with Device Tree fallback).
  - Enforces **strict per-board FDT validation** (`brcm,bcm96856` vs `brcm,bcm96858` / `sony,nsd-g3000t`) so cross-board `u-boot.bin` images are always rejected.
- **Dual Mode UX**:
  - **Web Wizard (`--listen 0.0.0.0:3333`)**: Bilingual EN/ZH 3-step UI adapting dynamically to the detected board:
    1. Back up all physical MTD partitions (skips `gluebi` mirrors where `/sys/class/mtd/mtdN/type == "ubi"`) and attached UBI volumes (`ubi0` on TEWA-1108V; all `ubi0..ubi17` devices on Sony NSD-G3000T) with streaming downloads and inline SHA-256 verification.
    2. Upload `u-boot.bin` (plus optional unsecure BCM96858 Stage-1 `mtd0` image on Sony NSD-G3000T) with strict size/entry/banner/FDT validation before writing.
    3. Done / Rollback screen with pre-flash backup download, `POST /api/rollback`, and `POST /api/reboot`.
  - **CLI Mode**:
    - `--board <tewa-1108v|sony-g3000t>` — override board auto-detection.
    - `--check` — read-only inspection of MTDs, `loader`/`uEnv` (TEWA) or `mtd0` `NVRAM_DATA` + `"nVrAmDaT"` mirrors + `mtd12` `bootflag` + OTP status (G3000T), and attached UBI volumes.
    - `--dry-run [u-boot.bin] [--stage1 <stage1.bin>]` — validate images & migration plan without writing flash.
    - `--install <u-boot.bin> [--stage1 <stage1.bin>] [--force-otp-unverified]` — perform full migration (reboots after 2 s unless `--no-reboot` is passed).
    - `--set-bootflag <slot1|slot2|try1|try2>` — (Sony G3000T) safely update `mtd12` bytes `7..9` (`eRcOmM.011`/`.022`/`.122`/`.211`) while strictly preserving `0x100..0x102`.
    - `--uninstall` — restore stock boot path (TEWA PEB 5 → PEB 2, or G3000T `mtd0`/`mtd2`/`mtd12` rollback).
    - `--no-reboot` — skip automatic reboot after `--install`.
    - `--listen <addr:port>` — override HTTP bind address (default `0.0.0.0:3333`).

## Safety Guarantees

### Tianyi TEWA-1108V (`BCM68560_B1`)
- **Strict UBI isolation (`vol_id >= 20`)**: stock volumes `0..18` are never modified, renamed, or deleted (`tewa_uboot`, `tewa_mode`, `tewa_env`, `tewa_env_r`).
- **Broadcom `uEnv` & Shared-PEB protection**: verifies `0x75456e76`, IEEE CRC32, active size `< 8184` B, preserves raw `ethaddr` bytes and siblings (`MCB1`, `SPL2`, `MCB2`, `MCB3`, `SPL3`), backs up & `fsync`s `/tmp/tewa1108v-loader-backup.bin`, checks `MEMGETBADBLOCK`, and writes + 128 KiB readback-verifies **PEB 5 first, then PEB 2**.

### Sony NSD-G3000T (`BCM68580_B0`)
- **Hard write-lock**: NEVER modifies `flash_map` (`mtd1`), `kfs_info_2`/`lib_info_2` (`mtd6`/`mtd7`), `kfs_2`/`lib_2` (`mtd10`/`mtd11` stock 2024), `pcbasn` (`mtd13`), `protect` (`mtd14`), `configuration` (`mtd15`), `app_data` (`mtd16`), `bluetooth` (`mtd17`), or `reserved_bbt` (`mtd18`).
- **Pre-flash backups**: backs up and `fsync`s `/tmp/g3000t-mtd0-backup.bin`, `/tmp/g3000t-mtd2-backup.bin`, and `/tmp/g3000t-mtd12-backup.bin` before erasing a single block.
- **Stage-1 (`mtd0`) NVRAM splicing & OTP gate**: validates Broadcom 60-byte SBI header + CRC32, checks SoC OTP status (refusing secure OTP; requiring `--force-otp-unverified` when `/dev/otp` cannot be read), and automatically splices & CRC-verifies live `cfe-v` (`0x010570`), primary `NVRAM_DATA` (`0x010580`), and all `"nVrAmDaT"` mirrors (`0x31808..0xd2808`).
- **Stage-2 (`cferam2` → `cferam1`) + `kfs_1` UBI setup**: packs `u-boot.bin` into pure-Rust `filestruct_cfe.bin` (`cferam.000`, `vol_id=10`), updates `mtd3` (`cferam2`) first then `mtd2` (`cferam1`), and seeds `mtd8` (`kfs_1`) with `g3000t_env`, `g3000t_env_r`, and `g3000t_mode` (refusing if `kfs_1` is mounted). Every PEB is bad-block checked (`MEMGETBADBLOCK`) and readback SHA-256 verified.

## Build & Test

```sh
# Host unit tests
cargo test --offline

# Static ARMv8.0-A (cortex-a53, no LSE) router binary
cargo build --release --offline --target aarch64-unknown-linux-musl
```

The resulting static binary is at:
`target/aarch64-unknown-linux-musl/release/bcm685xx-migration-tools`

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
