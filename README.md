# bcm685xx-migration-tools

100% pure-source Rust solderless (no-disassembly) privileged migration & rescue utility
for stock **Broadcom BCM685xx** optical gateways:

- **Tianyi TEWA-1108V (`BCM68560_B1`)** — Broadcom U-Boot 2019.07 `loader` (`uEnv1@0xaf000`) + `image` UBI (stock Linux 4.19)
- **FiberHome HG5382A3 (`BCM68560_B1`, `968560REF`)** — Broadcom U-Boot 2019.07 `loader` (`uEnv1@0xb5000`) + `image`/`ipg`/`factory` MTDs (stock Linux 4.19), plus pure-Rust OEM UDP 13456 (`FHBD`) rescue client
- **Sony NSD-G3000T / MARINER (`BCM68580_B0`, `968580XREF`)** — Broadcom CFE + 19-MTD `SCFLMAPOK` layout (stock Linux 4.1.52)

Compiles to a single static `aarch64-unknown-linux-musl` binary targeting **ARMv8.0-A (`cortex-a53`, zero LSE instructions)** with **zero proprietary blobs, zero `.ko` modules, and zero prebuilt U-Boot/UBIFS images**.

## Unified Partition & UBI Layout

All three boards share one board-agnostic control/firmware volume convention:

| Volume | Type | Purpose |
|---|---|---|
| `uboot` (vol 20 on BCM68560) | static | Custom PIE U-Boot (`0x06000000` on BCM68560) |
| `uboot_mode` (vol 21 / `kfs_1`) | dynamic (4 B) | `0` = custom U-Boot, `STOK` (`0x53544f4b`) = OEM stock, `TRY1` (`0x54525931`) = one-shot trial |
| `uboot_env` / `uboot_env_r` | dynamic (16 KiB × 2) | Redundant U-Boot environment (`boot_default`, `boot_once`, `bcm_debug`, `bcm_egress_port`) |
| `owrt` (vol 24) | dynamic | OpenWrt `sysupgrade.itb` FIT image |
| `rootfs_data` (vol 25) | dynamic (empty) | Auto-formatted UBIFS overlay on first boot (2 PEBs reserved for Fastmap) |
| `factory` (vol 26) | static (64 KiB) | Unified board calibration (`bcm685xx-factory`) |

Legacy volume names (`tewa_*`, `hg5382a3_*`, `g3000t_*`) remain supported at runtime in U-Boot and `fw_env`.

## Features

- **Automatic Board Profile Detection (`--board tewa-1108v | fiberhome-hg5382a3 | sony-g3000t`)**:
  - Auto-detects `tewa-1108v`, `fiberhome-hg5382a3`, or `sony-g3000t` from `/proc/mtd` and Device Tree (`968560REF` / `fiberhome,hg5382a3`).
  - Enforces **strict per-board FDT & `_TEXT_BASE` validation** so cross-board `u-boot.bin` images are always rejected.
- **Web Wizard (`--listen 0.0.0.0:3333`)**: Bilingual EN/ZH 3-step backup, flash, and rollback UI.
- **CLI Mode**:
  - `--board <tewa-1108v|fiberhome-hg5382a3|sony-g3000t>` — override board auto-detection.
  - `--check` — read-only inspection of MTDs, `loader`/`uEnv` or G3000T `mtd0`/`NVRAM_DATA`/`bootflag`/OTP, and UBI volumes.
  - `--dry-run [u-boot.bin] [--stage1 <stage1.bin>]` — validate images & migration plan without writing flash.
  - `--install <u-boot.bin> [--stage1 <stage1.bin>] [--force-otp-unverified]` — install unified U-Boot (Web recovery + return-to-stock).
  - `--install-hg-stage1 <u-boot.bin> --openwrt <sysupgrade.itb> --factory <factory.bin> [--trial-once]` — (HG5382A3 OEM Linux) Stage-1 install keeping active `rootfs1`/`felix1` and stock 164 MiB `mtdparts`.
  - `--install-hg-full <u-boot.bin> --openwrt <sysupgrade.itb> --factory <factory.bin>` — (HG5382A3 OpenWrt/initramfs) clean 253 MiB 3-partition rebuild (`loader`, 253 MiB `image`, 1 MiB `rsvd`).
  - `--gen-final-loader <in-loader.bin> <out-loader.bin>` — offline generator for the 253 MiB 3-part HG5382A3 `loader`.
  - `--boot-trial-once` / `--activate` / `--return-to-stock` — write `TRY1` / `0` / `STOK` cookie to `uboot_mode`.
  - `--rescue-hg-udp <shell|restore|probe> [--loader <2mib.bin>] [--target 192.168.1.1:13456] [--hwcfg 0x7d]` — offline PC rescue client for FiberHome HG5382A3 OEM U-Boot UDP 13456 (`FHBD` multi-pkg; rewrites ONLY `loader` PEB 2 & PEB 5, never touches SPL/MCB).
  - `--set-bootflag <slot1|slot2|try1|try2>` — (Sony G3000T) safely update `mtd12` bytes `7..9`.
  - `--uninstall` — restore stock boot path (`PEB 5 -> PEB 2` or G3000T rollback).
  - `--no-reboot` — skip automatic reboot after `--install*`.

## Build & Test

```sh
# Host unit & synthetic layout tests
cargo test --offline

# Static ARMv8.0-A (cortex-a53, no LSE) router binary
cargo build --release --offline --target aarch64-unknown-linux-musl
```

The resulting static binary is at:
`target/aarch64-unknown-linux-musl/release/bcm685xx-migration-tools`

## License

Licensed under the **GNU General Public License v2.0 or later** (`GPL-2.0-or-later`). See [LICENSE](LICENSE).
