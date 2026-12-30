// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::BTreeSet;

/// Supported Broadcom BCM685xx target boards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardProfile {
    /// Tianyi TEWA-1108V (BCM68560_B1, U-Boot 2019.07 `loader` + `image` UBI).
    Tewa1108v,
    /// FiberHome HG5382A3 (`968560REF`, BCM68560_B1, U-Boot 2019.07 `loader` + `image`/`ipg`/`factory`).
    FiberhomeHg5382a3,
    /// Sony NSD-G3000T / MARINER (BCM68580_B0, CFE + 19-MTD `SCFLMAPOK` layout).
    SonyG3000t,
}

/// Physical MTD partition names that uniquely identify Sony NSD-G3000T.
pub const G3000T_SIGNATURE_MTDS: &[&str] = &[
    "cferom",
    "flash_map",
    "cferam1",
    "kfs_1",
    "kfs_2",
    "bootflag",
    "protect",
];

impl BoardProfile {
    pub fn from_cli_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tewa-1108v" | "tewa" | "bcm6856" | "bcm96856" => Ok(Self::Tewa1108v),
            "fiberhome-hg5382a3" | "hg5382a3" | "hg" | "968560ref" => Ok(Self::FiberhomeHg5382a3),
            "sony-g3000t" | "g3000t" | "nsd-g3000t" | "bcm6858" | "bcm96858" => {
                Ok(Self::SonyG3000t)
            }
            other => Err(format!(
                "Unknown --board value \"{other}\"; expected \"tewa-1108v\", \"fiberhome-hg5382a3\", or \"sony-g3000t\""
            )),
        }
    }

    pub fn cli_id(self) -> &'static str {
        match self {
            Self::Tewa1108v => "tewa-1108v",
            Self::FiberhomeHg5382a3 => "fiberhome-hg5382a3",
            Self::SonyG3000t => "sony-g3000t",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Tewa1108v => "Tianyi TEWA-1108V (Broadcom BCM68560_B1)",
            Self::FiberhomeHg5382a3 => "FiberHome HG5382A3 (Broadcom BCM68560_B1)",
            Self::SonyG3000t => "Sony NSD-G3000T (Broadcom BCM68580_B0)",
        }
    }

    pub fn is_bcm6856_fld(self) -> bool {
        matches!(self, Self::Tewa1108v | Self::FiberhomeHg5382a3)
    }

    pub fn expected_compats(self) -> &'static [&'static str] {
        match self {
            Self::Tewa1108v => &[
                "tianyi,tewa-1108v",
                "ty,tewa-1108v",
                "brcm,bcm96856",
                "brcm,bcm6856",
            ],
            Self::FiberhomeHg5382a3 => &["fiberhome,hg5382a3", "fh,hg5382a3"],
            Self::SonyG3000t => &["sony,nsd-g3000t", "brcm,bcm96858", "brcm,bcm6858"],
        }
    }

    pub fn forbidden_compats(self) -> &'static [&'static str] {
        match self {
            Self::Tewa1108v => &[
                "fiberhome,hg5382a3",
                "fh,hg5382a3",
                "sony,nsd-g3000t",
                "brcm,bcm6858",
            ],
            Self::FiberhomeHg5382a3 => &[
                "tianyi,tewa-1108v",
                "ty,tewa-1108v",
                "sony,nsd-g3000t",
                "brcm,bcm6858",
            ],
            Self::SonyG3000t => &[
                "tianyi,tewa-1108v",
                "fiberhome,hg5382a3",
                "brcm,bcm6856",
            ],
        }
    }

    pub fn expected_model_tokens(self) -> &'static [&'static str] {
        match self {
            Self::Tewa1108v => &["TEWA-1108V"],
            Self::FiberhomeHg5382a3 => &["HG5382A3", "968560REF"],
            Self::SonyG3000t => &["BCM6858", "G3000T", "968580"],
        }
    }

    /// Detect board profile from a set of physical MTD partition names.
    pub fn detect_from_mtd_names<'a, I>(names: I) -> Option<Self>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let set: BTreeSet<&str> = names.into_iter().collect();
        if G3000T_SIGNATURE_MTDS.iter().all(|name| set.contains(name)) {
            return Some(Self::SonyG3000t);
        }
        if set.contains("loader")
            && set.contains("image")
            && (set.contains("ipg") || set.contains("factory"))
        {
            return Some(Self::FiberhomeHg5382a3);
        }
        if set.contains("loader") && set.contains("image") {
            return Some(Self::Tewa1108v);
        }
        None
    }

    /// Detect board profile from Device Tree `compatible` NUL-separated string bytes.
    pub fn detect_from_dt_compat(raw: &[u8]) -> Option<Self> {
        let mut generic_6856 = false;
        for entry in raw.split(|&b| b == 0) {
            let Ok(text) = std::str::from_utf8(entry) else {
                continue;
            };
            if matches!(text, "sony,nsd-g3000t" | "brcm,bcm96858" | "brcm,bcm6858") {
                return Some(Self::SonyG3000t);
            }
            if matches!(text, "fiberhome,hg5382a3" | "fh,hg5382a3") {
                return Some(Self::FiberhomeHg5382a3);
            }
            if matches!(text, "tianyi,tewa-1108v" | "ty,tewa-1108v") {
                return Some(Self::Tewa1108v);
            }
            if matches!(text, "brcm,bcm96856" | "brcm,bcm6856") {
                generic_6856 = true;
            }
        }
        generic_6856.then_some(Self::Tewa1108v)
    }

    /// Detect board profile from Device Tree `model` bytes.
    pub fn detect_from_dt_model(raw: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(raw).ok()?.trim_end_matches('\0').trim();
        let upper = text.to_ascii_uppercase();
        if upper.contains("HG5382A3") || upper.contains("968560REF") {
            return Some(Self::FiberhomeHg5382a3);
        }
        if upper.contains("G3000T") || upper.contains("968580") {
            return Some(Self::SonyG3000t);
        }
        if upper.contains("TEWA-1108V") {
            return Some(Self::Tewa1108v);
        }
        None
    }

    /// Auto-detect the running board on Linux (or return the forced CLI override).
    #[cfg(target_os = "linux")]
    pub fn detect_live(forced: Option<Self>) -> Result<Self, String> {
        if let Some(board) = forced {
            return Ok(board);
        }
        for path in [
            "/proc/device-tree/compatible",
            "/sys/firmware/devicetree/base/compatible",
        ] {
            if let Ok(raw) = std::fs::read(path) {
                for entry in raw.split(|&b| b == 0) {
                    if let Ok(text) = std::str::from_utf8(entry) {
                        if matches!(text, "fiberhome,hg5382a3" | "fh,hg5382a3") {
                            return Ok(Self::FiberhomeHg5382a3);
                        }
                        if matches!(text, "tianyi,tewa-1108v" | "ty,tewa-1108v") {
                            return Ok(Self::Tewa1108v);
                        }
                        if matches!(text, "sony,nsd-g3000t" | "brcm,bcm96858" | "brcm,bcm6858") {
                            return Ok(Self::SonyG3000t);
                        }
                    }
                }
            }
        }
        for path in [
            "/proc/device-tree/model",
            "/sys/firmware/devicetree/base/model",
        ] {
            if let Ok(raw) = std::fs::read(path)
                && let Some(board) = Self::detect_from_dt_model(&raw)
            {
                return Ok(board);
            }
        }
        if let Ok(all) = crate::mtd::discover_partitions() {
            let physical = crate::mtd::physical_partitions(&all);
            if let Some(board) =
                Self::detect_from_mtd_names(physical.iter().map(|p| p.name.as_str()))
            {
                return Ok(board);
            }
        }
        for path in [
            "/proc/device-tree/compatible",
            "/sys/firmware/devicetree/base/compatible",
        ] {
            if let Ok(raw) = std::fs::read(path)
                && let Some(board) = Self::detect_from_dt_compat(&raw)
            {
                return Ok(board);
            }
        }
        Err(
            "Unable to auto-detect board from /proc/mtd or Device Tree; pass --board tewa-1108v, fiberhome-hg5382a3, or sony-g3000t"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tewa_and_hg5382a3_from_mtd_names() {
        assert_eq!(
            BoardProfile::detect_from_mtd_names(["wholeflash", "loader", "image"]),
            Some(BoardProfile::Tewa1108v)
        );
        assert_eq!(
            BoardProfile::detect_from_mtd_names(["brcmnand.0", "loader", "image", "ipg", "factory"]),
            Some(BoardProfile::FiberhomeHg5382a3)
        );
    }

    #[test]
    fn detects_sony_g3000t_from_19_mtd_names() {
        let names = [
            "cferom",
            "flash_map",
            "cferam1",
            "cferam2",
            "kfs_info_1",
            "lib_info_1",
            "kfs_info_2",
            "lib_info_2",
            "kfs_1",
            "lib_1",
            "kfs_2",
            "lib_2",
            "bootflag",
            "pcbasn",
            "protect",
            "configuration",
            "app_data",
            "bluetooth",
            "reserved_bbt",
        ];
        assert_eq!(
            BoardProfile::detect_from_mtd_names(names),
            Some(BoardProfile::SonyG3000t)
        );
    }

    #[test]
    fn parses_cli_board_names_and_dt_compat() {
        assert_eq!(
            BoardProfile::from_cli_str("tewa-1108v").unwrap(),
            BoardProfile::Tewa1108v
        );
        assert_eq!(
            BoardProfile::from_cli_str("fiberhome-hg5382a3").unwrap(),
            BoardProfile::FiberhomeHg5382a3
        );
        assert_eq!(
            BoardProfile::from_cli_str("hg5382a3").unwrap(),
            BoardProfile::FiberhomeHg5382a3
        );
        assert_eq!(
            BoardProfile::from_cli_str("sony-g3000t").unwrap(),
            BoardProfile::SonyG3000t
        );
        assert!(BoardProfile::from_cli_str("unknown-board").is_err());

        assert_eq!(
            BoardProfile::detect_from_dt_compat(b"fiberhome,hg5382a3\0brcm,bcm6856\0"),
            Some(BoardProfile::FiberhomeHg5382a3)
        );
        assert_eq!(
            BoardProfile::detect_from_dt_model(b"968560REF\0"),
            Some(BoardProfile::FiberhomeHg5382a3)
        );
        assert_eq!(
            BoardProfile::detect_from_dt_compat(b"sony,nsd-g3000t\0brcm,bcm6858\0"),
            Some(BoardProfile::SonyG3000t)
        );
        assert_eq!(
            BoardProfile::detect_from_dt_compat(b"tianyi,tewa-1108v\0brcm,bcm6856\0"),
            Some(BoardProfile::Tewa1108v)
        );
    }
}
