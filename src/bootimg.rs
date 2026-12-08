//! Android boot image header (`ANDROID!`, versions 0 to 4).

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct BootHeader {
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_offset: u64,
    pub kernel_size: u32,
    /// From `os_version`, e.g. "16.0.0". None when the field is zero.
    pub os_version: Option<String>,
    /// From `os_version`, "YYYY-MM". The header has no day.
    pub os_patch_level: Option<String>,
}

pub const MAGIC: &[u8; 8] = b"ANDROID!";

pub fn parse_header(h: &[u8]) -> Option<BootHeader> {
    if h.len() < 1632 || &h[..8] != MAGIC {
        return None;
    }
    let u32_at = |p: usize| u32::from_le_bytes(h[p..p + 4].try_into().unwrap());
    let header_version = u32_at(40);
    let kernel_size = u32_at(8);
    let (page_size, os_raw) = if header_version >= 3 {
        (4096, u32_at(16))
    } else {
        (u32_at(36), u32_at(44))
    };
    if page_size == 0 || !page_size.is_power_of_two() {
        return None;
    }

    let (os_version, os_patch_level) = decode_os_version(os_raw);
    Some(BootHeader {
        header_version,
        page_size,
        kernel_offset: u64::from(page_size),
        kernel_size,
        os_version,
        os_patch_level,
    })
}

fn decode_os_version(raw: u32) -> (Option<String>, Option<String>) {
    let v = raw >> 11;
    let p = raw & 0x7ff;
    let version = (v != 0).then(|| {
        let (a, b, c) = ((v >> 14) & 0x7f, (v >> 7) & 0x7f, v & 0x7f);
        format!("{a}.{b}.{c}")
    });
    let patch = (p != 0).then(|| format!("{}-{:02}", (p >> 4) + 2000, p & 0xf));
    (version, patch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_version_android16_aug_2026() {
        // 16.0.0, 2026-08 as found in S948BXXS4AZHL.
        let raw = (16 << 14 << 11) | ((26 << 4) | 8);
        assert_eq!(
            decode_os_version(raw),
            (Some("16.0.0".into()), Some("2026-08".into()))
        );
    }
}
