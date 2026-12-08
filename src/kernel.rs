//! Kernel image: decompression, `Linux version` banner and embedded config.

use std::collections::BTreeMap;
use std::io::Read;

use anyhow::{Context, Result, bail};
use memchr::memmem;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct KernelInfo {
    pub release: String,
    /// e.g. (6, 12, 30)
    pub version: (u32, u32, u32),
    /// GKI branch such as "android16-6.12", when the release names one.
    pub gki_branch: Option<String>,
    pub page_size: Option<String>,
    pub compiler: Option<String>,
    pub build_date: Option<String>,
    pub banner: String,
}

pub fn decompress(raw: &[u8]) -> Result<(Vec<u8>, &'static str)> {
    match raw.get(..4) {
        Some([0x1f, 0x8b, ..]) => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(raw)
                .read_to_end(&mut out)
                .context("gzip kernel")?;
            Ok((out, "gzip"))
        }
        Some([0x02, 0x21, 0x4c, 0x18]) => Ok((lz4_legacy(raw)?, "lz4 (legacy)")),
        Some([0x04, 0x22, 0x4d, 0x18]) => {
            let mut out = Vec::new();
            lz4_flex::frame::FrameDecoder::new(raw)
                .read_to_end(&mut out)
                .context("lz4 kernel")?;
            Ok((out, "lz4"))
        }
        _ => Ok((raw.to_vec(), "none")),
    }
}

/// The `lz4 -l` format used by `Image.lz4`: a magic, then blocks of up to
/// 8 MiB output, each prefixed with its compressed size.
fn lz4_legacy(raw: &[u8]) -> Result<Vec<u8>> {
    const MAGIC: u32 = 0x184c_2102;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 8 << 20];
    let mut p = 4;
    while p + 4 <= raw.len() {
        let size = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
        p += 4;
        if size == MAGIC {
            continue;
        }
        if size == 0 || p + size as usize > raw.len() {
            break;
        }
        let n = lz4_flex::block::decompress_into(&raw[p..p + size as usize], &mut buf)
            .context("lz4 legacy block")?;
        out.extend_from_slice(&buf[..n]);
        p += size as usize;
    }
    if out.is_empty() {
        bail!("empty lz4 legacy stream");
    }
    Ok(out)
}

pub fn parse_banner(image: &[u8]) -> Option<KernelInfo> {
    let banner = memmem::find_iter(image, b"Linux version ")
        .filter_map(|p| {
            let rest = &image[p..image.len().min(p + 1024)];
            let end = rest.iter().position(|&c| c == b'\n' || c == 0)?;
            let line = std::str::from_utf8(&rest[..end]).ok()?;
            line.as_bytes()
                .get(14)
                .is_some_and(u8::is_ascii_digit)
                .then_some(line)
        })
        .next()?;

    let release = banner[14..].split(' ').next()?.to_string();
    let version = parse_version(&release)?;
    let gki_branch = release.split('-').find_map(|part| {
        part.strip_prefix("android")
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty())
            .map(|n| format!("android{n}-{}.{}", version.0, version.1))
    });
    let page_size = release
        .rsplit('-')
        .next()
        .filter(|s| matches!(*s, "4k" | "16k" | "64k"))
        .map(str::to_string);

    Some(KernelInfo {
        compiler: compiler(banner),
        build_date: build_date(banner),
        release,
        version,
        gki_branch,
        page_size,
        banner: banner.to_string(),
    })
}

fn parse_version(release: &str) -> Option<(u32, u32, u32)> {
    let numeric: String = release
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = numeric.split('.').map(|s| s.parse::<u32>().ok());
    Some((it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}

fn compiler(banner: &str) -> Option<String> {
    for key in ["clang version ", "gcc version "] {
        if let Some(p) = banner.find(key) {
            let ver: String = banner[p + key.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
                .collect();
            let name = key.split(' ').next().unwrap();
            return Some(format!("{name} {ver}"));
        }
    }
    None
}

/// The banner ends with the `uname -v` date, e.g. "Wed Aug 26 01:39:01 UTC 2026".
fn build_date(banner: &str) -> Option<String> {
    ["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun "]
        .iter()
        .filter_map(|d| banner.rfind(d))
        .max()
        .map(|p| banner[p..].trim().to_string())
}

/// Kernel config embedded with CONFIG_IKCONFIG, between `IKCFG_ST` and `IKCFG_ED`.
pub fn ikconfig(image: &[u8]) -> Option<BTreeMap<String, String>> {
    let start = memmem::find(image, b"IKCFG_ST")? + 8;
    let len = memmem::find(&image[start..], b"IKCFG_ED")?;
    let mut text = String::new();
    flate2::read::GzDecoder::new(&image[start..start + len])
        .read_to_string(&mut text)
        .ok()?;

    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some(name) = line
            .strip_prefix("# ")
            .and_then(|l| l.strip_suffix(" is not set"))
        {
            map.insert(name.to_string(), "n".to_string());
        } else if let Some((k, v)) = line.split_once('=')
            && k.starts_with("CONFIG_")
        {
            map.insert(k.to_string(), v.trim_matches('"').to_string());
        }
    }
    Some(map)
}

/// Exploit mitigations compiled into the kernel, by config option. Built in
/// does not always mean switched on (MTE needs hardware and a boot flag).
pub fn hardening(config: &BTreeMap<String, String>) -> Vec<&'static str> {
    const OPTIONS: [(&str, &str); 11] = [
        ("CONFIG_UH", "Samsung uH hypervisor"),
        ("CONFIG_RKP", "RKP"),
        ("CONFIG_KDP", "KDP"),
        ("CONFIG_SECURITY_DEFEX", "DEFEX"),
        ("CONFIG_CFI_CLANG", "CFI"),
        ("CONFIG_SHADOW_CALL_STACK", "shadow call stack"),
        ("CONFIG_ARM64_PTR_AUTH_KERNEL", "PAC"),
        ("CONFIG_ARM64_BTI_KERNEL", "BTI"),
        ("CONFIG_ARM64_MTE", "MTE"),
        ("CONFIG_RANDOMIZE_BASE", "KASLR"),
        ("CONFIG_STACKPROTECTOR_STRONG", "stack protector"),
    ];
    OPTIONS
        .iter()
        .filter(|(k, _)| match config.get(*k) {
            Some(v) => v == "y",
            // Before 5.14 in-kernel PAC had no option of its own.
            None => {
                *k == "CONFIG_ARM64_PTR_AUTH_KERNEL"
                    && config
                        .get("CONFIG_ARM64_PTR_AUTH")
                        .is_some_and(|v| v == "y")
            }
        })
        .map(|(_, label)| *label)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BANNER: &str = "Linux version 6.12.30-android16-5-pd30ff70-abogkiS948BXXS4AZHL-4k (kleaf@build-host) (Android (14043575, +pgo, +bolt, +lto, +mlgo, based on r536225) clang version 19.0.1 (https://android.googlesource.com/toolchain/llvm-project b3a530ec6537146650e42be89f1089e9a3588460), LLD 19.0.1) #1 SMP PREEMPT Wed Aug 26 01:39:01 UTC 2026\n";

    #[test]
    fn gki_banner() {
        let k = parse_banner(BANNER.as_bytes()).unwrap();
        assert_eq!(k.version, (6, 12, 30));
        assert_eq!(k.gki_branch.as_deref(), Some("android16-6.12"));
        assert_eq!(k.page_size.as_deref(), Some("4k"));
        assert_eq!(k.compiler.as_deref(), Some("clang 19.0.1"));
        assert_eq!(
            k.build_date.as_deref(),
            Some("Wed Aug 26 01:39:01 UTC 2026")
        );
    }

    #[test]
    fn non_gki_release() {
        assert_eq!(parse_version("4.19.157-perf+"), Some((4, 19, 157)));
        assert_eq!(parse_version("5.4"), Some((5, 4, 0)));
    }
}
