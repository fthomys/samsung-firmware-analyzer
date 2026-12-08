//! Build properties from `meta-data/fota.zip`, Samsung's target-files style
//! archive at the end of the AP package.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek};

use flate2::read::DeflateDecoder;
use serde::Serialize;

use crate::samsung;

pub const FOTA_ZIP: &str = "meta-data/fota.zip";
const SYSTEM_PROP: &str = "SYSTEM/build.prop";
const VENDOR_PROP: &str = "VENDOR/build.prop";
pub const WANTED: [&str; 2] = [SYSTEM_PROP, VENDOR_PROP];

pub type Props = BTreeMap<String, String>;

pub fn parse_props(text: &str) -> Props {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BuildInfo {
    pub model: Option<String>,
    pub device: Option<String>,
    pub product: Option<String>,
    pub android: Option<String>,
    pub sdk: Option<String>,
    pub one_ui: Option<String>,
    pub security_patch: Option<String>,
    pub vendor_security_patch: Option<String>,
    pub build_id: Option<String>,
    pub vendor_build_id: Option<String>,
    pub fingerprint: Option<String>,
    pub build_date: Option<String>,
    pub build_type: Option<String>,
    pub platform: Option<String>,
    pub soc_manufacturer: Option<String>,
    pub first_api_level: Option<String>,
    /// Build this one was made on top of, from `ro.build.version.base_os`.
    pub base_build: Option<String>,
}

impl BuildInfo {
    pub fn from_props(system: &Props, vendor: &Props) -> BuildInfo {
        let get = |p: &Props, keys: &[&str]| {
            keys.iter()
                .find_map(|k| p.get(*k).filter(|v| !v.is_empty()).cloned())
        };
        let any = |keys: &[&str]| get(system, keys).or_else(|| get(vendor, keys));

        let build_type = match (any(&["ro.build.type"]), any(&["ro.build.tags"])) {
            (Some(t), Some(tags)) => Some(format!("{t}, {tags}")),
            (t, tags) => t.or(tags),
        };
        let base_build = any(&["ro.build.version.base_os"])
            .and_then(|fp| {
                fp.rsplit('/')
                    .nth(1)
                    .map(|s| s.split(':').next().unwrap_or(s).to_string())
            })
            .filter(|s| !s.is_empty());

        BuildInfo {
            model: any(&[
                "ro.product.system.model",
                "ro.product.vendor.model",
                "ro.product.model",
            ]),
            device: get(vendor, &["ro.product.vendor.device", "ro.product.device"]),
            product: any(&["ro.product.system.name", "ro.product.vendor.name"]),
            android: any(&[
                "ro.build.version.release",
                "ro.system.build.version.release",
            ]),
            sdk: any(&["ro.build.version.sdk_full", "ro.build.version.sdk"]),
            one_ui: any(&["ro.build.version.oneui"]).and_then(|v| samsung::one_ui_version(&v)),
            security_patch: get(system, &["ro.build.version.security_patch"]),
            vendor_security_patch: get(vendor, &["ro.vendor.build.security_patch"]),
            build_id: get(system, &["ro.build.id", "ro.system.build.id"]),
            vendor_build_id: get(vendor, &["ro.vendor.build.id"]),
            fingerprint: get(
                system,
                &["ro.system.build.fingerprint", "ro.build.fingerprint"],
            ),
            build_date: any(&["ro.build.date", "ro.system.build.date"]),
            build_type,
            platform: get(vendor, &["ro.board.platform", "ro.product.board"]),
            soc_manufacturer: get(vendor, &["ro.soc.manufacturer"]),
            first_api_level: get(vendor, &["ro.product.first_api_level"]),
            base_build,
        }
    }
}

pub fn build_info(files: &BTreeMap<String, Vec<u8>>) -> Option<BuildInfo> {
    let props = |name: &str| {
        files
            .get(name)
            .map(|b| parse_props(&String::from_utf8_lossy(b)))
    };
    let system = props(SYSTEM_PROP);
    let vendor = props(VENDOR_PROP);
    if system.is_none() && vendor.is_none() {
        return None;
    }
    Some(BuildInfo::from_props(
        &system.unwrap_or_default(),
        &vendor.unwrap_or_default(),
    ))
}

/// Reads the wanted members through the central directory.
pub fn read_members_seekable<R: Read + Seek>(reader: R) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut zip = zip::ZipArchive::new(reader).map_err(io::Error::other)?;
    let mut out = BTreeMap::new();
    for name in WANTED {
        if let Ok(mut f) = zip.by_name(name) {
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)?;
            out.insert(name.to_string(), buf);
        }
    }
    Ok(out)
}

/// Reads the wanted members from a stream via local file headers only. Entries that
/// use a data descriptor without sizes cannot be skipped and end the scan.
pub fn read_members_streaming<R: Read>(mut r: R) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    loop {
        let mut sig = [0u8; 4];
        if r.read_exact(&mut sig).is_err() || sig != *b"PK\x03\x04" {
            break;
        }
        let mut h = [0u8; 26];
        r.read_exact(&mut h)?;
        let le16 = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]);
        let le32 = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap());
        let flags = le16(2);
        let method = le16(4);
        let mut csize = u64::from(le32(14));
        let mut name = vec![0u8; usize::from(le16(22))];
        let mut extra = vec![0u8; usize::from(le16(24))];
        r.read_exact(&mut name)?;
        r.read_exact(&mut extra)?;
        if csize == 0xffff_ffff {
            csize = zip64_compressed_size(&extra).unwrap_or(csize);
        }
        if flags & 8 != 0 && csize == 0 {
            break;
        }

        let name = String::from_utf8_lossy(&name).into_owned();
        let mut data = (&mut r).take(csize);
        if WANTED.contains(&name.as_str()) {
            let mut buf = Vec::new();
            match method {
                0 => data.read_to_end(&mut buf)?,
                8 => DeflateDecoder::new(&mut data).read_to_end(&mut buf)?,
                _ => 0,
            };
            io::copy(&mut data, &mut io::sink())?;
            out.insert(name, buf);
            if out.len() == WANTED.len() {
                break;
            }
        } else {
            io::copy(&mut data, &mut io::sink())?;
        }
    }
    Ok(out)
}

/// The ZIP64 extra field (0x0001) holds the uncompressed size, then the compressed size.
fn zip64_compressed_size(extra: &[u8]) -> Option<u64> {
    let mut p = 0;
    while p + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[p], extra[p + 1]]);
        let len = usize::from(u16::from_le_bytes([extra[p + 2], extra[p + 3]]));
        if id == 1 && len >= 16 {
            return Some(u64::from_le_bytes(
                extra.get(p + 12..p + 20)?.try_into().ok()?,
            ));
        }
        p += 4 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn props_and_build_info() {
        let system = parse_props(
            "# comment\nro.product.system.model=SM-S948B\nro.build.version.release=16\n\
             ro.build.version.sdk_full=36.1\nro.build.version.oneui=80500\n\
             ro.build.version.security_patch=2026-08-05\nro.build.type=user\nro.build.tags=release-keys\n\
             ro.build.version.base_os=samsung/m3qxxx/m3q:16/BP4A.251205.006/S948BXXU2AZDE_OXM2AZDE:user/release-keys\n",
        );
        let info = BuildInfo::from_props(&system, &Props::new());
        assert_eq!(info.model.as_deref(), Some("SM-S948B"));
        assert_eq!(info.sdk.as_deref(), Some("36.1"));
        assert_eq!(info.one_ui.as_deref(), Some("8.5"));
        assert_eq!(info.build_type.as_deref(), Some("user, release-keys"));
        assert_eq!(info.base_build.as_deref(), Some("S948BXXU2AZDE_OXM2AZDE"));
    }
}
