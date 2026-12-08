//! Samsung build codes such as `S948BXXS4AZHL` and Odin package file names.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BuildCode {
    pub code: String,
    /// Model without the "SM-" prefix, e.g. "S948B".
    pub model: String,
    pub region: String,
    pub update_type: char,
    /// The bootloader ("binary") revision. Samsung's bootloader refuses
    /// firmware with a lower revision once this one is flashed.
    pub bootloader_rev: u32,
    /// 0 for the Android version the device launched with, 1 after the first upgrade.
    pub os_upgrades: u32,
    pub year: u32,
    pub month: u32,
    pub build: char,
}

impl BuildCode {
    pub fn update_type_name(&self) -> Option<&'static str> {
        match self.update_type {
            'U' => Some("feature update"),
            'S' => Some("security update"),
            _ => None,
        }
    }

    pub fn month_name(&self) -> &'static str {
        const NAMES: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        NAMES[(self.month - 1) as usize]
    }
}

fn alnum_value(c: char) -> Option<u32> {
    match c {
        '0'..='9' => Some(c as u32 - '0' as u32),
        'A'..='Z' => Some(c as u32 - 'A' as u32 + 10),
        _ => None,
    }
}

/// The last six characters are fixed: update type, bootloader revision,
/// OS upgrade letter, year, month, build. Two region letters come before them.
pub fn parse_build_code(s: &str) -> Option<BuildCode> {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    if !(11..=16).contains(&n)
        || !chars
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return None;
    }
    let [update_type, rev, major, year, month, build] = chars[n - 6..] else {
        return None;
    };
    let region: String = chars[n - 8..n - 6].iter().collect();
    let model: String = chars[..n - 8].iter().collect();
    if !region.chars().all(|c| c.is_ascii_uppercase())
        || !model.starts_with(|c: char| c.is_ascii_uppercase())
        || !model.chars().any(|c| c.is_ascii_digit())
        || !update_type.is_ascii_uppercase()
        || !major.is_ascii_uppercase()
        || !year.is_ascii_uppercase()
        || !('A'..='L').contains(&month)
    {
        return None;
    }

    // 'W' is 2023 and 'Z' 2026; the letters wrap around after that.
    let mut year_num = 2001 + (year as u32 - 'A' as u32);
    if year_num < 2010 {
        year_num += 26;
    }
    Some(BuildCode {
        code: s.to_string(),
        model,
        region,
        update_type,
        bootloader_rev: alnum_value(rev)?,
        os_upgrades: major as u32 - 'A' as u32,
        year: year_num,
        month: month as u32 - 'A' as u32 + 1,
        build,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageName {
    /// AP, BL, CP, CSC or HOME_CSC.
    pub part: String,
    pub build: Option<BuildCode>,
    /// Remaining name fields, e.g. "user", "low", "ship", "meta", "OS16".
    pub tags: Vec<String>,
}

/// Parses `AP_S948BXXS4AZHL_S948BXXS4AZHL_MQB113932606_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5`.
pub fn parse_package_name(file_name: &str) -> Option<PackageName> {
    let base = file_name.rsplit(['/', '\\']).next()?;
    let stem = base
        .trim_end_matches(".zip")
        .trim_end_matches(".md5")
        .trim_end_matches(".tar");
    let (part, rest) = if let Some(rest) = stem.strip_prefix("HOME_CSC_") {
        ("HOME_CSC", rest)
    } else {
        stem.split_once('_')?
    };
    if !matches!(part, "AP" | "BL" | "CP" | "CSC" | "HOME_CSC") {
        return None;
    }
    let fields: Vec<&str> = rest.split('_').collect();
    let build = fields.iter().find_map(|f| parse_build_code(f));
    let tags = fields
        .iter()
        .filter(|f| parse_build_code(f).is_none())
        .map(|f| f.to_string())
        .collect();
    Some(PackageName {
        part: part.to_string(),
        build,
        tags,
    })
}

/// "80500" from `ro.build.version.oneui` is One UI 8.5.
pub fn one_ui_version(raw: &str) -> Option<String> {
    let v: u32 = raw.trim().parse().ok()?;
    let (major, minor, patch) = (v / 10000, (v / 100) % 100, v % 100);
    if major == 0 {
        return None;
    }
    Some(if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s26_ultra_build() {
        let b = parse_build_code("S948BXXS4AZHL").unwrap();
        assert_eq!(b.model, "S948B");
        assert_eq!(b.region, "XX");
        assert_eq!(b.update_type, 'S');
        assert_eq!(b.bootloader_rev, 4);
        assert_eq!(b.os_upgrades, 0);
        assert_eq!((b.year, b.month), (2026, 8));
        assert_eq!(b.build, 'L');
    }

    #[test]
    fn letter_bootloader_and_us_model() {
        let b = parse_build_code("S928USQSAAXB1").unwrap();
        assert_eq!(b.model, "S928U");
        assert_eq!(b.region, "SQ");
        assert_eq!(b.bootloader_rev, 10);
        assert_eq!(b.year, 2024);
    }

    #[test]
    fn rejects_other_tokens() {
        assert!(parse_build_code("MQB113932606").is_none());
        assert!(parse_build_code("REV00").is_none());
    }

    #[test]
    fn package_name() {
        let p = parse_package_name(
            "AP_S948BXXS4AZHL_S948BXXS4AZHL_MQB113932606_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5",
        )
        .unwrap();
        assert_eq!(p.part, "AP");
        assert_eq!(p.build.unwrap().code, "S948BXXS4AZHL");
        assert!(p.tags.contains(&"OS16".to_string()));
    }

    #[test]
    fn one_ui() {
        assert_eq!(one_ui_version("80500").as_deref(), Some("8.5"));
        assert_eq!(one_ui_version("60101").as_deref(), Some("6.1.1"));
    }
}
