//! Report data and its text rendering.

use std::fmt::Write as _;

use serde::Serialize;

use crate::bootimg::BootHeader;
use crate::buildprop::{BuildInfo, FOTA_ZIP};
use crate::checks::{Finding, Verdict};
use crate::kernel::KernelInfo;
use crate::samsung::PackageName;

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub file: String,
    pub input: &'static str,
    /// The Odin package inside a ZIP.
    pub package_file: Option<String>,
    pub package: Option<PackageName>,
    /// BL, CP, CSC packages next to the AP one in the ZIP.
    pub other_parts: Vec<String>,
    pub boot: Option<BootHeader>,
    pub kernel: Option<KernelReport>,
    pub checks: Vec<Finding>,
    pub build: Option<BuildInfo>,
    pub contents: Vec<Entry>,
    /// False when `--quick` stopped before the end of the archive.
    pub contents_complete: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct KernelReport {
    pub info: Option<KernelInfo>,
    pub compression: &'static str,
    pub symbols: Option<usize>,
    pub config_embedded: bool,
    pub hardening: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub size: u64,
}

pub struct Style {
    pub color: bool,
    pub verbose: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn heading(&self, s: &str) -> String {
        self.paint("1", s)
    }

    fn verdict(&self, v: Verdict) -> String {
        match v {
            Verdict::Vulnerable => self.paint("1;31", "VULNERABLE"),
            Verdict::Patched => self.paint("1;32", "PATCHED"),
            Verdict::NotAffected => self.paint("32", "NOT AFFECTED"),
            Verdict::Unknown => self.paint("1;33", "UNKNOWN"),
        }
    }
}

const LABEL: usize = 17;

fn row(out: &mut String, label: &str, value: impl AsRef<str>) {
    let _ = writeln!(out, "  {label:<LABEL$}{}", value.as_ref());
}

fn opt_row(out: &mut String, label: &str, value: Option<impl AsRef<str>>) {
    if let Some(v) = value {
        row(out, label, v);
    }
}

pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    match bytes {
        0..1_000_000 => format!("{:.0} KB", b / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", b / 1e6),
        _ => format!("{:.1} GB", b / 1e9),
    }
}

/// Header, firmware name, boot header, kernel and checks.
pub fn render_kernel_part(r: &Report, st: &Style) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        st.heading(r.package_file.as_deref().unwrap_or(&r.file))
    );
    if r.package_file.is_some() {
        let _ = writeln!(out, "in {}", r.file);
    }

    let code = r.package.as_ref().and_then(|p| p.build.as_ref());
    let boot_has_os = r
        .boot
        .as_ref()
        .is_some_and(|b| b.os_version.is_some() || b.os_patch_level.is_some());
    if code.is_some() || boot_has_os || (st.verbose && r.boot.is_some()) {
        let _ = writeln!(out, "\n{}", st.heading("Firmware"));
    }
    if let Some(c) = code {
        row(&mut out, "Build", &c.code);
        row(
            &mut out,
            "Model",
            format!("SM-{}, region {}", c.model, c.region),
        );
        row(
            &mut out,
            "Released",
            format!("{} {}, build {}", c.month_name(), c.year, c.build),
        );
        let kind = c
            .update_type_name()
            .map_or(String::new(), |n| format!(" ({n})"));
        row(&mut out, "Update type", format!("{}{kind}", c.update_type));
        row(
            &mut out,
            "Bootloader rev",
            format!(
                "{}  (once flashed, firmware with a lower revision is refused)",
                c.bootloader_rev
            ),
        );
        row(
            &mut out,
            "OS upgrades",
            format!("{} since launch", c.os_upgrades),
        );
    }
    if let Some(b) = &r.boot {
        opt_row(
            &mut out,
            "Android",
            b.os_version.as_ref().map(|v| format!("{v} (boot header)")),
        );
        opt_row(
            &mut out,
            "Patch level",
            b.os_patch_level
                .as_ref()
                .map(|v| format!("{v} (boot header)")),
        );
        if st.verbose {
            row(
                &mut out,
                "Boot header",
                format!("v{}, page size {}", b.header_version, b.page_size),
            );
        }
    }

    if let Some(k) = &r.kernel {
        let _ = writeln!(out, "\n{}", st.heading("Kernel"));
        match &k.info {
            Some(i) => {
                row(&mut out, "Version", &i.release);
                if let Some(branch) = &i.gki_branch {
                    let pages = i
                        .page_size
                        .as_ref()
                        .map_or(String::new(), |p| format!(", {p} pages"));
                    row(&mut out, "GKI branch", format!("{branch}{pages}"));
                }
                opt_row(&mut out, "Compiler", i.compiler.as_ref());
                opt_row(&mut out, "Built", i.build_date.as_ref());
                if st.verbose {
                    row(&mut out, "Banner", &i.banner);
                }
            }
            None => row(&mut out, "Version", "no Linux version string found"),
        }
        if !k.hardening.is_empty() {
            row(&mut out, "Hardening", k.hardening.join(", "));
        }
        let symbols = k.symbols.map_or("symbol table not found".to_string(), |n| {
            format!("{n} symbols")
        });
        let config = if k.config_embedded {
            "config embedded"
        } else {
            "no embedded config"
        };
        row(&mut out, "Analysis", format!("{symbols}, {config}"));
        if st.verbose {
            row(&mut out, "Compression", k.compression);
        }
    }

    if !r.checks.is_empty() {
        let _ = writeln!(out, "\n{}", st.heading("Exploit checks"));
        for f in &r.checks {
            let title = format!("{} ({})", f.name, f.cves.join(", "));
            let _ = writeln!(out, "  {title:<44}{}", st.verdict(f.verdict));
            for e in &f.evidence {
                let _ = writeln!(out, "    {e}");
            }
            for n in &f.notes {
                let _ = writeln!(out, "    {} {n}", st.paint("33", "Note:"));
            }
        }
    }
    out
}

/// Build properties, package contents and notes.
pub fn render_rest(r: &Report, st: &Style) -> String {
    let mut out = String::new();

    if let Some(b) = &r.build {
        let _ = writeln!(
            out,
            "\n{}",
            st.heading(&format!("Build properties ({FOTA_ZIP})"))
        );
        opt_row(&mut out, "Model", b.model.as_ref());
        let android = match (&b.android, &b.sdk) {
            (Some(a), Some(s)) => Some(format!("{a}, SDK {s}")),
            (a, s) => a.clone().or(s.clone()),
        };
        opt_row(&mut out, "Android", android);
        opt_row(&mut out, "One UI", b.one_ui.as_ref());
        let patch = b
            .security_patch
            .as_ref()
            .map(|p| match &b.vendor_security_patch {
                Some(v) if v != p => format!("{p} (vendor {v})"),
                _ => p.clone(),
            });
        opt_row(&mut out, "Security patch", patch);
        let id = b.build_id.as_ref().map(|i| match &b.vendor_build_id {
            Some(v) if v != i => format!("{i} (vendor {v})"),
            _ => i.clone(),
        });
        opt_row(&mut out, "Build ID", id);
        opt_row(&mut out, "Fingerprint", b.fingerprint.as_ref());
        opt_row(&mut out, "Built", b.build_date.as_ref());
        let device = b.device.as_ref().map(|d| match &b.product {
            Some(p) => format!("{d} ({p})"),
            None => d.clone(),
        });
        opt_row(&mut out, "Device", device);
        let platform = b.platform.as_ref().map(|p| match &b.soc_manufacturer {
            Some(m) => format!("{p} ({m})"),
            None => p.clone(),
        });
        opt_row(&mut out, "Platform", platform);
        opt_row(&mut out, "Launch API level", b.first_api_level.as_ref());
        opt_row(&mut out, "Based on", b.base_build.as_ref());
        opt_row(&mut out, "Build type", b.build_type.as_ref());
    }

    let images: Vec<&Entry> = r
        .contents
        .iter()
        .filter(|e| !e.name.ends_with('/'))
        .collect();
    if r.contents_complete && !images.is_empty() {
        let _ = writeln!(out, "\n{}", st.heading("Package"));
        if st.verbose {
            for e in &images {
                row(&mut out, &size(e.size), &e.name);
            }
        } else {
            let names: Vec<&str> = images
                .iter()
                .filter(|e| !e.name.starts_with("meta-data/"))
                .map(|e| e.name.split('.').next().unwrap_or(&e.name))
                .collect();
            let total: u64 = images.iter().map(|e| e.size).sum();
            row(&mut out, "Images", names.join(", "));
            row(&mut out, "Size", format!("{} (compressed)", size(total)));
        }
    }
    if !r.other_parts.is_empty() {
        if images.is_empty() || !r.contents_complete {
            let _ = writeln!(out, "\n{}", st.heading("Package"));
        }
        row(&mut out, "Also in the ZIP", r.other_parts.join(", "));
    }

    for n in &r.notes {
        let _ = writeln!(out, "\n{} {n}", st.paint("33", "Note:"));
    }
    out
}
