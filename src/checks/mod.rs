//! Exploit checks. Each one inspects the kernel and returns a verdict with
//! the evidence behind it.
//!
//! Adding a check: create a module in this directory, implement [`Check`]
//! and add it to [`all`]. The README has a walkthrough.

pub mod dirtyfrag;
pub mod wacomtouch;

use std::collections::BTreeMap;

use serde::Serialize;

use crate::kallsyms::Kallsyms;
use crate::kernel::KernelInfo;

/// What a check gets to look at.
pub struct Context<'a> {
    /// Decompressed arm64 kernel `Image`.
    pub image: &'a [u8],
    pub kernel: Option<&'a KernelInfo>,
    /// None when the kallsyms tables could not be recovered.
    pub symbols: Option<&'a Kallsyms>,
    /// Embedded config (CONFIG_IKCONFIG); "n" for options that are not set.
    pub config: Option<&'a BTreeMap<String, String>>,
    /// "YYYY-MM" from the boot image header. Only for notes, never for verdicts.
    pub patch_month: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Vulnerable,
    Patched,
    NotAffected,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub name: &'static str,
    pub cves: &'static [&'static str],
    pub verdict: Verdict,
    /// What the check saw in the code, one fact per line.
    pub evidence: Vec<String>,
    /// Remarks that do not change the verdict.
    pub notes: Vec<String>,
    /// Check-specific data for `--json`.
    pub details: serde_json::Value,
}

pub trait Check {
    /// Short identifier, used in JSON output.
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn cves(&self) -> &'static [&'static str];
    /// One line for `--list-checks`.
    fn summary(&self) -> &'static str;
    fn run(&self, ctx: &Context) -> Finding;

    fn finding(&self, verdict: Verdict) -> Finding {
        Finding {
            id: self.id(),
            name: self.name(),
            cves: self.cves(),
            verdict,
            evidence: Vec::new(),
            notes: Vec::new(),
            details: serde_json::Value::Null,
        }
    }
}

pub fn all() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(dirtyfrag::DirtyFrag),
        Box::new(wacomtouch::WacomTouch),
    ]
}

pub fn run_all(ctx: &Context) -> Vec<Finding> {
    all().iter().map(|c| c.run(ctx)).collect()
}
