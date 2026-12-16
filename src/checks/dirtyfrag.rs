//! Dirty Frag (CVE-2026-43284) check on the kernel code itself.
//!
//! The upstream fix ("xfrm: esp: avoid in-place decrypt on shared skb frags")
//! has two halves, and a kernel is only safe with both:
//!
//! * receiver: `esp_input()`/`esp6_input()` stop taking the no-COW fast path
//!   when `skb_has_shared_frag()` is true. Compiled, that is a bit test on
//!   `skb_shinfo(skb)->flags` bit 1 (5.10: `tx_flags` bit 5) next to the
//!   existing `frag_list` check.
//! * sender: the UDP splice path marks its frags with `SKBFL_SHARED_FRAG`
//!   (`__ip_append_data`, `__ip6_append_data`; `ip_append_page` before 6.5).
//!   The first 5.15/6.1 backports set the bit in `tx_flags` instead, which
//!   leaves IPv4 exploitable.
//!
//! The security patch level is not used: Samsung betas have reported a newer
//! patch level while still shipping the vulnerable kernel.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{Check, Context, Finding, Verdict};
use crate::arm64::{Insn, LogicalOp, decode};
use crate::kallsyms::Kallsyms;

/// First patch level that lists the fix: Google ASB 2026-11-05, Samsung SMR NOV-2026.
const FIX_MONTH: &str = "2026-11";

pub struct DirtyFrag;

impl Check for DirtyFrag {
    fn id(&self) -> &'static str {
        "dirtyfrag"
    }

    fn name(&self) -> &'static str {
        "Dirty Frag"
    }

    fn cves(&self) -> &'static [&'static str] {
        &["CVE-2026-43284"]
    }

    fn summary(&self) -> &'static str {
        "ESP decrypts spliced page-cache pages in place (esp_input/esp6_input)"
    }

    fn run(&self, ctx: &Context) -> Finding {
        let Some(syms) = ctx.symbols else {
            let mut f = self.finding(Verdict::Unknown);
            f.evidence
                .push("kernel symbol table (kallsyms) not found, code cannot be located".into());
            return f;
        };
        let version = ctx.kernel.map_or((0, 0, 0), |k| k.version);
        let result = check(ctx.image, syms, ctx.config, version);

        let mut f = self.finding(result.verdict);
        for fam in [&result.ipv4, &result.ipv6] {
            f.evidence.extend(describe(fam));
        }
        if let Some(month) = ctx.patch_month {
            let claims_fix = month >= FIX_MONTH;
            match result.verdict {
                Verdict::Vulnerable if claims_fix => f.notes.push(format!(
                    "Patch level {month} should include this fix (listed since {FIX_MONTH}), but the kernel code does not contain it."
                )),
                Verdict::Patched if !claims_fix => f.notes.push(format!(
                    "The kernel has the fix although patch level {month} is older than {FIX_MONTH}, the first one that lists it."
                )),
                _ => {}
            }
        }
        f.details = serde_json::to_value(&result).unwrap_or_default();
        f
    }
}

fn describe(fam: &Family) -> Vec<String> {
    let rf = fam.receiver_fn;
    let first = match fam.receiver {
        Receiver::Fixed => format!("{rf}: in-place fast path checks for shared frags"),
        Receiver::Unguarded => format!("{rf}: in-place fast path has no shared-frag check"),
        Receiver::NoFastPath => format!("{rf}: no in-place fast path recognised"),
        Receiver::NotBuilt => format!("{rf}: ESP for this family is not built into the kernel"),
        Receiver::Module => format!("{rf}: ESP is a loadable module, which is not inside boot.img"),
        Receiver::Missing => format!("{rf}: not found in the symbol table"),
    };
    let mut lines = vec![first];
    let senders = fam.sender_fns.first().map_or("sender", String::as_str);
    match fam.sender {
        Sender::Marks => lines.push(format!("{senders}: marks spliced frags as shared")),
        Sender::WrongField => lines.push(format!(
            "{senders}: sets the bit in tx_flags instead of flags, so the receiver check never fires (incomplete backport)"
        )),
        Sender::Unmarked => lines.push(format!(
            "{senders}: does not mark spliced frags, so the receiver check never fires"
        )),
        Sender::Missing if fam.receiver == Receiver::Fixed => {
            lines.push("UDP splice path not found, sender half of the fix unverified".into())
        }
        Sender::Missing | Sender::NotApplicable => {}
    }
    lines
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Receiver {
    /// Fast path guarded by the shared-frag test.
    Fixed,
    /// Fast path without the shared-frag test.
    Unguarded,
    /// Function found, but no in-place fast path recognised.
    NoFastPath,
    /// ESP for this address family is not built into the kernel.
    NotBuilt,
    /// ESP is a loadable module, which lives outside boot.img.
    Module,
    /// Symbol not found and the config does not say why.
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sender {
    Marks,
    /// The `tx_flags` variant of the first 5.15/6.1 backports.
    WrongField,
    Unmarked,
    /// No splice path for this family on this kernel (IPv6 before 6.5).
    NotApplicable,
    Missing,
}

#[derive(Debug, Clone, Serialize)]
pub struct Family {
    pub receiver: Receiver,
    pub receiver_fn: &'static str,
    pub sender: Sender,
    pub sender_fns: Vec<String>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub cve: &'static str,
    pub verdict: Verdict,
    pub ipv4: Family,
    pub ipv6: Family,
}

/// `(sk_buff.head offset, sk_buff.end offset)`: identifies `skb_shinfo(skb)`.
type Key = (i64, i64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Val {
    Unknown,
    Loaded { off: i64, size: u8 },
    Shinfo(Key),
    ShinfoPtr(Key, i64),
    ShinfoByte(Key, i64),
    ShinfoByteOr(Key, i64, u64),
}

#[derive(Default)]
struct Scan {
    frag_list_checks: Vec<Key>,
    bit_tests: Vec<(Key, i64, u32)>,
    flag_sets: Vec<(Key, i64, u64)>,
}

fn shinfo_key(a: Val, b: Val) -> Option<Key> {
    match (a, b) {
        (Val::Loaded { off: h, size: 8 }, Val::Loaded { off: e, size: 4 })
        | (Val::Loaded { off: e, size: 4 }, Val::Loaded { off: h, size: 8 }) => Some((h, e)),
        _ => None,
    }
}

fn set(regs: &mut [Val; 32], r: u8, v: Val) {
    if r != 31 {
        regs[usize::from(r)] = v;
    }
}

/// Tracks which registers hold `skb_shinfo(skb)` and bytes loaded from it in one linear
/// pass; branches are not followed since the patterns sit in straight-line code.
fn scan(code: &[u8]) -> Scan {
    let insns: Vec<Insn> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| decode(u32::from_le_bytes(*c)))
        .collect();
    let mut regs = [Val::Unknown; 32];
    let mut out = Scan::default();

    for (i, insn) in insns.iter().enumerate() {
        match *insn {
            Insn::Load {
                size,
                rt,
                rn,
                offset,
            } => {
                let v = match regs[usize::from(rn)] {
                    Val::Shinfo(k) if size == 1 => Val::ShinfoByte(k, offset),
                    Val::Shinfo(k) if size == 8 => Val::ShinfoPtr(k, offset),
                    _ => Val::Loaded { off: offset, size },
                };
                if let Val::ShinfoPtr(k, 8) = v {
                    let tested = insns[i + 1..]
                        .iter()
                        .take(4)
                        .any(|n| matches!(n, Insn::CompareBranch { rt: r, .. } if *r == rt));
                    if tested {
                        out.frag_list_checks.push(k);
                    }
                }
                set(&mut regs, rt, v);
            }
            Insn::LoadRegOffset { size, rt, rn, rm } => {
                let v = match shinfo_key(regs[usize::from(rn)], regs[usize::from(rm)]) {
                    Some(k) if size == 1 => Val::ShinfoByte(k, 0),
                    _ => Val::Unknown,
                };
                set(&mut regs, rt, v);
            }
            Insn::AddReg { rd, rn, rm } => {
                let v = shinfo_key(regs[usize::from(rn)], regs[usize::from(rm)])
                    .map_or(Val::Unknown, Val::Shinfo);
                set(&mut regs, rd, v);
            }
            Insn::LogicalImm { op, rd, rn, mask } => {
                let mut v = Val::Unknown;
                if let Val::ShinfoByte(k, off) = regs[usize::from(rn)] {
                    match op {
                        LogicalOp::And | LogicalOp::Ands if mask.is_power_of_two() => {
                            out.bit_tests.push((k, off, mask.trailing_zeros()));
                        }
                        LogicalOp::Orr => v = Val::ShinfoByteOr(k, off, mask),
                        _ => {}
                    }
                }
                set(&mut regs, rd, v);
            }
            Insn::Ubfx { rd, rn, lsb, width } => {
                if let (Val::ShinfoByte(k, off), 1) = (regs[usize::from(rn)], width) {
                    out.bit_tests.push((k, off, u32::from(lsb)));
                }
                set(&mut regs, rd, Val::Unknown);
            }
            Insn::TestBranch { rt, bit, .. } => {
                if let Val::ShinfoByte(k, off) = regs[usize::from(rt)] {
                    out.bit_tests.push((k, off, u32::from(bit)));
                }
            }
            Insn::Store {
                size: 1,
                rt,
                rn,
                offset,
            } => {
                if let (Val::ShinfoByteOr(k, off, mask), Val::Shinfo(k2)) =
                    (regs[usize::from(rt)], regs[usize::from(rn)])
                    && k == k2
                    && off == offset
                {
                    out.flag_sets.push((k, off, mask));
                }
            }
            Insn::StoreRegOffset {
                size: 1,
                rt,
                rn,
                rm,
            } => {
                if let Val::ShinfoByteOr(k, 0, mask) = regs[usize::from(rt)]
                    && shinfo_key(regs[usize::from(rn)], regs[usize::from(rm)]) == Some(k)
                {
                    out.flag_sets.push((k, 0, mask));
                }
            }
            Insn::Call { .. } => {
                for r in (0..=18).chain([30]) {
                    regs[r] = Val::Unknown;
                }
            }
            Insn::LoadIndexed { rt, rn, .. } => {
                set(&mut regs, rn, Val::Unknown);
                set(&mut regs, rt, Val::Unknown);
            }
            Insn::LoadPair {
                rt,
                rt2,
                rn,
                writeback,
            } => {
                set(&mut regs, rt, Val::Unknown);
                set(&mut regs, rt2, Val::Unknown);
                if writeback {
                    set(&mut regs, rn, Val::Unknown);
                }
            }
            Insn::StoreIndexed { rn, .. } => set(&mut regs, rn, Val::Unknown),
            Insn::AddImm { rd, .. } | Insn::Mov { rd, .. } | Insn::Other { writes: Some(rd) } => {
                set(&mut regs, rd, Val::Unknown)
            }
            _ => {}
        }
    }
    out
}

/// Where the shared-frag bit lives: `flags` bit 1, or `tx_flags` bit 5 on 5.10.
const SHARED_BIT_LOCATIONS: [(i64, u32); 2] = [(0, 1), (3, 5)];

fn function_code<'a>(image: &'a [u8], syms: &Kallsyms, name: &str) -> Option<&'a [u8]> {
    let (start, end) = syms.function(name)?;
    let off = syms.file_offset(start)?;
    let len = usize::try_from(end - start).ok()?.min(64 << 10);
    image.get(off..off + len)
}

/// Returns the receiver state and, for a guarded fast path, where the bit was tested.
fn check_receiver(image: &[u8], syms: &Kallsyms, name: &str) -> (Receiver, Option<(i64, u32)>) {
    let Some(code) = function_code(image, syms, name) else {
        return (Receiver::Missing, None);
    };
    let s = scan(code);
    if s.frag_list_checks.is_empty() {
        return (Receiver::NoFastPath, None);
    }
    let guard = s.bit_tests.iter().find_map(|&(k, off, bit)| {
        (s.frag_list_checks.contains(&k) && SHARED_BIT_LOCATIONS.contains(&(off, bit)))
            .then_some((off, bit))
    });
    match guard {
        Some(loc) => (Receiver::Fixed, Some(loc)),
        None => (Receiver::Unguarded, None),
    }
}

fn check_sender(
    image: &[u8],
    syms: &Kallsyms,
    names: &[&str],
    expect: (i64, u32),
) -> (Sender, Vec<String>) {
    let mut found = Vec::new();
    let mut sets = Vec::new();
    for name in names {
        if let Some(code) = function_code(image, syms, name) {
            found.push(name.to_string());
            sets.extend(
                scan(code)
                    .flag_sets
                    .into_iter()
                    .map(|(_, off, mask)| (off, mask)),
            );
        }
    }
    if found.is_empty() {
        return (Sender::Missing, found);
    }
    let (off, bit) = expect;
    let state = if sets.iter().any(|&(o, m)| o == off && m & (1 << bit) != 0) {
        Sender::Marks
    } else if expect == (0, 1) && sets.iter().any(|&(o, m)| o == 3 && m & 2 != 0) {
        Sender::WrongField
    } else {
        Sender::Unmarked
    };
    (state, found)
}

fn config_state(config: Option<&BTreeMap<String, String>>, key: &str) -> Option<Receiver> {
    match config?.get(key).map(String::as_str) {
        Some("m") => Some(Receiver::Module),
        Some("n") | None => Some(Receiver::NotBuilt),
        _ => None,
    }
}

pub fn check(
    image: &[u8],
    syms: &Kallsyms,
    config: Option<&BTreeMap<String, String>>,
    kernel_version: (u32, u32, u32),
) -> Assessment {
    // MSG_SPLICE_PAGES replaced ->sendpage in 6.5; before that only IPv4 had a UDP splice path.
    let pre_splice_pages = syms.function("ip_append_page").is_some();
    let (v4_senders, v6_senders): (&[&str], &[&str]) = if pre_splice_pages {
        (&["ip_append_page"], &[])
    } else {
        (
            &["__ip_append_data", "ip_append_data", "ip_make_skb"],
            &["__ip6_append_data", "ip6_append_data", "ip6_make_skb"],
        )
    };

    let family = |receiver_fn: &'static str, config_key: &str, senders: &[&str]| -> Family {
        let (mut receiver, guard) = check_receiver(image, syms, receiver_fn);
        if receiver == Receiver::Missing {
            receiver = config_state(config, config_key).unwrap_or(Receiver::Missing);
        }
        let (sender, sender_fns) = match (receiver, guard) {
            (Receiver::Fixed, Some(loc)) if !senders.is_empty() => {
                check_sender(image, syms, senders, loc)
            }
            (Receiver::Fixed, _) => (Sender::NotApplicable, Vec::new()),
            _ => (Sender::Missing, Vec::new()),
        };
        let verdict = match receiver {
            Receiver::Unguarded => Verdict::Vulnerable,
            Receiver::Fixed => match sender {
                Sender::Marks | Sender::NotApplicable => Verdict::Patched,
                Sender::WrongField | Sender::Unmarked => Verdict::Vulnerable,
                Sender::Missing => Verdict::Unknown,
            },
            Receiver::NotBuilt => Verdict::NotAffected,
            // The in-place fast path arrived in 4.11.
            Receiver::NoFastPath if kernel_version < (4, 11, 0) => Verdict::NotAffected,
            Receiver::NoFastPath | Receiver::Module | Receiver::Missing => Verdict::Unknown,
        };
        Family {
            receiver,
            receiver_fn,
            sender,
            sender_fns,
            verdict,
        }
    };

    let ipv4 = family("esp_input", "CONFIG_INET_ESP", v4_senders);
    let ipv6 = family("esp6_input", "CONFIG_INET6_ESP", v6_senders);

    let verdicts = [ipv4.verdict, ipv6.verdict];
    let verdict = if verdicts.contains(&Verdict::Vulnerable) {
        Verdict::Vulnerable
    } else if verdicts.contains(&Verdict::Unknown) {
        Verdict::Unknown
    } else if verdicts.contains(&Verdict::Patched) {
        Verdict::Patched
    } else {
        Verdict::NotAffected
    };

    Assessment {
        cve: "CVE-2026-43284",
        verdict,
        ipv4,
        ipv6,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    // ldr x8,[x19,#0xd8]; ldr w9,[x19,#0xd4]; add x8,x8,x9; ldr x9,[x8,#8]
    const SHINFO_AND_FRAG_LIST: [u32; 4] = [0xf9406e68, 0xb940d669, 0x8b090108, 0xf9400509];

    #[test]
    fn unguarded_fast_path() {
        let mut code = SHINFO_AND_FRAG_LIST.to_vec();
        // cbz x9; ldrb w8,[x8,#2]
        code.extend([0xb4000129, 0x39400908]);
        let s = scan(&words(&code));
        assert_eq!(s.frag_list_checks, vec![(0xd8, 0xd4)]);
        assert!(s.bit_tests.is_empty());
    }

    #[test]
    fn guarded_fast_path() {
        let mut code = SHINFO_AND_FRAG_LIST.to_vec();
        // cbnz x9; ldrb w9,[x8]; tbnz w9,#1; ldrb w8,[x8,#2]
        code.extend([0xb50000a9, 0x39400109, 0x370800a9, 0x39400908]);
        let s = scan(&words(&code));
        assert_eq!(s.frag_list_checks, vec![(0xd8, 0xd4)]);
        assert_eq!(s.bit_tests, vec![((0xd8, 0xd4), 0, 1)]);
    }

    #[test]
    fn sender_sets_flag() {
        // ldr x8,[x19,#0xd8]; ldr w9,[x19,#0xd4]; add x8,x8,x9;
        // ldrb w9,[x8]; orr w9,w9,#2; strb w9,[x8]
        let code = [
            0xf9406e68, 0xb940d669, 0x8b090108, 0x39400109, 0x321f0129, 0x39000109,
        ];
        let s = scan(&words(&code));
        assert_eq!(s.flag_sets, vec![((0xd8, 0xd4), 0, 2)]);
    }
}
