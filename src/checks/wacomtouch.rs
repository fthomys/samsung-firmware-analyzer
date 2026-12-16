//! Wacom touch UAF (CVE-2026-99491) check on the kernel code itself.
//!
//! A Wacom pad reports its touch switch to the input device of its touch sibling,
//! `shared->touch_input`. Before the fix, `wacom_remove_shared_data()` cleared only
//! `shared->touch` when the touch device went away, so the next pad report wrote into the
//! freed `input_dev`. 1Root-S26 builds such a pair through /dev/uhid.
//!
//! The fix ("HID: wacom: Fix Use-After-Free in wacom_intuos_pad") clears `touch_input` in
//! `wacom_remove_shared_data()` and calls `synchronize_rcu()` before the device is freed.
//! Google took it into the GKI branches at kernel versions below the stable releases that
//! carry it, so the version says nothing either way.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::Serialize;

use super::{Check, Context, Finding, Verdict};
use crate::arm64::{Insn, decode};
use crate::kallsyms::Kallsyms;

const FUNCTION: &str = "wacom_remove_shared_data";

/// Field offsets in `struct wacom_shared`, the same from 4.x to 6.18.
const TOUCH_INPUT: i64 = 0x10;
const PEN: i64 = 0x18;
const TOUCH: i64 = 0x20;

/// `synchronize_rcu()` and what it calls when inlined (5.10, 5.15).
const GRACE_PERIOD_FNS: [&str; 3] = [
    "synchronize_rcu",
    "synchronize_rcu_expedited",
    "__wait_rcu_gp",
];

/// Stops the path walk on code that loops through ever new register states.
const MAX_STATES: usize = 10_000;

pub struct WacomTouch;

impl Check for WacomTouch {
    fn id(&self) -> &'static str {
        "wacom_touch_uaf"
    }

    fn name(&self) -> &'static str {
        "Wacom touch UAF"
    }

    fn cves(&self) -> &'static [&'static str] {
        &["CVE-2026-99491"]
    }

    fn summary(&self) -> &'static str {
        "a removed Wacom touch device stays in the pad's shared data (wacom_remove_shared_data)"
    }

    fn run(&self, ctx: &Context) -> Finding {
        let Some(syms) = ctx.symbols else {
            let mut f = self.finding(Verdict::Unknown);
            f.evidence
                .push("kernel symbol table (kallsyms) not found, code cannot be located".into());
            return f;
        };
        let result = check(ctx.image, syms, ctx.config);
        let mut f = self.finding(result.verdict);
        f.evidence.push(describe(&result));
        f.details = serde_json::to_value(&result).unwrap_or_default();
        f
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// `touch_input` is cleared on removal.
    Cleared,
    /// `touch` or `pen` is cleared, `touch_input` is left behind.
    Dangling,
    /// The NULL stores to `touch` and `pen` were not found, or not every path was walked.
    NotRecognised,
    /// The Wacom driver is not built.
    NotBuilt,
    /// The Wacom driver is a loadable module, which lives outside boot.img.
    Module,
    /// Symbol not found and the config does not say why.
    Missing,
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub cve: &'static str,
    pub verdict: Verdict,
    pub state: State,
    /// The RCU function `wacom_remove_shared_data` waits with, if any.
    pub grace_period: Option<&'static str>,
}

fn describe(a: &Assessment) -> String {
    match (a.state, a.grace_period) {
        (State::Cleared, Some("synchronize_rcu")) => {
            format!("{FUNCTION}: clears shared->touch_input and calls synchronize_rcu()")
        }
        (State::Cleared, Some(rcu)) => format!(
            "{FUNCTION}: clears shared->touch_input and waits for RCU readers (synchronize_rcu() inlined, calls {rcu})"
        ),
        (State::Cleared, None) => format!(
            "{FUNCTION}: clears shared->touch_input but does not wait for RCU readers, so a pad report racing the removal is not ruled out"
        ),
        (State::Dangling, _) => {
            format!("{FUNCTION}: leaves shared->touch_input pointing at the removed touch device")
        }
        (State::NotRecognised, _) => format!("{FUNCTION}: code not recognised"),
        (State::NotBuilt, _) => {
            "Wacom driver (CONFIG_HID_WACOM) is not built into the kernel".into()
        }
        (State::Module, _) => {
            "Wacom driver is a loadable module, which is not inside boot.img".into()
        }
        (State::Missing, _) => format!("{FUNCTION}: not found in the symbol table"),
    }
}

/// A register's content, as far as the check cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Val {
    Unknown,
    /// `struct wacom *`, the function's argument, plus an offset.
    Wacom(i64),
    /// A pointer loaded from `struct wacom` at `field`, plus `off`.
    Field {
        field: i64,
        off: i64,
    },
}

impl Val {
    fn add(self, imm: i64) -> Val {
        match self {
            Val::Wacom(o) => Val::Wacom(o + imm),
            Val::Field { field, off } => Val::Field {
                field,
                off: off + imm,
            },
            Val::Unknown => Val::Unknown,
        }
    }

    fn load(self, size: u8, offset: i64) -> Val {
        match self {
            Val::Wacom(o) if size == 8 => Val::Field {
                field: o + offset,
                off: 0,
            },
            _ => Val::Unknown,
        }
    }
}

#[derive(Default)]
struct Trace {
    /// `(field, offset)` of each NULL store through a pointer loaded from `struct wacom`.
    null_stores: BTreeSet<(i64, i64)>,
    /// Addresses of the functions called with BL.
    calls: BTreeSet<u64>,
    /// False when the walk hit `MAX_STATES`, so a missing store proves nothing.
    complete: bool,
}

fn set(regs: &mut [Val; 32], r: u8, v: Val) {
    if r != 31 {
        regs[usize::from(r)] = v;
    }
}

/// Walks every path through the function: the compiler stores the NULLs on different
/// branches, often through a register that a pre-indexed load moved.
fn trace(code: &[u8], start: u64) -> Trace {
    let insns: Vec<Insn> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| decode(u32::from_le_bytes(*c)))
        .collect();
    let target = |pc: usize, offset: i64| {
        usize::try_from(pc as i64 + offset / 4)
            .ok()
            .filter(|&t| t < insns.len())
    };
    let mut entry = [Val::Unknown; 32];
    entry[0] = Val::Wacom(0);
    let mut todo = vec![(0usize, entry)];
    let mut seen = HashSet::new();
    let mut out = Trace::default();

    while let Some((mut pc, mut regs)) = todo.pop() {
        while pc < insns.len() && seen.len() < MAX_STATES && seen.insert((pc, regs)) {
            match insns[pc] {
                Insn::Load {
                    size,
                    rt,
                    rn,
                    offset,
                } => {
                    let v = regs[usize::from(rn)].load(size, offset);
                    set(&mut regs, rt, v);
                }
                Insn::LoadIndexed {
                    size,
                    rt,
                    rn,
                    offset,
                    pre,
                } => {
                    let base = regs[usize::from(rn)];
                    set(&mut regs, rn, base.add(offset));
                    set(&mut regs, rt, base.load(size, if pre { offset } else { 0 }));
                }
                Insn::Store {
                    size: 8,
                    rt: 31,
                    rn,
                    offset,
                } => {
                    if let Val::Field { field, off } = regs[usize::from(rn)] {
                        out.null_stores.insert((field, off + offset));
                    }
                }
                Insn::StoreIndexed {
                    size,
                    rt,
                    rn,
                    offset,
                    pre,
                } => {
                    let base = regs[usize::from(rn)];
                    if let (8, 31, Val::Field { field, off }) = (size, rt, base) {
                        out.null_stores
                            .insert((field, off + if pre { offset } else { 0 }));
                    }
                    set(&mut regs, rn, base.add(offset));
                }
                Insn::AddImm { rd, rn, imm } => {
                    let v = regs[usize::from(rn)].add(imm);
                    set(&mut regs, rd, v);
                }
                Insn::Mov { rd, rm } => {
                    let v = regs[usize::from(rm)];
                    set(&mut regs, rd, v);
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
                Insn::LoadRegOffset { rt: rd, .. }
                | Insn::AddReg { rd, .. }
                | Insn::LogicalImm { rd, .. }
                | Insn::Ubfx { rd, .. }
                | Insn::Other { writes: Some(rd) } => set(&mut regs, rd, Val::Unknown),
                Insn::Call { offset } => {
                    if let Some(o) = offset {
                        out.calls
                            .insert(start.wrapping_add_signed(pc as i64 * 4 + o));
                    }
                    for r in (0..=18).chain([30]) {
                        regs[r] = Val::Unknown;
                    }
                }
                Insn::CompareBranch { offset, .. } | Insn::TestBranch { offset, .. } => {
                    if let Some(t) = target(pc, offset) {
                        todo.push((t, regs));
                    }
                }
                Insn::Branch {
                    offset,
                    conditional: true,
                } => {
                    if let Some(t) = target(pc, offset) {
                        todo.push((t, regs));
                    }
                }
                Insn::Branch {
                    offset,
                    conditional: false,
                } => match target(pc, offset) {
                    Some(t) => {
                        pc = t;
                        continue;
                    }
                    // A tail call leaves the function.
                    None => break,
                },
                Insn::IndirectBranch => break,
                _ => {}
            }
            pc += 1;
        }
    }
    out.complete = seen.len() < MAX_STATES;
    out
}

fn config_state(config: Option<&BTreeMap<String, String>>) -> State {
    match config
        .and_then(|c| c.get("CONFIG_HID_WACOM"))
        .map(String::as_str)
    {
        Some("m") => State::Module,
        Some("n") => State::NotBuilt,
        // An embedded config that lacks the option was built without it.
        None if config.is_some() => State::NotBuilt,
        _ => State::Missing,
    }
}

/// The grace-period function called at `addr`, if it is one.
fn grace_period_fn(syms: &Kallsyms, addr: u64) -> Option<&'static str> {
    let syms = syms.symbols();
    let first = syms.partition_point(|s| s.addr < addr);
    syms[first..]
        .iter()
        .take_while(|s| s.addr == addr)
        .find_map(|s| {
            let base = s.name.split_once('.').map_or(s.name.as_str(), |(b, _)| b);
            GRACE_PERIOD_FNS.into_iter().find(|&g| g == base)
        })
}

pub fn check(
    image: &[u8],
    syms: &Kallsyms,
    config: Option<&BTreeMap<String, String>>,
) -> Assessment {
    let code = syms.function(FUNCTION).and_then(|(start, end)| {
        let off = syms.file_offset(start)?;
        let len = usize::try_from(end - start).ok()?.min(64 << 10);
        Some((start, image.get(off..off + len)?))
    });
    let (state, grace_period) = match code {
        None => (config_state(config), None),
        Some((start, code)) => {
            let t = trace(code, start);
            let called: Vec<&str> = t
                .calls
                .iter()
                .filter_map(|&a| grace_period_fn(syms, a))
                .collect();
            let grace_period = GRACE_PERIOD_FNS.into_iter().find(|g| called.contains(g));
            let shared = t
                .null_stores
                .iter()
                .map(|&(field, _)| field)
                .find(|&field| {
                    t.null_stores.contains(&(field, TOUCH)) && t.null_stores.contains(&(field, PEN))
                });
            let state = match shared {
                Some(field) if t.null_stores.contains(&(field, TOUCH_INPUT)) => State::Cleared,
                Some(_) if t.complete => State::Dangling,
                _ => State::NotRecognised,
            };
            (state, grace_period)
        }
    };
    let verdict = match (state, grace_period) {
        (State::Cleared, Some(_)) => Verdict::Patched,
        (State::Dangling, _) => Verdict::Vulnerable,
        (State::NotBuilt, _) => Verdict::NotAffected,
        _ => Verdict::Unknown,
    };
    Assessment {
        cve: "CVE-2026-99491",
        verdict,
        state,
        grace_period,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    // The NULL-store part of wacom_remove_shared_data in S948BXXS7BZL3 (vulnerable).
    const DANGLING: [u32; 11] = [
        0xf9419414, // ldr x20, [x0, #0x328]
        0xaa1403e8, // mov x8, x20
        0xf941ec09, // ldr x9, [x0, #0x3d8]
        0xf8420d0a, // ldr x10, [x8, #0x20]!
        0xeb09015f, // cmp x10, x9
        0x540000a0, // b.eq +0x14
        0xaa1403e8, // mov x8, x20
        0xf8418d0a, // ldr x10, [x8, #0x18]!
        0xeb09015f, // cmp x10, x9
        0x54000041, // b.ne +0x8
        0xf900011f, // str xzr, [x8]
    ];

    #[test]
    fn vulnerable_leaves_touch_input() {
        let t = trace(&words(&DANGLING), 0);
        assert!(t.complete);
        assert_eq!(
            t.null_stores,
            BTreeSet::from([(0x328, PEN), (0x328, TOUCH)])
        );
    }

    // The same part in GKI 6.12.97 (fixed), after mutex_lock.
    #[test]
    fn fixed_clears_touch_input() {
        let code = [
            0xaa0003f3, // mov x19, x0
            0xf9419668, // ldr x8, [x19, #0x328]
            0xf941ee69, // ldr x9, [x19, #0x3d8]
            0xf940110a, // ldr x10, [x8, #0x20]
            0xeb09015f, // cmp x10, x9
            0x540000a0, // b.eq +0x14
            0xf8418d0a, // ldr x10, [x8, #0x18]!
            0xeb09015f, // cmp x10, x9
            0x540000c1, // b.ne +0x18
            0x14000004, // b +0x10
            0xf900111f, // str xzr, [x8, #0x20]
            0xf9419668, // ldr x8, [x19, #0x328]
            0x91004108, // add x8, x8, #0x10
            0xf900011f, // str xzr, [x8]
            0xd65f03c0, // ret
        ];
        let t = trace(&words(&code), 0);
        assert_eq!(
            t.null_stores,
            BTreeSet::from([(0x328, TOUCH_INPUT), (0x328, PEN), (0x328, TOUCH)])
        );
    }
}
