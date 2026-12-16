//! Just enough AArch64 decoding to follow loads, adds, bit tests and branches.
//!
//! Branch and call offsets are in bytes, relative to the instruction itself.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    /// LDR/LDRB/LDRH/LDRS* with an immediate offset (scaled or unscaled).
    Load {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
    },
    /// LDR* pre-indexed (`[rn, #offset]!`, `pre`) or post-indexed (`[rn], #offset`):
    /// `rn` moves by `offset` either way.
    LoadIndexed {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
        pre: bool,
    },
    /// LDRB/LDR with a register offset, `[rn, rm]` without shift.
    LoadRegOffset {
        size: u8,
        rt: u8,
        rn: u8,
        rm: u8,
    },
    /// LDP, LDPSW or LDNP into general registers; `writeback` for the indexed forms.
    LoadPair {
        rt: u8,
        rt2: u8,
        rn: u8,
        writeback: bool,
    },
    Store {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
    },
    /// STR* pre- or post-indexed, like [`Insn::LoadIndexed`].
    StoreIndexed {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
        pre: bool,
    },
    StoreRegOffset {
        size: u8,
        rt: u8,
        rn: u8,
        rm: u8,
    },
    /// ADD (shifted register, shift 0) or ADD (extended register, UXTW/UXTX, no shift).
    AddReg {
        rd: u8,
        rn: u8,
        rm: u8,
    },
    /// 64-bit ADD or SUB (immediate) without flags, `imm` negative for SUB. Register 31 is SP.
    AddImm {
        rd: u8,
        rn: u8,
        imm: i64,
    },
    /// 64-bit MOV (register), the ORR alias.
    Mov {
        rd: u8,
        rm: u8,
    },
    /// AND, ORR, EOR or ANDS with an immediate. `rd == 31` is the zero register (TST).
    LogicalImm {
        op: LogicalOp,
        rd: u8,
        rn: u8,
        mask: u64,
    },
    /// UBFM in its UBFX form.
    Ubfx {
        rd: u8,
        rn: u8,
        lsb: u8,
        width: u8,
    },
    TestBranch {
        rt: u8,
        bit: u8,
        nonzero: bool,
        offset: i64,
    },
    CompareBranch {
        rt: u8,
        nonzero: bool,
        offset: i64,
    },
    /// B or B.cond.
    Branch {
        offset: i64,
        conditional: bool,
    },
    /// RET, RETAA, RETAB or BR: the target is in a register.
    IndirectBranch,
    /// BL (`offset` to the callee) or BLR (`None`): x0-x18 and x30 do not survive.
    Call {
        offset: Option<i64>,
    },
    /// Any other instruction. `writes` is the destination register if it has one.
    Other {
        writes: Option<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalOp {
    And,
    Orr,
    Eor,
    Ands,
}

pub fn decode(w: u32) -> Insn {
    let rd = (w & 0x1f) as u8;
    let rn = ((w >> 5) & 0x1f) as u8;
    let rm = ((w >> 16) & 0x1f) as u8;

    // Load/store register, unsigned immediate.
    if w & 0x3f00_0000 == 0x3900_0000 {
        let size = (w >> 30) as u8;
        let opc = (w >> 22) & 3;
        let offset = i64::from((w >> 10) & 0xfff) << size;
        return load_store(opc, 1 << size, rd, rn, offset);
    }
    // Load/store register, unscaled immediate (LDUR/STUR).
    if w & 0x3f20_0c00 == 0x3800_0000 {
        let size = (w >> 30) as u8;
        let opc = (w >> 22) & 3;
        let imm9 = ((w >> 12) & 0x1ff) as i64;
        let offset = (imm9 << 55) >> 55;
        return load_store(opc, 1 << size, rd, rn, offset);
    }
    // Load/store register, pre- or post-indexed immediate.
    if w & 0x3f20_0400 == 0x3800_0400 {
        let size = 1u8 << (w >> 30);
        let imm9 = ((w >> 12) & 0x1ff) as i64;
        let offset = (imm9 << 55) >> 55;
        let pre = (w >> 11) & 1 == 1;
        return if (w >> 22) & 3 == 0 {
            Insn::StoreIndexed {
                size,
                rt: rd,
                rn,
                offset,
                pre,
            }
        } else {
            Insn::LoadIndexed {
                size,
                rt: rd,
                rn,
                offset,
                pre,
            }
        };
    }
    // Load/store register, register offset, without shift.
    if w & 0x3f20_0c00 == 0x3820_0800 {
        let size = 1u8 << (w >> 30);
        let opc = (w >> 22) & 3;
        let shift = (w >> 12) & 1;
        if shift == 0 {
            return match opc {
                0 => Insn::StoreRegOffset {
                    size,
                    rt: rd,
                    rn,
                    rm,
                },
                _ => Insn::LoadRegOffset {
                    size,
                    rt: rd,
                    rn,
                    rm,
                },
            };
        }
        return other_load_store(w);
    }
    // ADD shifted register, no shift.
    if w & 0x7f20_0000 == 0x0b00_0000 && (w >> 10) & 0x3f == 0 {
        return Insn::AddReg { rd, rn, rm };
    }
    // ADD extended register, UXTW or UXTX, no shift.
    if w & 0x7fe0_0000 == 0x0b20_0000 {
        let option = (w >> 13) & 7;
        let imm3 = (w >> 10) & 7;
        if imm3 == 0 && (option == 0b010 || option == 0b011) {
            return Insn::AddReg { rd, rn, rm };
        }
    }
    // 64-bit ADD/SUB immediate without flags.
    if w & 0xbf80_0000 == 0x9100_0000 {
        let imm = i64::from((w >> 10) & 0xfff) << (12 * ((w >> 22) & 1));
        let imm = if (w >> 30) & 1 == 1 { -imm } else { imm };
        return Insn::AddImm { rd, rn, imm };
    }
    // 64-bit MOV (register): ORR rd, xzr, rm without shift.
    if w & 0xffe0_ffe0 == 0xaa00_03e0 {
        return Insn::Mov { rd, rm };
    }
    // Logical immediate.
    if w & 0x1f80_0000 == 0x1200_0000 {
        let sf = w >> 31 == 1;
        let n = (w >> 22) & 1;
        let immr = (w >> 16) & 0x3f;
        let imms = (w >> 10) & 0x3f;
        if let Some(mask) = decode_bit_masks(n, imms, immr, sf) {
            let op = match (w >> 29) & 3 {
                0 => LogicalOp::And,
                1 => LogicalOp::Orr,
                2 => LogicalOp::Eor,
                _ => LogicalOp::Ands,
            };
            return Insn::LogicalImm { op, rd, rn, mask };
        }
    }
    // UBFM (32- or 64-bit), UBFX form only.
    if w & 0x7f80_0000 == 0x5300_0000 {
        let immr = ((w >> 16) & 0x3f) as u8;
        let imms = ((w >> 10) & 0x3f) as u8;
        if imms >= immr {
            return Insn::Ubfx {
                rd,
                rn,
                lsb: immr,
                width: imms - immr + 1,
            };
        }
    }
    if w & 0x7e00_0000 == 0x3600_0000 {
        let bit = (((w >> 31) << 5) | ((w >> 19) & 0x1f)) as u8;
        return Insn::TestBranch {
            rt: rd,
            bit,
            nonzero: (w >> 24) & 1 == 1,
            offset: branch_offset(w >> 5, 14),
        };
    }
    if w & 0x7e00_0000 == 0x3400_0000 {
        return Insn::CompareBranch {
            rt: rd,
            nonzero: (w >> 24) & 1 == 1,
            offset: branch_offset(w >> 5, 19),
        };
    }
    if w & 0x7c00_0000 == 0x1400_0000 {
        let offset = branch_offset(w, 26);
        return if w >> 31 == 1 {
            Insn::Call {
                offset: Some(offset),
            }
        } else {
            Insn::Branch {
                offset,
                conditional: false,
            }
        };
    }
    if w & 0xff00_0010 == 0x5400_0000 {
        return Insn::Branch {
            offset: branch_offset(w >> 5, 19),
            conditional: true,
        };
    }
    if w & 0xffff_fc1f == 0xd63f_0000 {
        return Insn::Call { offset: None };
    }
    if w & 0xffff_fc1f == 0xd61f_0000
        || w & 0xffff_fc1f == 0xd65f_0000
        || w == 0xd65f_0bff
        || w == 0xd65f_0fff
    {
        return Insn::IndirectBranch;
    }

    let op0 = (w >> 25) & 0xf;
    let writes = match op0 {
        // Data processing, immediate and register.
        0b1000 | 0b1001 | 0b0101 | 0b1101 => Some(rd),
        // Loads and stores.
        0b0100 | 0b0110 | 0b1100 | 0b1110 => return other_load_store(w),
        // MRS writes Rt.
        _ if w & 0xfff0_0000 == 0xd530_0000 => Some(rd),
        _ => None,
    };
    Insn::Other { writes }
}

fn load_store(opc: u32, size: u8, rt: u8, rn: u8, offset: i64) -> Insn {
    if opc == 0 {
        Insn::Store {
            size,
            rt,
            rn,
            offset,
        }
    } else {
        Insn::Load {
            size,
            rt,
            rn,
            offset,
        }
    }
}

/// The low `bits` bits of `field`, sign-extended and scaled to bytes.
fn branch_offset(field: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((i64::from(field) << shift) >> shift) * 4
}

/// Loads write Rt; general-register pairs are decoded so that Rt2 and a moved Rn count too.
fn other_load_store(w: u32) -> Insn {
    let rt = (w & 0x1f) as u8;
    let rn = ((w >> 5) & 0x1f) as u8;
    let is_load = (w >> 22) & 1 == 1;
    if w & 0x3e00_0000 == 0x2800_0000 {
        let writeback = (w >> 23) & 1 == 1;
        if is_load {
            return Insn::LoadPair {
                rt,
                rt2: ((w >> 10) & 0x1f) as u8,
                rn,
                writeback,
            };
        }
        return Insn::Other {
            writes: writeback.then_some(rn),
        };
    }
    Insn::Other {
        writes: is_load.then_some(rt),
    }
}

/// `DecodeBitMasks` from the Arm ARM, returning the `wmask` value.
fn decode_bit_masks(n: u32, imms: u32, immr: u32, sf: bool) -> Option<u64> {
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 || (!sf && n == 1) {
        return None;
    }
    let levels = (1u32 << len) - 1;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels {
        return None;
    }
    let esize = 1u32 << len;
    let welem: u64 = (1u64 << (s + 1)) - 1;
    let elem_mask = if esize == 64 {
        u64::MAX
    } else {
        (1u64 << esize) - 1
    };
    let rotated = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & elem_mask
    };
    let datasize = if sf { 64 } else { 32 };
    let mut out = 0u64;
    let mut pos = 0;
    while pos < datasize {
        out |= rotated << pos;
        pos += esize;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Encodings taken from the esp_input disassembly of a GKI 6.12.92 kernel.
    #[test]
    fn decodes_fixed_esp_input_sequence() {
        assert_eq!(
            decode(0xf9400509),
            Insn::Load {
                size: 8,
                rt: 9,
                rn: 8,
                offset: 8
            }
        );
        assert_eq!(
            decode(0x39400109),
            Insn::Load {
                size: 1,
                rt: 9,
                rn: 8,
                offset: 0
            }
        );
        assert_eq!(
            decode(0x39400908),
            Insn::Load {
                size: 1,
                rt: 8,
                rn: 8,
                offset: 2
            }
        );
        assert_eq!(
            decode(0x370800a9),
            Insn::TestBranch {
                rt: 9,
                bit: 1,
                nonzero: true,
                offset: 0x14
            }
        );
        assert_eq!(
            decode(0xb50000a9),
            Insn::CompareBranch {
                rt: 9,
                nonzero: true,
                offset: 0x14
            }
        );
    }

    // Encodings taken from wacom_remove_shared_data in S948BXXS7BZL3 and GKI 6.12.97.
    #[test]
    fn decodes_indexed_access_and_pointer_moves() {
        // ldr x10, [x8, #0x20]!
        assert_eq!(
            decode(0xf8420d0a),
            Insn::LoadIndexed {
                size: 8,
                rt: 10,
                rn: 8,
                offset: 0x20,
                pre: true
            }
        );
        // str x30, [x18], #8
        assert_eq!(
            decode(0xf800865e),
            Insn::StoreIndexed {
                size: 8,
                rt: 30,
                rn: 18,
                offset: 8,
                pre: false
            }
        );
        // str xzr, [x8, #0x20]
        assert_eq!(
            decode(0xf900111f),
            Insn::Store {
                size: 8,
                rt: 31,
                rn: 8,
                offset: 0x20
            }
        );
        // ldp x20, x19, [sp, #0x20]
        assert_eq!(
            decode(0xa9424ff4),
            Insn::LoadPair {
                rt: 20,
                rt2: 19,
                rn: 31,
                writeback: false
            }
        );
        // stp x29, x30, [sp, #-0x30]!
        assert_eq!(decode(0xa9bd7bfd), Insn::Other { writes: Some(31) });
        // sub x8, x20, #0x10
        assert_eq!(
            decode(0xd1004288),
            Insn::AddImm {
                rd: 8,
                rn: 20,
                imm: -0x10
            }
        );
        // add x8, x8, #0x10
        assert_eq!(
            decode(0x91004108),
            Insn::AddImm {
                rd: 8,
                rn: 8,
                imm: 0x10
            }
        );
        // mov x19, x0
        assert_eq!(decode(0xaa0003f3), Insn::Mov { rd: 19, rm: 0 });
    }

    #[test]
    fn decodes_branches() {
        // b.eq +0x14
        assert_eq!(
            decode(0x540000a0),
            Insn::Branch {
                offset: 0x14,
                conditional: true
            }
        );
        // b +0x10
        assert_eq!(
            decode(0x14000004),
            Insn::Branch {
                offset: 0x10,
                conditional: false
            }
        );
        // b -0x38
        assert_eq!(
            decode(0x17fffff2),
            Insn::Branch {
                offset: -0x38,
                conditional: false
            }
        );
        // bl synchronize_rcu, 0xffffffc080f93090 -> 0xffffffc08035d198
        assert_eq!(
            decode(0x97cf2842),
            Insn::Call {
                offset: Some(0xffffffc08035d198_u64.wrapping_sub(0xffffffc080f93090) as i64)
            }
        );
        // blr x8
        assert_eq!(decode(0xd63f0100), Insn::Call { offset: None });
        // cbz x20, +0xec
        assert_eq!(
            decode(0xb4000774),
            Insn::CompareBranch {
                rt: 20,
                nonzero: false,
                offset: 0xec
            }
        );
        // ret, retaa, br x16
        assert_eq!(decode(0xd65f03c0), Insn::IndirectBranch);
        assert_eq!(decode(0xd65f0bff), Insn::IndirectBranch);
        assert_eq!(decode(0xd61f0200), Insn::IndirectBranch);
    }

    #[test]
    fn decodes_add_and_logical() {
        // add x8, x8, x9
        assert_eq!(
            decode(0x8b090108),
            Insn::AddReg {
                rd: 8,
                rn: 8,
                rm: 9
            }
        );
        // tst w9, #0x2
        assert_eq!(
            decode(0x721f013f),
            Insn::LogicalImm {
                op: LogicalOp::Ands,
                rd: 31,
                rn: 9,
                mask: 2
            }
        );
        // orr w9, w9, #0x2
        assert_eq!(
            decode(0x321f0129),
            Insn::LogicalImm {
                op: LogicalOp::Orr,
                rd: 9,
                rn: 9,
                mask: 2
            }
        );
        // and x23, x9, #4
        assert_eq!(
            decode(0x927e0137),
            Insn::LogicalImm {
                op: LogicalOp::And,
                rd: 23,
                rn: 9,
                mask: 4
            }
        );
    }
}
