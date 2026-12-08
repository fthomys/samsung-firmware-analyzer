//! Just enough AArch64 decoding to follow loads, adds and bit tests.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insn {
    /// LDR/LDRB/LDRH/LDRS* with an immediate offset (scaled or unscaled).
    Load {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
    },
    /// LDRB/LDR with a register offset, `[rn, rm]` without shift.
    LoadRegOffset {
        size: u8,
        rt: u8,
        rn: u8,
        rm: u8,
    },
    Store {
        size: u8,
        rt: u8,
        rn: u8,
        offset: i64,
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
    },
    CompareBranch {
        rt: u8,
        nonzero: bool,
    },
    /// BL or BLR: x0-x18 and x30 do not survive.
    Call,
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
        };
    }
    if w & 0x7e00_0000 == 0x3400_0000 {
        return Insn::CompareBranch {
            rt: rd,
            nonzero: (w >> 24) & 1 == 1,
        };
    }
    if w & 0xfc00_0000 == 0x9400_0000 || w & 0xffff_fc1f == 0xd63f_0000 {
        return Insn::Call;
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

/// Loads write Rt (and Rt2 for pairs, which this treats as Rt only).
fn other_load_store(w: u32) -> Insn {
    let is_load = (w >> 22) & 1 == 1;
    Insn::Other {
        writes: is_load.then_some((w & 0x1f) as u8),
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
        assert!(matches!(
            decode(0x370800a9),
            Insn::TestBranch {
                rt: 9,
                bit: 1,
                nonzero: true
            }
        ));
        assert!(matches!(
            decode(0xb50000a9),
            Insn::CompareBranch {
                rt: 9,
                nonzero: true
            }
        ));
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
