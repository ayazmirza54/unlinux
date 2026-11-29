//! Scalar floating point and Advanced SIMD (NEON).

use crate::cpu::{bit, bits, lane, lane_set, ones, sext, undef, Cpu, Res};

fn vfp_imm(imm8: u32, double: bool) -> u64 {
    let (a, b, cd, efgh) = ((imm8 >> 7) as u64, ((imm8 >> 6) & 1) as u64, ((imm8 >> 4) & 3) as u64, (imm8 & 15) as u64);
    if double {
        let exp = ((b ^ 1) << 10) | (if b == 1 { 0xff } else { 0 } << 2) | cd;
        (a << 63) | (exp << 52) | (efgh << 48)
    } else {
        let exp = ((b ^ 1) << 7) | (if b == 1 { 0x1f } else { 0 } << 2) | cd;
        (a << 31) | (exp << 23) | (efgh << 19)
    }
}

fn fcmp_flags(a: f64, b: f64) -> u32 {
    if a.is_nan() || b.is_nan() {
        0b0011
    } else if a == b {
        0b0110
    } else if a < b {
        0b1000
    } else {
        0b0010
    }
}

fn rep(x: u64, esize: u32) -> u64 {
    let mut r = 0;
    let mut i = 0;
    while i < 64 {
        r |= (x & ones(esize)) << i;
        i += esize;
    }
    r
}

fn fmax(a: f64, b: f64, nm: bool, max: bool) -> f64 {
    if a.is_nan() || b.is_nan() {
        if nm {
            return if a.is_nan() { b } else { a };
        }
        return f64::NAN;
    }
    if max { a.max(b) } else { a.min(b) }
}

impl Cpu {
    fn fget(&self, n: u32, dbl: bool) -> f64 {
        if dbl { f64::from_bits(self.vr[n as usize] as u64) } else { f32::from_bits(self.vr[n as usize] as u32) as f64 }
    }
    fn fset(&mut self, n: u32, v: f64, dbl: bool) {
        self.vr[n as usize] = if dbl { v.to_bits() as u128 } else { (v as f32).to_bits() as u128 };
    }

    pub(crate) fn simd(&mut self, i: u32, pc: u64) -> Res {
        if bits(i, 28, 24) == 0b11110 && !bit(i, 30) {
            return self.fp_scalar(i, pc);
        }
        if bits(i, 28, 24) == 0b11111 && !bit(i, 30) {
            // FMADD/FMSUB/FNMADD/FNMSUB
            let dbl = match bits(i, 23, 22) { 0 => false, 1 => true, _ => return Err(undef(i, pc)) };
            let (n, m, a) = (self.fget(bits(i, 9, 5), dbl), self.fget(bits(i, 20, 16), dbl), self.fget(bits(i, 14, 10), dbl));
            let r = match (bit(i, 21), bit(i, 15)) {
                (false, false) => n.mul_add(m, a),
                (false, true) => (-n).mul_add(m, a),
                (true, false) => (-n).mul_add(m, -a),
                (true, true) => n.mul_add(m, -a),
            };
            let r = if dbl { r } else {
                // single precision fused: compute in f32 to keep rounding right
                let (n, m, a) = (n as f32, m as f32, a as f32);
                (match (bit(i, 21), bit(i, 15)) {
                    (false, false) => n.mul_add(m, a),
                    (false, true) => (-n).mul_add(m, a),
                    (true, false) => (-n).mul_add(m, -a),
                    (true, true) => n.mul_add(m, -a),
                }) as f64
            };
            self.fset(i & 31, r, dbl);
            return Ok(false);
        }
        if bit(i, 31) {
            return Err(undef(i, pc));
        }
        let scalar = bit(i, 28);
        if scalar && !bit(i, 30) {
            return Err(undef(i, pc)); // fixed-point conversions etc.
        }
        let (rd, rn, rm) = (i & 31, bits(i, 9, 5), bits(i, 20, 16));
        let (q, u) = (bit(i, 30) && !scalar, bit(i, 29));
        let n = self.vr[rn as usize];
        let m = self.vr[rm as usize];
        let d = self.vr[rd as usize];
        let size = bits(i, 23, 22);
        let res: u128;

        if bits(i, 27, 21) == 0b1110000 && !bit(i, 15) && bit(i, 10) {
            // copy: DUP / INS / UMOV / SMOV (vector), DUP scalar
            let imm5 = bits(i, 20, 16);
            let imm4 = bits(i, 14, 11);
            let es = imm5.trailing_zeros();
            if es > 3 {
                return Err(undef(i, pc));
            }
            let idx = imm5 >> (es + 1);
            if scalar {
                self.vr[rd as usize] = lane(n, es, idx) as u128;
                return Ok(false);
            }
            if u {
                let mut r = d;
                lane_set(&mut r, es, idx, lane(n, es, imm4 >> es));
                res = r;
            } else {
                match imm4 {
                    0 | 1 => {
                        let e = if imm4 == 0 { lane(n, es, idx) } else { self.r(rn) };
                        let mut r = 0u128;
                        for k in 0..(if q { 16 } else { 8 } >> es) {
                            lane_set(&mut r, es, k, e);
                        }
                        self.vr[rd as usize] = r;
                        return Ok(false);
                    }
                    3 => {
                        let mut r = d;
                        lane_set(&mut r, es, idx, self.r(rn));
                        res = r;
                    }
                    5 => {
                        let v = sext(lane(n, es, idx), 8 << es) as u64;
                        self.w(rd, if q { v } else { v as u32 as u64 });
                        return Ok(false);
                    }
                    7 => {
                        self.w(rd, lane(n, es, idx));
                        return Ok(false);
                    }
                    _ => return Err(undef(i, pc)),
                }
            }
            self.vr[rd as usize] = res;
            return Ok(false);
        }

        if !scalar && bits(i, 28, 19) == 0b0111100000 && bit(i, 10) {
            return self.mod_imm(i, pc, q);
        }

        if bits(i, 27, 23) == 0b11110 && bit(i, 10) && bits(i, 22, 19) != 0 {
            return self.shift_imm(i, pc, q, u, scalar);
        }

        if bits(i, 27, 24) == 0b1110 && bit(i, 21) && bit(i, 10) {
            if scalar && size != 3 && bits(i, 15, 11) < 0b11000 {
                return Err(undef(i, pc));
            }
            return self.three_same(i, pc, q, u, scalar);
        }

        if !scalar && bits(i, 27, 24) == 0b1110 && bit(i, 21) && bits(i, 11, 10) == 0 {
            return self.three_diff(i, pc, q, u);
        }

        if bits(i, 27, 24) == 0b1110 && bits(i, 21, 17) == 0b10000 && bits(i, 11, 10) == 0b10 {
            let op = bits(i, 16, 12);
            if op >= 0b11000 || op == 0b01111 {
                return self.fp_misc(i, pc, q, u, scalar);
            }
            if scalar && size != 3 {
                return Err(undef(i, pc));
            }
            return self.two_misc(i, pc, q, u);
        }

        if bits(i, 27, 24) == 0b1110 && bits(i, 21, 17) == 0b11000 && bits(i, 11, 10) == 0b10 {
            if scalar {
                // ADDP (scalar) and FP pairwise
                if bits(i, 16, 12) == 0b11011 && !u && size == 3 {
                    self.vr[rd as usize] = (lane(n, 3, 0).wrapping_add(lane(n, 3, 1))) as u128;
                    return Ok(false);
                }
                return Err(undef(i, pc));
            }
            return self.across(i, pc, q, u);
        }

        if !scalar && bits(i, 29, 24) == 0b001110 && !bit(i, 21) && !bit(i, 15) && bits(i, 11, 10) == 0b10 {
            // ZIP/UZP/TRN
            let es = size;
            let cnt = (if q { 16 } else { 8 }) >> es;
            let half = cnt / 2;
            let op = bits(i, 14, 12);
            let get = |k: u32| if k < cnt { lane(n, es, k) } else { lane(m, es, k - cnt) };
            let mut r = 0u128;
            for k in 0..half {
                match op {
                    0b011 | 0b111 => {
                        let base = if op == 0b111 { half } else { 0 };
                        lane_set(&mut r, es, 2 * k, lane(n, es, base + k));
                        lane_set(&mut r, es, 2 * k + 1, lane(m, es, base + k));
                    }
                    0b010 | 0b110 => {
                        let o = (op == 0b110) as u32;
                        lane_set(&mut r, es, 2 * k, lane(n, es, 2 * k + o));
                        lane_set(&mut r, es, 2 * k + 1, lane(m, es, 2 * k + o));
                    }
                    0b001 | 0b101 => {
                        let o = (op == 0b101) as u32;
                        lane_set(&mut r, es, k, get(2 * k + o));
                        lane_set(&mut r, es, k + half, get(2 * (k + half) + o));
                    }
                    _ => return Err(undef(i, pc)),
                }
            }
            self.vr[rd as usize] = r;
            return Ok(false);
        }

        if !scalar && bits(i, 29, 21) == 0b101110000 && !bit(i, 15) && !bit(i, 10) {
            // EXT
            let len = if q { 16 } else { 8 };
            let mut src = [0u8; 32];
            src[..len].copy_from_slice(&n.to_le_bytes()[..len]);
            src[len..2 * len].copy_from_slice(&m.to_le_bytes()[..len]);
            let pos = bits(i, 14, 11) as usize;
            let mut out = [0u8; 16];
            out[..len].copy_from_slice(&src[pos..pos + len]);
            self.vr[rd as usize] = u128::from_le_bytes(out);
            return Ok(false);
        }

        if !scalar && bits(i, 29, 21) == 0b001110000 && !bit(i, 15) && bits(i, 11, 10) == 0 {
            // TBL / TBX
            let nregs = bits(i, 14, 13) + 1;
            let mut table = [0u8; 64];
            for k in 0..nregs {
                table[16 * k as usize..16 * k as usize + 16].copy_from_slice(&self.vr[((rn + k) % 32) as usize].to_le_bytes());
            }
            let idx = m.to_le_bytes();
            let mut out = d.to_le_bytes();
            let len = if q { 16 } else { 8 };
            for k in 0..16 {
                if k >= len {
                    out[k] = 0;
                } else if (idx[k] as u32) < 16 * nregs {
                    out[k] = table[idx[k] as usize];
                } else if !bit(i, 12) {
                    out[k] = 0;
                }
            }
            self.vr[rd as usize] = u128::from_le_bytes(out);
            return Ok(false);
        }

        Err(undef(i, pc))
    }

    fn fp_scalar(&mut self, i: u32, pc: u64) -> Res {
        let (rd, rn, rm) = (i & 31, bits(i, 9, 5), bits(i, 20, 16));
        let ty = bits(i, 23, 22);
        let dbl = ty == 1;
        if !bit(i, 21) {
            // fixed-point conversions: SCVTF/UCVTF/FCVTZS/FCVTZU with #fbits
            if ty > 1 {
                return Err(undef(i, pc));
            }
            let sf = bit(i, 31);
            let scale = 2f64.powi(64 - bits(i, 15, 10) as i32);
            match (bits(i, 20, 19), bits(i, 18, 16)) {
                (0, 2 | 3) => {
                    let x = self.r(rn);
                    let v = match (bits(i, 16, 16) == 0, sf) {
                        (true, true) => x as i64 as f64,
                        (true, false) => x as i32 as f64,
                        (false, true) => x as f64,
                        (false, false) => x as u32 as f64,
                    };
                    self.fset(rd, v / scale, dbl);
                }
                (3, 0 | 1) => {
                    let f = (self.fget(rn, dbl) * scale).trunc();
                    let v = match (bit(i, 16), sf) {
                        (false, true) => f as i64 as u64,
                        (false, false) => f as i32 as u32 as u64,
                        (true, true) => f as u64,
                        (true, false) => f as u32 as u64,
                    };
                    self.w(rd, v);
                }
                _ => return Err(undef(i, pc)),
            }
            return Ok(false);
        }
        if bits(i, 15, 10) == 0 {
            // int <-> fp conversions and FMOV general
            let sf = bit(i, 31);
            let rmode = bits(i, 20, 19);
            let op = bits(i, 18, 16);
            match op {
                6 => {
                    let v = if rmode == 1 { (self.vr[rn as usize] >> 64) as u64 } else if sf { self.vr[rn as usize] as u64 } else { self.vr[rn as usize] as u32 as u64 };
                    self.w(rd, v);
                }
                7 => {
                    let v = self.r(rn);
                    if rmode == 1 {
                        let r = &mut self.vr[rd as usize];
                        *r = (*r & (u64::MAX as u128)) | ((v as u128) << 64);
                    } else {
                        self.vr[rd as usize] = if sf { v as u128 } else { v as u32 as u128 };
                    }
                }
                2 | 3 => {
                    let x = self.r(rn);
                    let f = match (op == 2, sf) {
                        (true, true) => x as i64 as f64,
                        (true, false) => x as i32 as f64,
                        (false, true) => x as f64,
                        (false, false) => x as u32 as f64,
                    };
                    // single precision from 64-bit ints must round once
                    if !dbl {
                        let f32v = match (op == 2, sf) {
                            (true, true) => x as i64 as f32,
                            (true, false) => x as i32 as f32,
                            (false, true) => x as f32,
                            (false, false) => x as u32 as f32,
                        };
                        self.vr[rd as usize] = f32v.to_bits() as u128;
                    } else {
                        self.fset(rd, f, true);
                    }
                }
                0 | 1 | 4 | 5 => {
                    if ty > 1 {
                        return Err(undef(i, pc));
                    }
                    let f = self.fget(rn, dbl);
                    let f = match (op >= 4, rmode) {
                        (true, 0) => f.round(),
                        (false, 0) => f.round_ties_even(),
                        (_, 1) => f.ceil(),
                        (_, 2) => f.floor(),
                        _ => f.trunc(),
                    };
                    let signed = op & 1 == 0;
                    let v = match (signed, sf) {
                        (true, true) => f as i64 as u64,
                        (true, false) => f as i32 as u32 as u64,
                        (false, true) => f as u64,
                        (false, false) => f as u32 as u64,
                    };
                    self.w(rd, v);
                }
                _ => return Err(undef(i, pc)),
            }
            return Ok(false);
        }
        if ty > 1 {
            return Err(undef(i, pc)); // half precision
        }
        match bits(i, 11, 10) {
            0b01 => {
                // FCCMP / FCCMPE
                let f = if self.cond(bits(i, 15, 12)) { fcmp_flags(self.fget(rn, dbl), self.fget(rm, dbl)) } else { i & 15 };
                self.set_nzcv(f);
            }
            0b10 => {
                let (a, b) = (self.fget(rn, dbl), self.fget(rm, dbl));
                let r = match bits(i, 15, 12) {
                    0 => a * b,
                    1 => a / b,
                    2 => a + b,
                    3 => a - b,
                    4 => fmax(a, b, false, true),
                    5 => fmax(a, b, false, false),
                    6 => fmax(a, b, true, true),
                    7 => fmax(a, b, true, false),
                    8 => -(a * b),
                    _ => return Err(undef(i, pc)),
                };
                // f32 ops done in f64 are correctly rounded for + - * / and sqrt
                self.fset(rd, r, dbl);
            }
            0b11 => {
                let src = if self.cond(bits(i, 15, 12)) { rn } else { rm };
                self.vr[rd as usize] = if dbl { self.vr[src as usize] as u64 as u128 } else { self.vr[src as usize] as u32 as u128 };
            }
            _ => {
                if bits(i, 12, 10) == 0b100 {
                    self.vr[rd as usize] = vfp_imm(bits(i, 20, 13), dbl) as u128;
                } else if bits(i, 13, 10) == 0b1000 {
                    let a = self.fget(rn, dbl);
                    let b = if bit(i, 3) { 0.0 } else { self.fget(rm, dbl) };
                    self.set_nzcv(fcmp_flags(a, b));
                } else if bits(i, 14, 10) == 0b10000 {
                    let a = self.fget(rn, dbl);
                    let raw = self.vr[rn as usize];
                    match bits(i, 20, 15) {
                        0 => self.vr[rd as usize] = if dbl { raw as u64 as u128 } else { raw as u32 as u128 },
                        1 => self.vr[rd as usize] = if dbl { (raw as u64 & !(1 << 63)) as u128 } else { (raw as u32 & !(1 << 31)) as u128 },
                        2 => self.vr[rd as usize] = if dbl { (raw as u64 ^ (1 << 63)) as u128 } else { (raw as u32 ^ (1 << 31)) as u128 },
                        3 => self.fset(rd, a.sqrt(), dbl),
                        4 => self.fset(rd, a, false),
                        5 => self.fset(rd, a, true),
                        8 => self.fset(rd, a.round_ties_even(), dbl),
                        9 => self.fset(rd, a.ceil(), dbl),
                        10 => self.fset(rd, a.floor(), dbl),
                        11 => self.fset(rd, a.trunc(), dbl),
                        12 => self.fset(rd, a.round(), dbl),
                        14 | 15 => self.fset(rd, a.round_ties_even(), dbl),
                        _ => return Err(undef(i, pc)),
                    }
                } else {
                    return Err(undef(i, pc));
                }
            }
        }
        Ok(false)
    }

    fn mod_imm(&mut self, i: u32, pc: u64, q: bool) -> Res {
        let op = bit(i, 29);
        let cmode = bits(i, 15, 12);
        let imm8 = ((bits(i, 18, 16) << 5) | bits(i, 9, 5)) as u64;
        let imm: u64 = match cmode >> 1 {
            0..=3 => rep(imm8 << (8 * (cmode >> 1)), 32),
            4 | 5 => rep(imm8 << (8 * ((cmode >> 1) & 1)), 16),
            6 => rep(if cmode & 1 == 0 { (imm8 << 8) | 0xff } else { (imm8 << 16) | 0xffff }, 32),
            _ => match (cmode & 1, op) {
                (0, false) => rep(imm8, 8),
                (0, true) => (0..8).fold(0, |a, k| if imm8 >> k & 1 == 1 { a | (0xff << (8 * k)) } else { a }),
                (_, false) => rep(vfp_imm(imm8 as u32, false), 32),
                (_, true) => vfp_imm(imm8 as u32, true),
            },
        };
        let wide = if q { (imm as u128) << 64 | imm as u128 } else { imm as u128 };
        let d = &mut self.vr[(i & 31) as usize];
        let orrbic = cmode < 12 && cmode & 1 == 1;
        *d = if orrbic {
            let r = if op { *d & !wide } else { *d | wide };
            if q { r } else { r & u64::MAX as u128 }
        } else if cmode >= 14 {
            wide
        } else if op {
            !wide & if q { u128::MAX } else { u64::MAX as u128 }
        } else {
            wide
        };
        let _ = pc;
        Ok(false)
    }

    fn shift_imm(&mut self, i: u32, pc: u64, q: bool, u: bool, scalar: bool) -> Res {
        let immh = bits(i, 22, 19);
        let immhb = bits(i, 22, 16);
        let es = 31 - immh.leading_zeros();
        let fixed = matches!(bits(i, 15, 11), 0b11100 | 0b11111); // fixed-point conversions
        if fixed && es >= 2 {
            return self.fixed_convert(i, q, u, scalar, es, 2 * (8 << es) - immhb);
        }
        if scalar && es != 3 {
            return Err(undef(i, pc));
        }
        let eb = 8u32 << es;
        let n = self.vr[bits(i, 9, 5) as usize];
        let rd = (i & 31) as usize;
        let d = self.vr[rd];
        let cnt = if scalar { 1 } else { (if q { 16 } else { 8 }) >> es };
        let shr = 2 * eb - immhb;
        let shl = immhb - eb;
        let lsr = |x: u64, s: u32| if s >= 64 { 0 } else { x >> s };
        let asr = |x: u64, s: u32| (sext(x, eb) >> s.min(63)) as u64;
        let mut r = 0u128;
        match bits(i, 15, 11) {
            0b00000 | 0b00010 => {
                for k in 0..cnt {
                    let x = lane(n, es, k);
                    let v = if u { lsr(x, shr) } else { asr(x, shr) };
                    let v = if bits(i, 15, 11) == 0b00010 { lane(d, es, k).wrapping_add(v) } else { v };
                    lane_set(&mut r, es, k, v);
                }
            }
            0b01010 => {
                for k in 0..cnt {
                    let v = lane(n, es, k) << shl;
                    let v = if u { (lane(d, es, k) & !(ones(eb) << shl)) | v } else { v };
                    lane_set(&mut r, es, k, v);
                }
            }
            0b01000 if u => {
                for k in 0..cnt {
                    let mask = lsr(ones(eb), shr);
                    lane_set(&mut r, es, k, (lane(d, es, k) & !mask) | lsr(lane(n, es, k), shr));
                }
            }
            0b10100 if !scalar && es < 3 => {
                // SSHLL / USHLL (immh gives the source element size)
                let base = if q { (8 >> es) as u32 } else { 0 };
                for k in 0..(8 >> es) {
                    let x = lane(n, es, base + k);
                    let x = if u { x } else { sext(x, eb) as u64 };
                    lane_set(&mut r, es + 1, k, x << shl);
                }
            }
            0b10000 if !scalar && !u && es < 3 => {
                // SHRN: immh gives the destination size
                let sh = 2 * eb - immhb;
                let mut out = if q { d & (u64::MAX as u128) } else { 0 };
                let base = if q { 8 >> es } else { 0 };
                for k in 0..(8 >> es) {
                    lane_set(&mut out, es, base + k, lane(n, es + 1, k) >> sh);
                }
                self.vr[rd] = out;
                return Ok(false);
            }
            _ => return Err(undef(i, pc)),
        }
        self.vr[rd] = r;
        Ok(false)
    }

    /// SCVTF/UCVTF/FCVTZS/FCVTZU (vector and scalar) with `fbits` fraction bits.
    fn fixed_convert(&mut self, i: u32, q: bool, u: bool, scalar: bool, es: u32, fbits: u32) -> Res {
        let n = self.vr[bits(i, 9, 5) as usize];
        let dbl = es == 3;
        let scale = 2f64.powi(fbits as i32);
        let cnt = if scalar { 1 } else { (if q { 16 } else { 8 }) >> es };
        let to_fp = bits(i, 15, 11) == 0b11100;
        let mut r = 0u128;
        for k in 0..cnt {
            let x = lane(n, es, k);
            let v = if to_fp {
                let f = match (u, dbl) {
                    (false, true) => x as i64 as f64,
                    (false, false) => x as u32 as i32 as f64,
                    (true, _) => x as f64,
                } / scale;
                if dbl { f.to_bits() } else { (f as f32).to_bits() as u64 }
            } else {
                let f = if dbl { f64::from_bits(x) } else { f32::from_bits(x as u32) as f64 } * scale;
                match (u, dbl) {
                    (false, true) => f as i64 as u64,
                    (false, false) => f as i32 as u32 as u64,
                    (true, true) => f as u64,
                    (true, false) => f as u32 as u64,
                }
            };
            lane_set(&mut r, es, k, v);
        }
        self.vr[(i & 31) as usize] = r;
        Ok(false)
    }

    fn three_same(&mut self, i: u32, pc: u64, q: bool, u: bool, scalar: bool) -> Res {
        let es = bits(i, 23, 22);
        let size = es;
        let rd = (i & 31) as usize;
        let n = self.vr[bits(i, 9, 5) as usize];
        let m = self.vr[bits(i, 20, 16) as usize];
        let d = self.vr[rd];
        let full = if q { u128::MAX } else { u64::MAX as u128 };
        let opcode = bits(i, 15, 11);
        if opcode == 0b00011 {
            let r = match (u, size) {
                (false, 0) => n & m,
                (false, 1) => n & !m,
                (false, 2) => n | m,
                (false, _) => n | !m,
                (true, 0) => n ^ m,
                (true, 1) => (d & n) | (!d & m),
                (true, 2) => (n & m) | (d & !m),
                (true, _) => (d & m) | (n & !m),
            };
            self.vr[rd] = r & full;
            return Ok(false);
        }
        if opcode >= 0b11000 {
            // FP vector arithmetic (size<0> = double)
            let dbl = es & 1 == 1;
            let fes = if dbl { 3 } else { 2 };
            let cnt = if scalar { 1 } else { (if q { 16 } else { 8 }) >> fes };
            let f = |x: u64| if dbl { f64::from_bits(x) } else { f32::from_bits(x as u32) as f64 };
            let back = |x: f64| if dbl { x.to_bits() } else { (x as f32).to_bits() as u64 };
            let t = |c: bool| if c { ones(8 << fes) } else { 0 };
            let mut r = 0u128;
            for k in 0..cnt {
                let (a, b) = (f(lane(n, fes, k)), f(lane(m, fes, k)));
                let acc = f(lane(d, fes, k));
                let v = match (opcode, u, es >> 1) {
                    (0b11010, false, 0) => back(a + b),
                    (0b11010, false, 1) => back(a - b),
                    (0b11010, true, 1) => back((a - b).abs()),
                    (0b11011, true, 0) => back(a * b),
                    (0b11111, true, 0) => back(a / b),
                    (0b11001, false, 0) => back(a.mul_add(b, acc)),
                    (0b11001, false, 1) => back((-a).mul_add(b, acc)),
                    (0b11000, false, 0) => back(fmax(a, b, true, true)),
                    (0b11000, false, 1) => back(fmax(a, b, true, false)),
                    (0b11110, false, 0) => back(fmax(a, b, false, true)),
                    (0b11110, false, 1) => back(fmax(a, b, false, false)),
                    (0b11100, false, 0) => t(a == b),
                    (0b11100, true, 0) => t(a >= b),
                    (0b11100, true, 1) => t(a > b),
                    (0b11101, true, 0) => t(a.abs() >= b.abs()),
                    (0b11101, true, 1) => t(a.abs() > b.abs()),
                    _ => return Err(undef(i, pc)),
                };
                lane_set(&mut r, fes, k, v);
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        let eb = 8u32 << es;
        let cnt = (if q { 16 } else { 8 }) >> es;
        let s = |x: u64| sext(x, eb);
        let pairwise = matches!(opcode, 0b10100 | 0b10101 | 0b10111);
        let mut r = 0u128;
        for k in 0..cnt {
            let (a, b) = if pairwise {
                let g = |j: u32| if j < cnt { lane(n, es, j) } else { lane(m, es, j - cnt) };
                (g(2 * k), g(2 * k + 1))
            } else {
                (lane(n, es, k), lane(m, es, k))
            };
            let t = |c: bool| if c { ones(eb) } else { 0 };
            let v = match (opcode, u) {
                (0b10000, false) | (0b10111, false) => a.wrapping_add(b),
                (0b10000, true) => a.wrapping_sub(b),
                (0b10001, false) => t(a & b != 0),
                (0b10001, true) => t(a == b),
                (0b00110, false) => t(s(a) > s(b)),
                (0b00110, true) => t(a > b),
                (0b00111, false) => t(s(a) >= s(b)),
                (0b00111, true) => t(a >= b),
                (0b01100, false) | (0b10100, false) => if s(a) > s(b) { a } else { b },
                (0b01100, true) | (0b10100, true) => a.max(b),
                (0b01101, false) | (0b10101, false) => if s(a) < s(b) { a } else { b },
                (0b01101, true) | (0b10101, true) => a.min(b),
                (0b10011, false) => a.wrapping_mul(b),
                (0b10010, false) => lane(d, es, k).wrapping_add(a.wrapping_mul(b)),
                (0b10010, true) => lane(d, es, k).wrapping_sub(a.wrapping_mul(b)),
                (0b01000, _) => {
                    let sh = b as u8 as i8 as i32;
                    if sh >= 0 {
                        if sh as u32 >= eb { 0 } else { a << sh }
                    } else if u {
                        if (-sh) as u32 >= eb { 0 } else { a >> -sh }
                    } else {
                        (s(a) >> (-sh).min(63)) as u64
                    }
                }
                _ => return Err(undef(i, pc)),
            };
            lane_set(&mut r, es, k, v);
        }
        self.vr[rd] = r;
        Ok(false)
    }

    fn three_diff(&mut self, i: u32, pc: u64, q: bool, u: bool) -> Res {
        let es = bits(i, 23, 22);
        let rd = (i & 31) as usize;
        let n = self.vr[bits(i, 9, 5) as usize];
        let m = self.vr[bits(i, 20, 16) as usize];
        let d = self.vr[rd];
        let eb = 8u32 << es;
        let opcode = bits(i, 15, 12);
        if opcode == 0b1110 && !u && (es == 0 || es == 3) {
            // PMULL / PMULL2
            let half = if q { 64 } else { 0 };
            let (a, b) = ((n >> half) as u64, (m >> half) as u64);
            let mut r = 0u128;
            if es == 3 {
                for k in 0..64 {
                    if b >> k & 1 == 1 {
                        r ^= (a as u128) << k;
                    }
                }
            } else {
                for l in 0..8 {
                    let (x, y) = ((a >> (8 * l)) & 0xff, (b >> (8 * l)) & 0xff);
                    let mut p = 0u64;
                    for k in 0..8 {
                        if y >> k & 1 == 1 {
                            p ^= x << k;
                        }
                    }
                    lane_set(&mut r, 1, l, p);
                }
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        if es == 3 {
            return Err(undef(i, pc));
        }
        let cnt = 8 >> es;
        let base = if q { cnt } else { 0 };
        let ext = |x: u64| if u { x } else { sext(x, eb) as u64 };
        if matches!(opcode, 0b0001 | 0b0011) {
            // SADDW/UADDW, SSUBW/USUBW: wide + extended narrow
            let mut r = 0u128;
            for k in 0..cnt {
                let b = ext(lane(m, es, base + k));
                let a = lane(n, es + 1, k);
                lane_set(&mut r, es + 1, k, if opcode == 1 { a.wrapping_add(b) } else { a.wrapping_sub(b) });
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        if matches!(opcode, 0b0100 | 0b0110) {
            // ADDHN/RADDHN, SUBHN/RSUBHN: high half of the wide sum, narrowed
            let mut r = if q { d & u64::MAX as u128 } else { 0 };
            for k in 0..cnt {
                let (a, b) = (lane(n, es + 1, k) as u128, lane(m, es + 1, k) as u128);
                let mut v = if opcode == 0b0100 { a.wrapping_add(b) } else { a.wrapping_sub(b) };
                if u {
                    v = v.wrapping_add(1 << (eb - 1));
                }
                lane_set(&mut r, es, base + k, (v >> eb) as u64);
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        let mut r = 0u128;
        for k in 0..cnt {
            let (a, b) = (ext(lane(n, es, base + k)), ext(lane(m, es, base + k)));
            let acc = lane(d, es + 1, k);
            let v = match opcode {
                0b0000 => a.wrapping_add(b),
                0b0010 => a.wrapping_sub(b),
                0b1000 => acc.wrapping_add(a.wrapping_mul(b)),
                0b1010 => acc.wrapping_sub(a.wrapping_mul(b)),
                0b1100 => a.wrapping_mul(b),
                _ => return Err(undef(i, pc)),
            };
            lane_set(&mut r, es + 1, k, v);
        }
        self.vr[rd] = r;
        Ok(false)
    }

    fn two_misc(&mut self, i: u32, pc: u64, q: bool, u: bool) -> Res {
        let es = bits(i, 23, 22);
        let rd = (i & 31) as usize;
        let n = self.vr[bits(i, 9, 5) as usize];
        let full = if q { u128::MAX } else { u64::MAX as u128 };
        let opcode = bits(i, 16, 12);
        let eb = 8u32 << es;
        let cnt = (if q { 16 } else { 8 }) >> es;
        if opcode <= 1 {
            // REV64 / REV32 / REV16: reverse elements inside containers
            let cbytes = match (opcode, u) {
                (0, false) => 8,
                (0, true) => 4,
                _ => 2,
            };
            let eby = 1usize << es;
            if eby >= cbytes {
                return Err(undef(i, pc));
            }
            let src = n.to_le_bytes();
            let mut out = [0u8; 16];
            for c in (0..16).step_by(cbytes) {
                let per = cbytes / eby;
                for e in 0..per {
                    let from = c + e * eby;
                    let to = c + (per - 1 - e) * eby;
                    out[to..to + eby].copy_from_slice(&src[from..from + eby]);
                }
            }
            self.vr[rd] = u128::from_le_bytes(out) & full;
            return Ok(false);
        }
        if opcode == 0b00101 {
            let b = n.to_le_bytes();
            let out: Vec<u8> = b
                .iter()
                .map(|&x| match (u, es) {
                    (false, 0) => x.count_ones() as u8,
                    (true, 0) => !x,
                    (true, 1) => x.reverse_bits(),
                    _ => x,
                })
                .collect();
            if !u && es != 0 || u && es > 1 {
                return Err(undef(i, pc));
            }
            self.vr[rd] = u128::from_le_bytes(out.try_into().unwrap()) & full;
            return Ok(false);
        }
        if opcode == 0b00010 || opcode == 0b00110 {
            // SADDLP/UADDLP and SADALP/UADALP: add adjacent pairs into wider lanes
            if es == 3 {
                return Err(undef(i, pc));
            }
            let ext = |x: u64| if u { x } else { sext(x, eb) as u64 };
            let d = self.vr[rd];
            let mut r = 0u128;
            for k in 0..cnt / 2 {
                let v = ext(lane(n, es, 2 * k)).wrapping_add(ext(lane(n, es, 2 * k + 1)));
                let v = if opcode == 0b00110 { v.wrapping_add(lane(d, es + 1, k)) } else { v };
                lane_set(&mut r, es + 1, k, v);
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        if opcode == 0b10011 && u && es < 3 {
            // SHLL / SHLL2: widen and shift by the element size
            let base = if q { 8 >> es } else { 0 };
            let mut r = 0u128;
            for k in 0..(8 >> es) {
                lane_set(&mut r, es + 1, k, lane(n, es, base + k) << eb);
            }
            self.vr[rd] = r;
            return Ok(false);
        }
        if opcode == 0b10010 && !u {
            // XTN / XTN2
            if es == 3 {
                return Err(undef(i, pc));
            }
            let mut out = if q { self.vr[rd] & u64::MAX as u128 } else { 0 };
            let base = if q { 8 >> es } else { 0 };
            for k in 0..(8 >> es) {
                lane_set(&mut out, es, base + k, lane(n, es + 1, k));
            }
            self.vr[rd] = out;
            return Ok(false);
        }
        let s = |x: u64| sext(x, eb);
        let t = |c: bool| if c { ones(eb) } else { 0 };
        let mut r = 0u128;
        for k in 0..cnt {
            let a = lane(n, es, k);
            let v = match (opcode, u) {
                (0b00100, false) => {
                    let x = a << (64 - eb);
                    (((x ^ (x << 1)) | (1 << (64 - eb))).leading_zeros()) as u64
                }
                (0b00100, true) => if a == 0 { eb as u64 } else { (a << (64 - eb)).leading_zeros() as u64 },
                (0b01000, false) => t(s(a) > 0),
                (0b01000, true) => t(s(a) >= 0),
                (0b01001, false) => t(a == 0),
                (0b01001, true) => t(s(a) <= 0),
                (0b01010, false) => t(s(a) < 0),
                (0b01011, false) => s(a).wrapping_abs() as u64,
                (0b01011, true) => a.wrapping_neg(),
                _ => return Err(undef(i, pc)),
            };
            lane_set(&mut r, es, k, v);
        }
        self.vr[rd] = r;
        Ok(false)
    }

    /// FP two-register misc, vector and scalar: conversions, rounding, abs/neg/sqrt.
    fn fp_misc(&mut self, i: u32, pc: u64, q: bool, u: bool, scalar: bool) -> Res {
        let dbl = bit(i, 22);
        let hi = bit(i, 23);
        let es = if dbl { 3 } else { 2 };
        if dbl && !q && !scalar {
            return Err(undef(i, pc));
        }
        let cnt = if scalar { 1 } else { (if q { 16 } else { 8 }) >> es };
        let n = self.vr[bits(i, 9, 5) as usize];
        let f = |x: u64| if dbl { f64::from_bits(x) } else { f32::from_bits(x as u32) as f64 };
        let back = |x: f64| if dbl { x.to_bits() } else { (x as f32).to_bits() as u64 };
        let to_int = |x: f64| match (u, dbl) {
            (false, true) => x as i64 as u64,
            (false, false) => x as i32 as u32 as u64,
            (true, true) => x as u64,
            (true, false) => x as u32 as u64,
        };
        let mut r = 0u128;
        for k in 0..cnt {
            let x = lane(n, es, k);
            let v = match (bits(i, 16, 12), hi, u) {
                (0b11011, true, _) => to_int(f(x).trunc()),
                (0b11010, false, _) => to_int(f(x).round_ties_even()),
                (0b11010, true, _) => to_int(f(x).ceil()),
                (0b11011, false, _) => to_int(f(x).floor()),
                (0b11100, false, _) => to_int(f(x).round()),
                (0b11101, false, false) => {
                    if dbl { (x as i64 as f64).to_bits() } else { (x as u32 as i32 as f32).to_bits() as u64 }
                }
                (0b11101, false, true) => {
                    if dbl { (x as f64).to_bits() } else { (x as u32 as f32).to_bits() as u64 }
                }
                (0b01111, true, false) => x & !(1u64 << ((8 << es) - 1)),
                (0b01111, true, true) => x ^ (1u64 << ((8 << es) - 1)),
                (0b11111, true, true) => back(f(x).sqrt()),
                (0b11000, false, false) => back(f(x).round_ties_even()),
                (0b11000, true, false) => back(f(x).ceil()),
                (0b11001, false, false) => back(f(x).floor()),
                (0b11001, true, false) => back(f(x).trunc()),
                (0b11000, false, true) => back(f(x).round()),
                (0b11001, _, true) => back(f(x).round_ties_even()),
                _ => return Err(undef(i, pc)),
            };
            lane_set(&mut r, es, k, v);
        }
        self.vr[(i & 31) as usize] = r;
        Ok(false)
    }

    fn across(&mut self, i: u32, pc: u64, q: bool, u: bool) -> Res {
        let es = bits(i, 23, 22);
        let n = self.vr[bits(i, 9, 5) as usize];
        let eb = 8u32 << es;
        let cnt = (if q { 16 } else { 8 }) >> es;
        let s = |x: u64| sext(x, eb);
        let vals = (0..cnt).map(|k| lane(n, es, k));
        let (v, out_es) = match (bits(i, 16, 12), u) {
            (0b11011, false) => (vals.fold(0u64, |a, b| a.wrapping_add(b)), es),
            (0b00011, false) => (vals.fold(0u64, |a, b| a.wrapping_add(s(b) as u64)), es + 1),
            (0b00011, true) => (vals.fold(0u64, |a, b| a.wrapping_add(b)), es + 1),
            (0b01010, true) => (vals.max().unwrap(), es),
            (0b11010, true) => (vals.min().unwrap(), es),
            (0b01010, false) => (vals.max_by_key(|&x| s(x)).unwrap(), es),
            (0b11010, false) => (vals.min_by_key(|&x| s(x)).unwrap(), es),
            _ => return Err(undef(i, pc)),
        };
        self.vr[(i & 31) as usize] = (v & ones(8 << out_es)) as u128;
        Ok(false)
    }
}
