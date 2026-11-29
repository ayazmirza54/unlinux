//! AArch64 (ARMv8.0-A) user-mode interpreter: integer, load/store, FP and the
//! Advanced SIMD subset that distribution binaries actually use.
//!
//! Guest memory is identity-mapped into this process: a guest address is a host
//! pointer. That keeps loads/stores and syscall pointer arguments free.

pub type Res = Result<bool, String>; // Ok(true) = SVC taken

#[inline]
pub fn ld<T: Copy>(a: u64) -> T {
    unsafe { (a as *const T).read_unaligned() }
}
#[inline]
pub fn st<T>(a: u64, v: T) {
    unsafe { (a as *mut T).write_unaligned(v) }
}
#[inline]
pub fn bits(i: u32, hi: u32, lo: u32) -> u32 {
    (i >> lo) & (((1u64 << (hi - lo + 1)) - 1) as u32)
}
#[inline]
pub fn bit(i: u32, n: u32) -> bool {
    (i >> n) & 1 == 1
}
#[inline]
pub fn sext(v: u64, n: u32) -> i64 {
    ((v << (64 - n)) as i64) >> (64 - n)
}
#[inline]
pub fn ones(n: u32) -> u64 {
    if n >= 64 { !0 } else { (1u64 << n) - 1 }
}
fn ror_n(x: u64, r: u32, size: u32) -> u64 {
    let x = x & ones(size);
    if r % size == 0 { x } else { ((x >> r) | (x << (size - r))) & ones(size) }
}
fn replicate(x: u64, esize: u32, m: u32) -> u64 {
    let mut res = 0u64;
    let mut i = 0;
    while i < m {
        res |= x << i;
        i += esize;
    }
    res & ones(m)
}

pub fn decode_bit_masks(n: u32, imms: u32, immr: u32, immediate: bool, m: u32) -> Option<(u64, u64)> {
    let combined = (n << 6) | (!imms & 0x3f);
    if combined == 0 {
        return None;
    }
    let len = 31 - combined.leading_zeros();
    if len < 1 {
        return None;
    }
    let levels = (1u32 << len) - 1;
    if immediate && (imms & levels) == levels {
        return None;
    }
    let s = imms & levels;
    let r = immr & levels;
    let d = s.wrapping_sub(r) & levels;
    let esize = 1u32 << len;
    let wmask = replicate(ror_n(ones(s + 1), r, esize), esize, m);
    let tmask = replicate(ones(d + 1), esize, m);
    Some((wmask, tmask))
}

const fn sr(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}
const TPIDR_EL0: u32 = sr(3, 3, 13, 0, 2);
const TPIDRRO_EL0: u32 = sr(3, 3, 13, 0, 3);
const FPCR: u32 = sr(3, 3, 4, 4, 0);
const FPSR: u32 = sr(3, 3, 4, 4, 1);
const NZCV: u32 = sr(3, 3, 4, 2, 0);
const DCZID_EL0: u32 = sr(3, 3, 0, 0, 7);
const CTR_EL0: u32 = sr(3, 3, 0, 0, 1);
const MIDR_EL1: u32 = sr(3, 0, 0, 0, 0);
const CNTFRQ_EL0: u32 = sr(3, 3, 14, 0, 0);
const CNTVCT_EL0: u32 = sr(3, 3, 14, 0, 2);

#[derive(Clone)]
pub struct Cpu {
    pub x: [u64; 32], // x[31] is SP; XZR reads go through r()
    pub pc: u64,
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
    pub vr: [u128; 32],
    pub fpcr: u64,
    pub fpsr: u64,
    pub tpidr: u64,
    pub excl: Option<(u64, u64, u64)>, // exclusive monitor: address and the value(s) loaded
}

impl Default for Cpu {
    fn default() -> Self {
        Cpu { x: [0; 32], pc: 0, n: false, z: false, c: false, v: false, vr: [0; 32], fpcr: 0, fpsr: 0, tpidr: 0, excl: None }
    }
}

#[inline]
fn msk(v: u64, sf: bool) -> u64 {
    if sf { v } else { v as u32 as u64 }
}

/// Returns (result, n, z, c, v).
pub fn awc(x: u64, y: u64, carry: bool, sf: bool) -> (u64, bool, bool, bool, bool) {
    if sf {
        let (r1, c1) = x.overflowing_add(y);
        let (r, c2) = r1.overflowing_add(carry as u64);
        let v = ((x ^ r) & (y ^ r)) >> 63 == 1;
        (r, r >> 63 == 1, r == 0, c1 | c2, v)
    } else {
        let (x, y) = (x as u32, y as u32);
        let s = x as u64 + y as u64 + carry as u64;
        let r = s as u32;
        let v = ((x ^ r) & (y ^ r)) >> 31 == 1;
        (r as u64, r >> 31 == 1, r == 0, s >> 32 != 0, v)
    }
}

fn shift_reg(v: u64, ty: u32, amt: u32, sf: bool) -> u64 {
    if sf {
        match ty {
            0 => v << amt,
            1 => v >> amt,
            2 => ((v as i64) >> amt) as u64,
            _ => v.rotate_right(amt),
        }
    } else {
        let v = v as u32;
        (match ty {
            0 => v << amt,
            1 => v >> amt,
            2 => ((v as i32) >> amt) as u32,
            _ => v.rotate_right(amt),
        }) as u64
    }
}

fn extend_reg(v: u64, option: u32, shift: u32) -> u64 {
    let e = match option {
        0 => v as u8 as u64,
        1 => v as u16 as u64,
        2 => v as u32 as u64,
        3 => v,
        4 => v as i8 as i64 as u64,
        5 => v as i16 as i64 as u64,
        6 => v as i32 as i64 as u64,
        _ => v,
    };
    e << shift
}

pub fn undef(i: u32, pc: u64) -> String {
    format!("unimplemented instruction {:08x} at pc {:#x}", i, pc)
}

impl Cpu {
    #[inline]
    pub fn r(&self, n: u32) -> u64 {
        if n == 31 { 0 } else { self.x[n as usize] }
    }
    #[inline]
    pub fn rsp(&self, n: u32) -> u64 {
        self.x[n as usize]
    }
    #[inline]
    pub fn w(&mut self, n: u32, v: u64) {
        if n != 31 {
            self.x[n as usize] = v;
        }
    }
    #[inline]
    pub fn wsp(&mut self, n: u32, v: u64) {
        self.x[n as usize] = v;
    }
    #[inline]
    fn flags(&mut self, f: (u64, bool, bool, bool, bool)) -> u64 {
        self.n = f.1;
        self.z = f.2;
        self.c = f.3;
        self.v = f.4;
        f.0
    }
    fn nz(&mut self, r: u64, sf: bool) {
        self.n = if sf { r >> 63 == 1 } else { (r >> 31) & 1 == 1 };
        self.z = msk(r, sf) == 0;
        self.c = false;
        self.v = false;
    }
    pub fn set_nzcv(&mut self, f: u32) {
        self.n = f & 8 != 0;
        self.z = f & 4 != 0;
        self.c = f & 2 != 0;
        self.v = f & 1 != 0;
    }
    pub fn nzcv(&self) -> u32 {
        (self.n as u32) << 3 | (self.z as u32) << 2 | (self.c as u32) << 1 | self.v as u32
    }
    pub fn cond(&self, c: u32) -> bool {
        let r = match c >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => self.n == self.v && !self.z,
            _ => true,
        };
        if c & 1 == 1 && c != 15 { !r } else { r }
    }

    /// Execute one instruction at pc.
    #[inline]
    pub fn step(&mut self) -> Res {
        let pc = self.pc;
        let i: u32 = ld(pc);
        self.pc = pc.wrapping_add(4);
        match bits(i, 28, 25) {
            0b1000 | 0b1001 => self.dp_imm(i, pc),
            0b1010 | 0b1011 => self.branch(i, pc),
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.ldst(i, pc),
            0b0101 | 0b1101 => self.dp_reg(i, pc),
            0b0111 | 0b1111 => self.simd(i, pc),
            _ => Err(undef(i, pc)),
        }
    }

    fn dp_imm(&mut self, i: u32, pc: u64) -> Res {
        let sf = bit(i, 31);
        let rd = i & 31;
        let rn = bits(i, 9, 5);
        match bits(i, 25, 23) {
            0b000 | 0b001 => {
                let imm = sext(((bits(i, 23, 5) as u64) << 2) | bits(i, 30, 29) as u64, 21);
                if bit(i, 31) {
                    self.w(rd, (pc & !0xfff).wrapping_add((imm << 12) as u64));
                } else {
                    self.w(rd, pc.wrapping_add(imm as u64));
                }
            }
            0b010 => {
                let imm = (bits(i, 21, 10) as u64) << if bit(i, 22) { 12 } else { 0 };
                let a = self.rsp(rn);
                let f = if bit(i, 30) { awc(a, !imm, true, sf) } else { awc(a, imm, false, sf) };
                if bit(i, 29) {
                    let r = self.flags(f);
                    self.w(rd, r);
                } else {
                    self.wsp(rd, msk(f.0, sf));
                }
            }
            0b100 => {
                let m = if sf { 64 } else { 32 };
                let (imm, _) = decode_bit_masks(bit(i, 22) as u32, bits(i, 15, 10), bits(i, 21, 16), true, m)
                    .ok_or_else(|| undef(i, pc))?;
                let a = self.r(rn);
                let opc = bits(i, 30, 29);
                let r = msk(match opc { 0 | 3 => a & imm, 1 => a | imm, _ => a ^ imm }, sf);
                if opc == 3 {
                    self.nz(r, sf);
                    self.w(rd, r);
                } else {
                    self.wsp(rd, r);
                }
            }
            0b101 => {
                let sh = bits(i, 22, 21) * 16;
                let imm = (bits(i, 20, 5) as u64) << sh;
                let r = match bits(i, 30, 29) {
                    0 => !imm,
                    2 => imm,
                    3 => (self.r(rd) & !(0xffffu64 << sh)) | imm,
                    _ => return Err(undef(i, pc)),
                };
                self.w(rd, msk(r, sf));
            }
            0b110 => {
                let m = if sf { 64 } else { 32 };
                let (immr, imms) = (bits(i, 21, 16), bits(i, 15, 10));
                let (wmask, tmask) =
                    decode_bit_masks(bit(i, 22) as u32, imms, immr, false, m).ok_or_else(|| undef(i, pc))?;
                let opc = bits(i, 30, 29);
                let src = self.r(rn);
                let dst = if opc == 1 { self.r(rd) } else { 0 };
                let bot = (dst & !wmask) | (ror_n(src, immr, m) & wmask);
                let top = if opc == 0 { if (src >> imms) & 1 == 1 { ones(m) } else { 0 } } else { dst };
                self.w(rd, msk((top & !tmask) | (bot & tmask), sf));
            }
            _ => {
                let lsb = bits(i, 15, 10);
                let (hi, lo) = (self.r(rn), self.r(bits(i, 20, 16)));
                let r = if sf {
                    if lsb == 0 { lo } else { (lo >> lsb) | (hi << (64 - lsb)) }
                } else {
                    ((((hi as u32 as u64) << 32) | lo as u32 as u64) >> lsb) as u32 as u64
                };
                self.w(rd, r);
            }
        }
        Ok(false)
    }

    fn branch(&mut self, i: u32, pc: u64) -> Res {
        if bits(i, 30, 26) == 0b00101 {
            if bit(i, 31) {
                self.x[30] = pc + 4;
            }
            self.pc = pc.wrapping_add((sext(bits(i, 25, 0) as u64, 26) << 2) as u64);
        } else if bits(i, 31, 24) == 0x54 {
            if self.cond(i & 15) {
                self.pc = pc.wrapping_add((sext(bits(i, 23, 5) as u64, 19) << 2) as u64);
            }
        } else if bits(i, 30, 25) == 0b011010 {
            let v = msk(self.r(i & 31), bit(i, 31));
            if (v == 0) != bit(i, 24) {
                self.pc = pc.wrapping_add((sext(bits(i, 23, 5) as u64, 19) << 2) as u64);
            }
        } else if bits(i, 30, 25) == 0b011011 {
            let b = (bits(i, 31, 31) << 5) | bits(i, 23, 19);
            if ((self.r(i & 31) >> b) & 1 == 1) == bit(i, 24) {
                self.pc = pc.wrapping_add((sext(bits(i, 18, 5) as u64, 14) << 2) as u64);
            }
        } else if bits(i, 31, 25) == 0b1101011 {
            let t = self.r(bits(i, 9, 5));
            match bits(i, 24, 21) {
                0 | 2 => {}
                1 => self.x[30] = pc + 4,
                _ => return Err(undef(i, pc)),
            }
            if bits(i, 20, 10) != 0b11111000000 {
                return Err(undef(i, pc)); // pointer-auth variants
            }
            self.pc = t;
        } else if bits(i, 31, 24) == 0xd4 {
            if bits(i, 23, 21) == 0 && bits(i, 1, 0) == 1 {
                return Ok(true);
            }
            return Err(format!("brk/trap {:08x} at pc {:#x}", i, pc));
        } else if bits(i, 31, 22) == 0b1101010100 {
            return self.system(i, pc);
        } else {
            return Err(undef(i, pc));
        }
        Ok(false)
    }

    fn system(&mut self, i: u32, pc: u64) -> Res {
        let l = bit(i, 21);
        let (op0, op1, crn, crm, op2) = (bits(i, 20, 19), bits(i, 18, 16), bits(i, 15, 12), bits(i, 11, 8), bits(i, 7, 5));
        let rt = i & 31;
        if op0 == 0 {
            if crn == 3 && op2 == 2 {
                self.excl = None; // CLREX
            }
            return Ok(false); // hints, barriers, PSTATE
        }
        if op0 == 1 {
            if !l && op1 == 3 && crn == 7 && crm == 4 && op2 == 1 {
                let a = self.r(rt) & !63;
                unsafe { std::ptr::write_bytes(a as *mut u8, 0, 64) }; // DC ZVA
            }
            return Ok(false); // other cache maintenance: no-op
        }
        let key = sr(op0, op1, crn, crm, op2);
        if l {
            let v = match key {
                TPIDR_EL0 => self.tpidr,
                TPIDRRO_EL0 => 0,
                FPCR => self.fpcr,
                FPSR => self.fpsr,
                NZCV => (self.nzcv() as u64) << 28,
                DCZID_EL0 => 0x14, // DZP set: DC ZVA not advertised
                CTR_EL0 => 0x8444_c004,
                MIDR_EL1 => 0x410f_d083,
                CNTFRQ_EL0 => 1_000_000_000,
                CNTVCT_EL0 => crate::sys::monotonic_ns(),
                _ => 0, // ID registers etc.: report no optional features
            };
            self.w(rt, v);
        } else {
            let v = self.r(rt);
            match key {
                TPIDR_EL0 => self.tpidr = v,
                FPCR => self.fpcr = v,
                FPSR => self.fpsr = v,
                NZCV => self.set_nzcv((v >> 28) as u32),
                _ => return Err(undef(i, pc)),
            }
        }
        Ok(false)
    }

    fn load(&self, a: u64, size: u32, signed: bool) -> u64 {
        match (size, signed) {
            (0, false) => ld::<u8>(a) as u64,
            (1, false) => ld::<u16>(a) as u64,
            (2, false) => ld::<u32>(a) as u64,
            (0, true) => ld::<i8>(a) as i64 as u64,
            (1, true) => ld::<i16>(a) as i64 as u64,
            (2, true) => ld::<i32>(a) as i64 as u64,
            _ => ld::<u64>(a),
        }
    }
    fn store(&self, a: u64, size: u32, v: u64) {
        match size {
            0 => st(a, v as u8),
            1 => st(a, v as u16),
            2 => st(a, v as u32),
            _ => st(a, v),
        }
    }
    fn vload(&mut self, rt: u32, a: u64, scale: u32) {
        self.vr[rt as usize] = match scale {
            0 => ld::<u8>(a) as u128,
            1 => ld::<u16>(a) as u128,
            2 => ld::<u32>(a) as u128,
            3 => ld::<u64>(a) as u128,
            _ => ld::<u128>(a),
        };
    }
    fn vstore(&self, rt: u32, a: u64, scale: u32) {
        let v = self.vr[rt as usize];
        match scale {
            0 => st(a, v as u8),
            1 => st(a, v as u16),
            2 => st(a, v as u32),
            3 => st(a, v as u64),
            _ => st(a, v),
        }
    }

    fn ldst(&mut self, i: u32, pc: u64) -> Res {
        let rt = i & 31;
        let rn = bits(i, 9, 5);
        let v = bit(i, 26);
        if bits(i, 29, 24) == 0b001000 && !v {
            return self.ldst_excl(i, pc);
        }
        if bits(i, 29, 27) == 0b011 && bits(i, 25, 24) == 0 {
            let a = pc.wrapping_add((sext(bits(i, 23, 5) as u64, 19) << 2) as u64);
            let opc = bits(i, 31, 30);
            if v {
                self.vload(rt, a, 2 + opc);
            } else {
                match opc {
                    0 => self.w(rt, ld::<u32>(a) as u64),
                    1 => self.w(rt, ld::<u64>(a)),
                    2 => self.w(rt, ld::<i32>(a) as i64 as u64),
                    _ => {}
                }
            }
            return Ok(false);
        }
        if bits(i, 29, 27) == 0b101 {
            let opc = bits(i, 31, 30);
            let typ = bits(i, 24, 23);
            let l = bit(i, 22);
            let rt2 = bits(i, 14, 10);
            let scale = if v { 2 + opc } else { 2 + (opc >> 1) };
            let off = (sext(bits(i, 21, 15) as u64, 7) << scale) as u64;
            let base = self.rsp(rn);
            let a = if typ == 1 { base } else { base.wrapping_add(off) };
            let sz = 1u64 << scale;
            if v {
                if l {
                    self.vload(rt, a, scale);
                    self.vload(rt2, a + sz, scale);
                } else {
                    self.vstore(rt, a, scale);
                    self.vstore(rt2, a + sz, scale);
                }
            } else if l {
                let s = opc == 1;
                let (x1, x2) = (self.load(a, scale, s), self.load(a + sz, scale, s));
                self.w(rt, x1);
                self.w(rt2, x2);
            } else {
                self.store(a, scale, self.r(rt));
                self.store(a + sz, scale, self.r(rt2));
            }
            if typ == 1 || typ == 3 {
                self.wsp(rn, base.wrapping_add(off));
            }
            return Ok(false);
        }
        if bits(i, 29, 27) == 0b111 {
            let size = bits(i, 31, 30);
            let opc = bits(i, 23, 22);
            let scale = if v && opc & 2 != 0 && size == 0 { 4 } else { size };
            let base = self.rsp(rn);
            let (a, wb) = if bit(i, 24) {
                (base.wrapping_add((bits(i, 21, 10) as u64) << scale), None)
            } else if !bit(i, 21) {
                let imm = sext(bits(i, 20, 12) as u64, 9) as u64;
                match bits(i, 11, 10) {
                    1 => (base, Some(base.wrapping_add(imm))),
                    3 => (base.wrapping_add(imm), Some(base.wrapping_add(imm))),
                    _ => (base.wrapping_add(imm), None),
                }
            } else if bits(i, 11, 10) == 2 {
                let option = bits(i, 15, 13);
                let sh = if bit(i, 12) { scale } else { 0 };
                (base.wrapping_add(extend_reg(self.r(bits(i, 20, 16)), option, sh)), None)
            } else {
                if !v && bits(i, 11, 10) == 0 {
                    return self.atomic(i, pc);
                }
                return Err(undef(i, pc));
            };
            if v {
                if opc & 1 == 1 { self.vload(rt, a, scale) } else { self.vstore(rt, a, scale) }
            } else {
                match opc {
                    0 => self.store(a, size, self.r(rt)),
                    1 => {
                        let x = self.load(a, size, false);
                        self.w(rt, x)
                    }
                    2 if size == 3 => {} // PRFM
                    2 => {
                        let x = self.load(a, size, true);
                        self.w(rt, x)
                    }
                    _ => {
                        if size >= 2 {
                            return Err(undef(i, pc));
                        }
                        let x = self.load(a, size, true) as u32 as u64;
                        self.w(rt, x)
                    }
                }
            }
            if let Some(w) = wb {
                self.wsp(rn, w);
            }
            return Ok(false);
        }
        if !bit(i, 31) && bits(i, 29, 25) == 0b00110 {
            return self.ldst_multi(i, pc);
        }
        Err(undef(i, pc))
    }

    fn ldst_excl(&mut self, i: u32, pc: u64) -> Res {
        let size = bits(i, 31, 30);
        let (o2, l, o1) = (bit(i, 23), bit(i, 22), bit(i, 21));
        let rs = bits(i, 20, 16);
        let rt = i & 31;
        let rt2 = bits(i, 14, 10);
        let a = self.rsp(bits(i, 9, 5));
        let m = ones(8 << size);
        match (o2, o1) {
            (true, true) => {
                let old = cas(a, size, self.r(rs) & m, self.r(rt));
                self.w(rs, old);
            }
            (true, false) => {
                if l {
                    let x = self.load(a, size, false);
                    self.w(rt, x);
                } else {
                    self.store(a, size, self.r(rt));
                }
            }
            (false, false) => {
                if l {
                    let x = self.load(a, size, false);
                    self.excl = Some((a, x, 0));
                    self.w(rt, x);
                } else {
                    // Store-exclusive succeeds iff memory still holds what LDXR saw.
                    let ok = matches!(self.excl, Some((ea, ev, _)) if ea == a && cas(a, size, ev, self.r(rt)) == ev);
                    self.excl = None;
                    self.w(rs, !ok as u64);
                }
            }
            (false, true) => {
                if size < 2 {
                    return Err(undef(i, pc)); // CASP
                }
                let s = 1u64 << size;
                if l {
                    let (x1, x2) = (self.load(a, size, false), self.load(a + s, size, false));
                    self.excl = Some((a, x1, x2));
                    self.w(rt, x1);
                    self.w(rt2, x2);
                } else {
                    // shortcut: pairs are serialized by one lock, not atomic against plain stores
                    let _g = PAIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let ok = matches!(self.excl, Some((ea, e1, e2)) if ea == a
                        && self.load(a, size, false) == e1 && self.load(a + s, size, false) == e2);
                    if ok {
                        self.store(a, size, self.r(rt));
                        self.store(a + s, size, self.r(rt2));
                    }
                    self.excl = None;
                    self.w(rs, !ok as u64);
                }
            }
        }
        Ok(false)
    }

    /// LSE atomics (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/.../SWP).
    fn atomic(&mut self, i: u32, pc: u64) -> Res {
        let size = bits(i, 31, 30);
        let rt = i & 31;
        let a = self.rsp(bits(i, 9, 5));
        let s = self.r(bits(i, 20, 16)) & ones(8 << size);
        let sh = 64 - (8 << size);
        let sx = |v: u64| ((v << sh) as i64) >> sh;
        let op = if bit(i, 15) {
            if bits(i, 14, 12) != 0 {
                return Err(undef(i, pc));
            }
            8
        } else {
            bits(i, 14, 12)
        };
        let old = loop {
            let old = self.load(a, size, false);
            let new = match op {
                0 => old.wrapping_add(s),
                1 => old & !s,
                2 => old ^ s,
                3 => old | s,
                4 => if sx(old) > sx(s) { old } else { s },
                5 => if sx(old) < sx(s) { old } else { s },
                6 => old.max(s),
                7 => old.min(s),
                _ => s,
            };
            if cas(a, size, old, new) == old {
                break old;
            }
        };
        self.w(rt, old);
        Ok(false)
    }

    fn ldst_multi(&mut self, i: u32, pc: u64) -> Res {
        let q = bit(i, 30);
        let l = bit(i, 22);
        let rt = i & 31;
        let rn = bits(i, 9, 5);
        let base = self.rsp(rn);
        let bytes = if q { 16u64 } else { 8 };
        let n = if !bit(i, 24) {
            let nregs = match bits(i, 15, 12) {
                0b0111 => 1,
                0b1010 => 2,
                0b0110 => 3,
                0b0010 => 4,
                op @ (0b0000 | 0b0100 | 0b1000) => {
                    // LD2/3/4, ST2/3/4: element-interleaved
                    let nr = 4 - op / 4;
                    let es = bits(i, 11, 10);
                    let cnt = (bytes as u32) >> es;
                    let eb = 1u64 << es;
                    for e in 0..cnt {
                        for r in 0..nr {
                            let a = base + (e * nr + r) as u64 * eb;
                            let reg = ((rt + r) % 32) as usize;
                            if l {
                                let x = self.load(a, es, false);
                                lane_set(&mut self.vr[reg], es, e, x);
                            } else {
                                self.store(a, es, lane(self.vr[reg], es, e));
                            }
                        }
                    }
                    if l && !q {
                        for r in 0..nr {
                            self.vr[((rt + r) % 32) as usize] &= u64::MAX as u128;
                        }
                    }
                    let total = nr as u64 * bytes;
                    if bit(i, 23) {
                        let rm = bits(i, 20, 16);
                        self.wsp(rn, base.wrapping_add(if rm == 31 { total } else { self.r(rm) }));
                    }
                    return Ok(false);
                }
                _ => return Err(undef(i, pc)),
            };
            for k in 0..nregs {
                let reg = (rt + k) % 32;
                let a = base + k as u64 * bytes;
                if l { self.vload(reg, a, if q { 4 } else { 3 }) } else { self.vstore(reg, a, if q { 4 } else { 3 }) }
            }
            nregs as u64 * bytes
        } else {
            // single structure, one register: LD1/ST1 lane and LD1R
            if bit(i, 21) {
                return Err(undef(i, pc));
            }
            let opcode = bits(i, 15, 13);
            let s = bit(i, 12) as u32;
            let size = bits(i, 11, 10);
            let (es, idx) = match opcode {
                0 => (0, (q as u32) << 3 | s << 2 | size),
                2 => (1, (q as u32) << 2 | s << 1 | size >> 1),
                4 if size == 0 => (2, (q as u32) << 1 | s),
                4 => (3, q as u32),
                6 => (size, 0),
                _ => return Err(undef(i, pc)),
            };
            let v = &mut self.vr[rt as usize];
            if opcode == 6 {
                if !l {
                    return Err(undef(i, pc));
                }
                let e = self.load(base, es, false);
                let mut r = 0u128;
                for k in 0..(bytes as u32 >> es) {
                    lane_set(&mut r, es, k, e);
                }
                self.vr[rt as usize] = r;
            } else if l {
                let e = match es { 0 => ld::<u8>(base) as u64, 1 => ld::<u16>(base) as u64, 2 => ld::<u32>(base) as u64, _ => ld::<u64>(base) };
                lane_set(v, es, idx, e);
            } else {
                let e = lane(*v, es, idx);
                self.store(base, es, e);
            }
            1u64 << es
        };
        if bit(i, 23) {
            let rm = bits(i, 20, 16);
            self.wsp(rn, base.wrapping_add(if rm == 31 { n } else { self.r(rm) }));
        }
        Ok(false)
    }

    fn dp_reg(&mut self, i: u32, pc: u64) -> Res {
        let sf = bit(i, 31);
        let rd = i & 31;
        let rn = bits(i, 9, 5);
        let rm = bits(i, 20, 16);
        let m = if sf { 64 } else { 32 };
        if bits(i, 28, 24) == 0b01010 {
            let mut b = shift_reg(self.r(rm), bits(i, 23, 22), bits(i, 15, 10), sf);
            if bit(i, 21) {
                b = !b;
            }
            let a = self.r(rn);
            let opc = bits(i, 30, 29);
            let r = msk(match opc { 0 | 3 => a & b, 1 => a | b, _ => a ^ b }, sf);
            if opc == 3 {
                self.nz(r, sf);
            }
            self.w(rd, r);
        } else if bits(i, 28, 24) == 0b01011 {
            let s = bit(i, 29);
            let (a, b) = if !bit(i, 21) {
                (self.r(rn), msk(shift_reg(self.r(rm), bits(i, 23, 22), bits(i, 15, 10), sf), sf))
            } else {
                (self.rsp(rn), msk(extend_reg(self.r(rm), bits(i, 15, 13), bits(i, 12, 10)), sf))
            };
            let f = if bit(i, 30) { awc(a, !b, true, sf) } else { awc(a, b, false, sf) };
            let r = msk(f.0, sf);
            if s {
                self.flags(f);
            }
            if bit(i, 21) && !s { self.wsp(rd, r) } else { self.w(rd, r) }
        } else if bits(i, 28, 21) == 0b11010000 {
            let mut b = self.r(rm);
            if bit(i, 30) {
                b = !b;
            }
            let f = awc(self.r(rn), b, self.c, sf);
            if bit(i, 29) {
                self.flags(f);
            }
            self.w(rd, msk(f.0, sf));
        } else if bits(i, 28, 21) == 0b11010010 {
            let b = if bit(i, 11) { rm as u64 } else { self.r(rm) };
            if self.cond(bits(i, 15, 12)) {
                let a = self.r(rn);
                let f = if bit(i, 30) { awc(a, !b, true, sf) } else { awc(a, b, false, sf) };
                self.flags(f);
            } else {
                self.set_nzcv(i & 15);
            }
        } else if bits(i, 28, 21) == 0b11010100 {
            let r = if self.cond(bits(i, 15, 12)) {
                self.r(rn)
            } else {
                let b = self.r(rm);
                match (bit(i, 30), bit(i, 10)) {
                    (false, false) => b,
                    (false, true) => b.wrapping_add(1),
                    (true, false) => !b,
                    (true, true) => b.wrapping_neg(),
                }
            };
            self.w(rd, msk(r, sf));
        } else if bits(i, 28, 21) == 0b11010110 {
            let a = self.r(rn);
            let r = if bit(i, 30) {
                match bits(i, 15, 10) {
                    0 => if sf { a.reverse_bits() } else { (a as u32).reverse_bits() as u64 },
                    1 => ((a & 0x00ff00ff00ff00ff) << 8) | ((a >> 8) & 0x00ff00ff00ff00ff),
                    2 if sf => ((((a >> 32) as u32).swap_bytes() as u64) << 32) | (a as u32).swap_bytes() as u64,
                    2 => (a as u32).swap_bytes() as u64,
                    3 => a.swap_bytes(),
                    4 => if sf { a.leading_zeros() as u64 } else { (a as u32).leading_zeros() as u64 },
                    5 => {
                        if sf {
                            ((a ^ (a << 1)) | 1).leading_zeros() as u64
                        } else {
                            let a = a as u32;
                            ((a ^ (a << 1)) | 1).leading_zeros() as u64
                        }
                    }
                    _ => return Err(undef(i, pc)),
                }
            } else {
                let b = self.r(rm);
                let sh = (b % m as u64) as u32;
                match bits(i, 15, 10) {
                    2 => {
                        let (a, b) = (msk(a, sf), msk(b, sf));
                        if b == 0 { 0 } else { a / b }
                    }
                    3 => {
                        if sf {
                            let (a, b) = (a as i64, b as i64);
                            if b == 0 { 0 } else { a.wrapping_div(b) as u64 }
                        } else {
                            let (a, b) = (a as i32, b as i32);
                            if b == 0 { 0 } else { a.wrapping_div(b) as u32 as u64 }
                        }
                    }
                    8..=11 => shift_reg(a, bits(i, 11, 10), sh, sf),
                    0x10..=0x17 => crc32(a, b, bits(i, 11, 10), bit(i, 12)),
                    _ => return Err(undef(i, pc)),
                }
            };
            self.w(rd, msk(r, sf));
        } else if bits(i, 28, 24) == 0b11011 {
            let ra = self.r(bits(i, 14, 10));
            let (a, b) = (self.r(rn), self.r(rm));
            let o0 = bit(i, 15);
            let r = match bits(i, 23, 21) {
                0 => {
                    let p = a.wrapping_mul(b);
                    if o0 { ra.wrapping_sub(p) } else { ra.wrapping_add(p) }
                }
                1 => {
                    let p = (a as i32 as i64).wrapping_mul(b as i32 as i64) as u64;
                    if o0 { ra.wrapping_sub(p) } else { ra.wrapping_add(p) }
                }
                5 => {
                    let p = (a as u32 as u64) * (b as u32 as u64);
                    if o0 { ra.wrapping_sub(p) } else { ra.wrapping_add(p) }
                }
                2 => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64,
                6 => ((a as u128 * b as u128) >> 64) as u64,
                _ => return Err(undef(i, pc)),
            };
            self.w(rd, msk(r, sf));
        } else {
            return Err(undef(i, pc));
        }
        Ok(false)
    }
}

static PAIR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Atomic compare-and-swap on guest memory; returns the value found.
pub fn cas(a: u64, size: u32, old: u64, new: u64) -> u64 {
    use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering::SeqCst};
    macro_rules! go {
        ($t:ty, $at:ty) => {
            match unsafe { <$at>::from_ptr(a as *mut $t) }.compare_exchange(old as $t, new as $t, SeqCst, SeqCst) {
                Ok(v) | Err(v) => v as u64,
            }
        };
    }
    match size {
        0 => go!(u8, AtomicU8),
        1 => go!(u16, AtomicU16),
        2 => go!(u32, AtomicU32),
        _ => go!(u64, AtomicU64),
    }
}

fn crc32(acc: u64, val: u64, sz: u32, castagnoli: bool) -> u64 {
    let poly: u32 = if castagnoli { 0x82F63B78 } else { 0xEDB88320 };
    let mut crc = acc as u32;
    for k in 0..(1u32 << sz) {
        crc ^= ((val >> (k * 8)) & 0xff) as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ poly } else { crc >> 1 };
        }
    }
    crc as u64
}

#[inline]
pub fn lane(v: u128, es: u32, i: u32) -> u64 {
    let b = 8 << es;
    ((v >> (i * b)) as u64) & ones(b)
}
#[inline]
pub fn lane_set(v: &mut u128, es: u32, i: u32, x: u64) {
    let b = 8 << es;
    let m = (ones(b) as u128) << (i * b);
    *v = (*v & !m) | (((x & ones(b)) as u128) << (i * b));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(code: &[u32], setup: impl Fn(&mut Cpu)) -> Cpu {
        let mut c = Cpu::default();
        c.pc = code.as_ptr() as u64;
        setup(&mut c);
        for _ in code {
            c.step().unwrap();
        }
        c
    }

    #[test]
    fn bitmask_imm() {
        // and x0, x1, #0xff  => N=1 immr=0 imms=7
        assert_eq!(decode_bit_masks(1, 7, 0, true, 64).unwrap().0, 0xff);
        // orr w0, wzr, #0x55555555 => N=0 immr=0 imms=0b111100
        assert_eq!(decode_bit_masks(0, 0b111100, 0, true, 32).unwrap().0, 0x5555_5555);
    }

    #[test]
    fn arith_and_flags() {
        // subs x2, x0, x1 ; csinc x3, xzr, xzr, ne (cset x3, eq) ; ubfx x4, x0, #4, #8 ; madd x5, x0, x1, x0
        let c = run(&[0xeb010002, 0x9a9f17e3, 0xd3442c04, 0x9b010005], |c| {
            c.x[0] = 0x1234;
            c.x[1] = 0x1234;
        });
        assert_eq!(c.x[2], 0);
        assert_eq!(c.x[3], 1);
        assert_eq!(c.x[4], 0x23);
        assert_eq!(c.x[5], 0x1234 * 0x1234 + 0x1234);
    }

    #[test]
    fn loads_stores() {
        let mut buf = [0u64; 4];
        let p = buf.as_mut_ptr() as u64;
        // stp x0, x1, [x2] ; ldr w3, [x2, #8] ; ldrsb x4, [x2]
        let c = run(&[0xa9000440, 0xb9400843, 0x39800044], |c| {
            c.x[0] = 0xff;
            c.x[1] = 0xdead_beef_0000_0007;
            c.x[2] = p;
        });
        assert_eq!(buf[1], 0xdead_beef_0000_0007);
        assert_eq!(c.x[3], 7);
        assert_eq!(c.x[4], u64::MAX);
    }

    #[test]
    fn fp_and_simd() {
        // scvtf d0, x0 ; fmov d1, #2.0 ; fmul d2, d0, d1 ; fcvtzs x1, d2 ; movi v3.16b, #0x41 ; addv b4, v3.16b ; umov w2, v4.b[0]
        let c = run(&[0x9e620000, 0x1e601001, 0x1e610802, 0x9e780041, 0x4f02e423, 0x4e31b864, 0x0e013c82], |c| c.x[0] = 21);
        assert_eq!(c.x[1], 42);
        assert_eq!(c.x[2], (0x41u32 * 16) as u8 as u64);
    }

    #[test]
    fn fp_simd_convert() {
        // fmov d0, x0 ; fcvtzs d31, d0 ; fmov x1, d31 ; scvtf d2, d31 ; fneg v3.2d, v2.2d ; fmov x2, d3
        let c = run(&[0x9e670000, 0x5ee1b81f, 0x9e6603e1, 0x5e61dbe2, 0x6ee0f843, 0x9e660062], |c| c.x[0] = (-7.9f64).to_bits());
        assert_eq!(c.x[1] as i64, -7);
        assert_eq!(f64::from_bits(c.x[2]), 7.0);
    }

    #[test]
    fn neon_misc() {
        // fmov d0, x0 ; fmov d1, x1 ; fabd d3, d0, d1 ; fmov x2, d3 ; dup v4.8h, w3 ;
        // addhn v5.8b, v4.8h, v4.8h ; umov w4, v5.b[7] ; uaddlp v6.8h, v5.16b ; umov w5, v6.h[0]
        let code = [0x9e670000, 0x9e670021, 0x7ee1d403, 0x9e660062, 0x4e020c64, 0x0e244085, 0x0e0f3ca4, 0x6e2028a6, 0x0e023cc5];
        let c = run(&code, |c| {
            c.x[0] = 1.5f64.to_bits();
            c.x[1] = 4.0f64.to_bits();
            c.x[3] = 0x4080;
        });
        assert_eq!(f64::from_bits(c.x[2]), 2.5);
        assert_eq!(c.x[4], 0x81);
        assert_eq!(c.x[5], 0x102);
    }
}
