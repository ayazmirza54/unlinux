//! CPU tests: run on native, identity-mapped memory.
use crate::cpu::*;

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

#[test]
fn fixed_point_simd() {
    // fmov d30, x0 ; ucvtf d31, d30, #20 ; fmov x1, d31 ; fcvtzu d29, d31, #4 ; fmov x2, d29
    let c = run(&[0x9e67001e, 0x7f6ce7df, 0x9e6603e1, 0x7f7cfffd, 0x9e6603a2], |c| c.x[0] = 3 << 20);
    assert_eq!(f64::from_bits(c.x[1]), 3.0);
    assert_eq!(c.x[2], 48);
}
