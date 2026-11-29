//! Native guest memory: identity-mapped, so a guest address is a host pointer.
//! That keeps loads/stores and syscall pointer arguments free.

#[inline]
pub fn ld<T: Copy>(a: u64) -> T {
    unsafe { (a as *const T).read_unaligned() }
}
#[inline]
pub fn st<T>(a: u64, v: T) {
    unsafe { (a as *mut T).write_unaligned(v) }
}
pub fn zero(a: u64, len: usize) {
    unsafe { std::ptr::write_bytes(a as *mut u8, 0, len) }
}

pub fn now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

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
