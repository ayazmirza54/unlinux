//! unlinux as a library: the aarch64 CPU plus a simulated Linux kernel, so the
//! whole system runs where there is no host kernel (WebAssembly in a browser).
//! The native emulator (src/main.rs) shares the CPU but uses the host kernel.

mod cpu;
pub mod kernel;
mod simd;

/// The CPU reaches guest memory through `crate::mem`: here, the kernel's MMU.
use kernel::mmu as mem;
