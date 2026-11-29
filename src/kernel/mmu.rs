//! Software MMU for the browser kernel: each process owns a sparse page table of
//! 4 KiB pages, and loads/stores go through a small direct-mapped TLB. Accesses
//! to unmapped pages set `FAULT`, which the scheduler turns into SIGSEGV.

use std::collections::HashMap;

pub const PAGE: u64 = 4096;
pub type Page = Box<[u8; PAGE as usize]>;

pub fn page_up(x: u64) -> u64 {
    (x + PAGE - 1) & !(PAGE - 1)
}

#[derive(Clone, Default)]
pub struct Mm {
    pages: HashMap<u64, Page>,
    pub brk_start: u64,
    pub brk: u64,
    pub mmap_next: u64,
}

impl Mm {
    /// Maps zeroed pages over [a, a+len), keeping pages already there.
    pub fn map(&mut self, a: u64, len: u64) {
        let mut v = a / PAGE;
        while v * PAGE < a + len {
            self.pages.entry(v).or_insert_with(|| Box::new([0; PAGE as usize]));
            v += 1;
        }
    }
    pub fn unmap(&mut self, a: u64, len: u64) {
        let mut v = a / PAGE;
        while v * PAGE < a + len {
            self.pages.remove(&v);
            v += 1;
        }
        flush();
    }
    pub fn pages_len(&self) -> usize {
        self.pages.len()
    }
    pub fn mapped(&self, a: u64, len: u64) -> bool {
        (a / PAGE..page_up(a + len) / PAGE).all(|v| self.pages.contains_key(&v))
    }
    /// Writes into this (not necessarily current) address space, mapping as needed.
    pub fn write(&mut self, a: u64, data: &[u8]) {
        self.map(a, data.len() as u64);
        let mut done = 0;
        while done < data.len() {
            let x = a + done as u64;
            let off = (x % PAGE) as usize;
            let n = (PAGE as usize - off).min(data.len() - done);
            self.pages.get_mut(&(x / PAGE)).unwrap()[off..off + n].copy_from_slice(&data[done..done + n]);
            done += n;
        }
    }
    /// Moves pages [old, old+len) to `new` (mremap).
    pub fn relocate(&mut self, old: u64, new: u64, len: u64) {
        for k in 0..page_up(len) / PAGE {
            if let Some(p) = self.pages.remove(&(old / PAGE + k)) {
                self.pages.insert(new / PAGE + k, p);
            }
        }
        flush();
    }
    /// Picks a free region for mmap, growing down from `mmap_next`.
    pub fn find_free(&mut self, len: u64) -> u64 {
        loop {
            self.mmap_next -= page_up(len);
            let a = self.mmap_next;
            if !(a / PAGE..(a + len) / PAGE).any(|v| self.pages.contains_key(&v)) {
                return a;
            }
        }
    }
}

// Single-threaded (wasm): the address space of the process being run.
static mut CUR: *mut Mm = std::ptr::null_mut();
const TLB_N: usize = 256;
static mut TLB: [(u64, usize); TLB_N] = [(u64::MAX, 0); TLB_N];
pub static mut FAULT: Option<u64> = None;

pub fn set_current(mm: &mut Mm) {
    unsafe { CUR = mm };
    flush();
}
pub fn flush() {
    unsafe { *std::ptr::addr_of_mut!(TLB) = [(u64::MAX, 0); TLB_N] };
}
pub fn take_fault() -> Option<u64> {
    unsafe { (*std::ptr::addr_of_mut!(FAULT)).take() }
}

#[inline]
fn page_ptr(vpn: u64) -> *mut u8 {
    unsafe {
        let tlb = &mut *std::ptr::addr_of_mut!(TLB);
        let e = &mut tlb[vpn as usize % TLB_N];
        if e.0 == vpn {
            return e.1 as *mut u8;
        }
        match (*CUR).pages.get_mut(&vpn) {
            Some(p) => {
                *e = (vpn, p.as_mut_ptr() as usize);
                p.as_mut_ptr()
            }
            None => {
                *std::ptr::addr_of_mut!(FAULT) = Some(vpn * PAGE);
                std::ptr::null_mut()
            }
        }
    }
}

#[inline]
pub fn ld<T: Copy>(a: u64) -> T {
    let n = size_of::<T>();
    let off = (a % PAGE) as usize;
    if off + n <= PAGE as usize {
        let p = page_ptr(a / PAGE);
        if p.is_null() {
            return unsafe { std::mem::zeroed() };
        }
        unsafe { (p.add(off) as *const T).read_unaligned() }
    } else {
        let mut buf = [0u8; 16];
        for (k, b) in buf[..n].iter_mut().enumerate() {
            *b = ld::<u8>(a + k as u64);
        }
        unsafe { (buf.as_ptr() as *const T).read_unaligned() }
    }
}

#[inline]
pub fn st<T>(a: u64, v: T) {
    let n = size_of::<T>();
    let off = (a % PAGE) as usize;
    if off + n <= PAGE as usize {
        let p = page_ptr(a / PAGE);
        if !p.is_null() {
            unsafe { (p.add(off) as *mut T).write_unaligned(v) }
        }
    } else {
        let mut buf = [0u8; 16];
        unsafe { (buf.as_mut_ptr() as *mut T).write_unaligned(v) };
        for (k, b) in buf[..n].iter().enumerate() {
            st(a + k as u64, *b);
        }
    }
}

pub fn zero(a: u64, len: usize) {
    copy(a, len, |p, _, n| unsafe { std::ptr::write_bytes(p, 0, n) });
}

/// Single-threaded guests: a plain compare-and-swap is atomic.
pub fn cas(a: u64, size: u32, old: u64, new: u64) -> u64 {
    let cur = match size {
        0 => ld::<u8>(a) as u64,
        1 => ld::<u16>(a) as u64,
        2 => ld::<u32>(a) as u64,
        _ => ld::<u64>(a),
    };
    if cur == old {
        match size {
            0 => st(a, new as u8),
            1 => st(a, new as u16),
            2 => st(a, new as u32),
            _ => st(a, new),
        }
    }
    cur
}

/// Copies between guest memory and `buf`, a page at a time. Stops at a fault.
fn copy(a: u64, len: usize, mut f: impl FnMut(*mut u8, usize, usize)) {
    let mut done = 0;
    while done < len {
        let x = a + done as u64;
        let off = (x % PAGE) as usize;
        let n = (PAGE as usize - off).min(len - done);
        let p = page_ptr(x / PAGE);
        if p.is_null() {
            return;
        }
        f(unsafe { p.add(off) }, done, n);
        done += n;
    }
}
pub fn copy_in(a: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    copy(a, len, |p, at, n| unsafe { std::ptr::copy_nonoverlapping(p, v.as_mut_ptr().add(at), n) });
    v
}
pub fn copy_out(a: u64, data: &[u8]) {
    copy(a, data.len(), |p, at, n| unsafe { std::ptr::copy_nonoverlapping(data.as_ptr().add(at), p, n) });
}
pub fn read_cstr(a: u64) -> Vec<u8> {
    let mut v = Vec::new();
    for k in 0..4096 {
        let b = ld::<u8>(a + k);
        if b == 0 {
            break;
        }
        v.push(b);
    }
    v
}

#[cfg(target_arch = "wasm32")]
mod host {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        pub fn now_ms() -> f64;
    }
}

/// Wall-clock milliseconds since the epoch.
#[cfg(target_arch = "wasm32")]
pub fn now_ms() -> f64 {
    unsafe { host::now_ms() }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn now_ms() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64() * 1000.0
}
pub fn now_ns() -> u64 {
    (now_ms() * 1e6) as u64
}
