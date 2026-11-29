//! Software MMU for the browser kernel: each process owns a sparse page table of
//! 4 KiB pages, and loads/stores go through a small direct-mapped TLB. Accesses
//! to unmapped pages set `FAULT`, which the scheduler turns into SIGSEGV.

use std::collections::{BTreeMap, HashMap};

pub const PAGE: u64 = 4096;
pub type Page = Box<[u8; PAGE as usize]>;

pub fn page_up(x: u64) -> u64 {
    (x + PAGE - 1) & !(PAGE - 1)
}

#[derive(Clone, Default)]
pub struct Mm {
    pages: HashMap<u64, Page>,
    /// Anonymous regions (start -> end) whose pages appear, zeroed, on first touch.
    vmas: BTreeMap<u64, u64>,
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
    /// Reserves [a, a+len) for demand paging: nothing is allocated until touched.
    pub fn reserve(&mut self, a: u64, len: u64) {
        self.vmas.insert(a, a + page_up(len));
    }
    fn in_vma(&self, a: u64) -> bool {
        self.vmas.range(..=a).next_back().is_some_and(|(_, e)| a < *e)
    }
    /// Drops the pages of [a, a+len) but keeps the region: it reads back as zeros.
    pub fn discard(&mut self, a: u64, len: u64) {
        let mut v = a / PAGE;
        while v * PAGE < a + len {
            self.pages.remove(&v);
            v += 1;
        }
        flush();
    }
    pub fn unmap(&mut self, a: u64, len: u64) {
        let (lo, hi) = (a & !(PAGE - 1), page_up(a + len));
        if hi - lo < (self.pages.len() as u64) * PAGE {
            self.discard(lo, hi - lo);
        } else {
            self.pages.retain(|v, _| v * PAGE < lo || v * PAGE >= hi);
            flush();
        }
        // carve [lo, hi) out of the regions
        let hit: Vec<(u64, u64)> = self.vmas.range(..hi).filter(|(_, e)| **e > lo).map(|(&s, &e)| (s, e)).collect();
        for (s, e) in hit {
            self.vmas.remove(&s);
            if s < lo {
                self.vmas.insert(s, lo);
            }
            if e > hi {
                self.vmas.insert(hi, e);
            }
        }
    }
    pub fn pages_len(&self) -> usize {
        self.pages.len()
    }
    pub fn mapped(&self, a: u64, len: u64) -> bool {
        (a / PAGE..page_up(a + len) / PAGE).all(|v| self.pages.contains_key(&v) || self.in_vma(v * PAGE))
    }
    /// Whether no page or region overlaps [a, a+len).
    pub fn is_free(&self, a: u64, len: u64) -> bool {
        let hi = a + page_up(len);
        !self.vmas.range(..hi).any(|(_, e)| *e > a) && !(a / PAGE..hi / PAGE).any(|v| self.pages.contains_key(&v))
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
        let moved: Vec<(u64, Page)> = (0..page_up(len) / PAGE).filter_map(|k| self.pages.remove(&(old / PAGE + k)).map(|p| (k, p))).collect();
        self.unmap(old, len);
        self.reserve(new, len);
        for (k, p) in moved {
            self.pages.insert(new / PAGE + k, p);
        }
        flush();
    }
    /// Picks a free region for mmap, growing down from `mmap_next`.
    pub fn find_free(&mut self, len: u64) -> u64 {
        loop {
            self.mmap_next -= page_up(len);
            let a = self.mmap_next;
            if self.is_free(a, len) {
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
        let mm = &mut *CUR;
        if !mm.pages.contains_key(&vpn) && mm.in_vma(vpn * PAGE) {
            mm.pages.insert(vpn, Box::new([0; PAGE as usize])); // demand paging
        }
        match mm.pages.get_mut(&vpn) {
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

/// A handle threads share (address space, fd table, signal handlers). The
/// kernel is single-threaded, so only the running thread ever touches it.
pub struct Shared<T>(std::rc::Rc<std::cell::UnsafeCell<T>>);
impl<T> Shared<T> {
    pub fn new(v: T) -> Self {
        Shared(std::rc::Rc::new(std::cell::UnsafeCell::new(v)))
    }
    /// Identity, for keys like futex addresses.
    pub fn id(&self) -> usize {
        std::rc::Rc::as_ptr(&self.0) as usize
    }
}
impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(self.0.clone())
    }
}
impl<T> std::ops::Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.0.get() }
    }
}
impl<T> std::ops::DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lazy_regions() {
        let mut mm = Mm::default();
        mm.reserve(0x10000, 0x4000);
        assert!(mm.mapped(0x11000, 8) && !mm.is_free(0x12000, 0x1000) && mm.is_free(0x14000, 0x1000));
        set_current(&mut mm);
        st(0x11008, 42u64);
        assert_eq!(ld::<u64>(0x11008), 42);
        assert_eq!(mm.pages_len(), 1);
        mm.unmap(0x11000, 0x1000);
        assert!(mm.is_free(0x11000, 0x1000) && mm.mapped(0x10000, 1) && mm.mapped(0x12000, 1));
        set_current(&mut mm);
        let _ = ld::<u64>(0x11008);
        assert!(take_fault().is_some());
    }
}
