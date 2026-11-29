//! A small Linux-compatible kernel that runs aarch64 userlands with no host
//! kernel underneath: it is what unlinux runs on in the browser (compiled to
//! WebAssembly). Processes, fork/exec/wait, pipes, a tty with job control,
//! signals and an in-memory file system loaded from a rootfs tarball.

pub mod fs;
pub mod mmu;
mod syscalls;
pub mod tty;

use crate::cpu::Cpu;
use fs::{Fs, Ino, Kind};
use mmu::{page_up, Mm};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::rc::Rc;

const EXE_BASE: u64 = 0x10_0000_0000;
const INTERP_BASE: u64 = 0x20_0000_0000;
const MMAP_TOP: u64 = 0x7f00_0000_0000;
const STACK_TOP: u64 = 0x7fff_ff00_0000;
const STACK_SIZE: u64 = 8 << 20;
/// Our "vDSO": a sigreturn trampoline for libcs that don't pass SA_RESTORER.
const TRAMP: u64 = 0x7fff_fff0_0000;

pub const EINTR: i64 = 4;
pub const ENOEXEC: i64 = 8;

#[derive(Clone, Copy, Default)]
pub struct SigAct {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}
const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

#[derive(Default)]
pub struct Pipe {
    pub buf: VecDeque<u8>,
    pub readers: usize,
    pub writers: usize,
}

pub enum FKind {
    File { ino: Ino, off: u64 },
    Dir { ino: Ino, pos: usize },
    PipeR(Rc<RefCell<Pipe>>),
    PipeW(Rc<RefCell<Pipe>>),
    Dev(u32),
}

/// An open file description, shared by dup'd and inherited fds.
pub struct File {
    pub kind: FKind,
    pub flags: u64,
}
impl Drop for File {
    fn drop(&mut self) {
        match &self.kind {
            FKind::PipeR(p) => p.borrow_mut().readers -= 1,
            FKind::PipeW(p) => p.borrow_mut().writers -= 1,
            _ => {}
        }
    }
}
pub type FileRef = Rc<RefCell<File>>;

#[derive(Clone)]
pub struct Fd {
    pub file: FileRef,
    pub cloexec: bool,
}

pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub cpu: Cpu,
    pub mm: Mm,
    pub fds: Vec<Option<Fd>>,
    pub cwd: Ino,
    pub umask: u32,
    pub sig: [SigAct; 65],
    pub mask: u64,
    pub suspend_saved: Option<u64>,
    /// Some(wait status) once exited.
    pub zombie: Option<i32>,
    /// Wake-up time for sleeps and poll timeouts, in ms.
    pub deadline: Option<f64>,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Status {
    Busy,
    Idle,
    Halted(i32),
}

pub struct Kernel {
    pub fs: Fs,
    pub tty: tty::Tty,
    pub procs: BTreeMap<i32, Proc>,
    /// Pending signals per pid (bit sig-1); kept apart so the running process can be signalled.
    pub pending: HashMap<i32, u64>,
    pub next_pid: i32,
    pub halted: Option<i32>,
    pub rng: u64,
}

static mut K: Option<Kernel> = None;
pub fn k() -> &'static mut Kernel {
    unsafe { (*std::ptr::addr_of_mut!(K)).as_mut().expect("kernel not booted") }
}

fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    b[off..off + N].try_into().unwrap()
}

struct Image {
    entry: u64,
    base: u64,
    phdr: u64,
    phnum: u64,
    end: u64,
    interp: Option<Vec<u8>>,
}

fn load_elf(mm: &mut Mm, f: &[u8], base: u64) -> Result<Image, i64> {
    if f.len() < 64 || &f[..4] != b"\x7fELF" || f[4] != 2 || u16::from_le_bytes(rd(f, 18)) != 183 {
        return Err(ENOEXEC);
    }
    let base = if u16::from_le_bytes(rd(f, 16)) == 3 { base } else { 0 };
    let phoff = u64::from_le_bytes(rd(f, 32)) as usize;
    let phentsize = u16::from_le_bytes(rd(f, 54)) as usize;
    let phnum = u16::from_le_bytes(rd(f, 56)) as usize;
    let mut img = Image { entry: base + u64::from_le_bytes(rd(f, 24)), base, phdr: 0, phnum: phnum as u64, end: 0, interp: None };
    let mut lo = u64::MAX;
    for k in 0..phnum {
        let o = phoff + k * phentsize;
        if o + 56 > f.len() {
            return Err(ENOEXEC);
        }
        let w = |x: usize| u64::from_le_bytes(rd(f, o + x));
        let (typ, off, va, filesz, memsz) = (u32::from_le_bytes(rd(f, o)), w(8), w(16), w(32), w(40));
        let seg = f.get(off as usize..(off + filesz) as usize).ok_or(ENOEXEC)?;
        match typ {
            1 => {
                mm.map((base + va) & !4095, page_up(base + va + memsz) - ((base + va) & !4095));
                mm.write(base + va, seg);
                lo = lo.min(va & !4095);
                img.end = img.end.max(base + va + memsz);
            }
            3 => img.interp = Some(seg.split(|&c| c == 0).next().unwrap().to_vec()),
            6 => img.phdr = base + va,
            _ => {}
        }
    }
    if img.phdr == 0 {
        img.phdr = base + lo + phoff as u64;
    }
    Ok(img)
}

fn build_stack(mm: &mut Mm, argv: &[Vec<u8>], envp: &[Vec<u8>], img: &Image, interp_base: u64, rng: u64) -> u64 {
    mm.map(STACK_TOP - STACK_SIZE, STACK_SIZE);
    let mut sp = STACK_TOP;
    let mut push = |mm: &mut Mm, s: &[u8]| {
        sp -= s.len() as u64 + 1;
        mm.write(sp, s);
        mm.write(sp + s.len() as u64, &[0]);
        sp
    };
    let execfn = push(mm, &argv[0]);
    let plat = push(mm, b"aarch64");
    let argp: Vec<u64> = argv.iter().map(|s| push(mm, s)).collect();
    let envpp: Vec<u64> = envp.iter().map(|s| push(mm, s)).collect();
    sp = (sp & !15) - 16;
    let random = sp;
    mm.write(random, &[rng.to_le_bytes(), rng.rotate_left(17).to_le_bytes()].concat());
    let aux: [(u64, u64); 16] = [
        (3, img.phdr),
        (4, 56),
        (5, img.phnum),
        (6, 4096),
        (7, interp_base),
        (8, 0),
        (9, img.entry),
        (11, 0),
        (12, 0),
        (13, 0),
        (14, 0),
        (15, plat),
        (16, 0b11), // HWCAP: FP | ASIMD
        (17, 100),
        (25, random),
        (31, execfn),
    ];
    let mut v: Vec<u64> = vec![argp.len() as u64];
    v.extend(&argp);
    v.push(0);
    v.extend(&envpp);
    v.push(0);
    for (k, val) in aux {
        v.extend([k, val]);
    }
    v.extend([0, 0]);
    sp = (sp - 8 * v.len() as u64) & !15;
    let bytes: Vec<u8> = v.iter().flat_map(|w| w.to_le_bytes()).collect();
    mm.write(sp, &bytes);
    sp
}

impl Kernel {
    pub fn file_data(&self, ino: Ino) -> Option<&Vec<u8>> {
        match &self.fs.nodes[ino].kind {
            Kind::File(d) => Some(d),
            _ => None,
        }
    }

    pub fn random(&mut self) -> u64 {
        // xorshift64*
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Replaces the process image. On error the old image is untouched.
    pub fn exec(&mut self, p: &mut Proc, path: Vec<u8>, argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>) -> Result<(), i64> {
        let (mut path, mut argv) = (path, argv);
        let mut data = Vec::new();
        for depth in 0..5 {
            if depth == 4 {
                return Err(fs::ELOOP);
            }
            let ino = self.fs.resolve(p.cwd, &path, true)?;
            if self.fs.nodes[ino].mode & 0o111 == 0 || self.fs.is_dir(ino) {
                return Err(13); // EACCES
            }
            data = self.file_data(ino).ok_or(13i64)?.clone();
            if !data.starts_with(b"#!") {
                break;
            }
            let line = data[2..].split(|&c| c == b'\n').next().unwrap_or(&[]);
            let line = String::from_utf8_lossy(line).trim().to_string();
            let mut parts = line.splitn(2, [' ', '\t']);
            let interp = parts.next().unwrap_or("").as_bytes().to_vec();
            let mut na = vec![interp.clone()];
            if let Some(a) = parts.next() {
                na.push(a.trim().as_bytes().to_vec());
            }
            na.push(path);
            na.extend(argv.into_iter().skip(1));
            argv = na;
            path = interp;
        }
        let mut mm = Mm::default();
        let img = load_elf(&mut mm, &data, EXE_BASE)?;
        let (entry, interp_base) = match &img.interp {
            Some(ip) => {
                let ino = self.fs.resolve(fs::ROOT, ip, true)?;
                let d = self.file_data(ino).ok_or(ENOEXEC)?.clone();
                let i = load_elf(&mut mm, &d, INTERP_BASE)?;
                (i.entry, i.base)
            }
            None => (img.entry, 0),
        };
        if argv.is_empty() {
            argv.push(path.clone());
        }
        let rng = self.random();
        let sp = build_stack(&mut mm, &argv, &envp, &img, interp_base, rng);
        mm.write(TRAMP, &[0xd280_1168u32.to_le_bytes(), 0xd400_0001u32.to_le_bytes()].concat()); // mov x8,#139; svc #0
        mm.brk_start = img.end;
        mm.brk = img.end;
        mm.mmap_next = MMAP_TOP;
        p.mm = mm;
        mmu::set_current(&mut p.mm);
        p.cpu = Cpu::default();
        p.cpu.x[31] = sp;
        p.cpu.pc = entry;
        for fd in p.fds.iter_mut() {
            if fd.as_ref().is_some_and(|f| f.cloexec) {
                *fd = None;
            }
        }
        for a in p.sig.iter_mut() {
            if a.handler > 1 {
                *a = SigAct::default();
            }
        }
        Ok(())
    }

    pub fn signal(&mut self, pid: i32, sig: u32) {
        if (1..=64).contains(&sig) {
            *self.pending.entry(pid).or_default() |= 1 << (sig - 1);
        }
    }

    /// Signals a process group; `cur` is the running process (not in `procs`).
    pub fn signal_group(&mut self, pgid: i32, sig: u32, cur: Option<&Proc>) {
        let mut pids: Vec<i32> = self.procs.values().filter(|p| p.pgid == pgid && p.zombie.is_none()).map(|p| p.pid).collect();
        if let Some(c) = cur.filter(|c| c.pgid == pgid) {
            pids.push(c.pid);
        }
        for pid in pids {
            self.signal(pid, sig);
        }
    }

    fn deliverable(&self, p: &Proc) -> u64 {
        self.pending.get(&p.pid).copied().unwrap_or(0) & (!p.mask | 1 << 8)
    }

    /// For a syscall about to block: Some(EINTR) if a signal should interrupt it.
    /// Signals whose handlers have SA_RESTART leave the call to be restarted.
    pub fn interrupted(&self, p: &Proc) -> Option<i64> {
        let d = self.deliverable(p);
        if d == 0 {
            return None;
        }
        let restart = (1..65).filter(|s| d & (1 << (s - 1)) != 0).all(|s| p.sig[s].handler > 1 && p.sig[s].flags & SA_RESTART != 0);
        if restart { None } else { Some(-EINTR) }
    }

    pub fn exit(&mut self, p: &mut Proc, wstatus: i32) {
        p.zombie = Some(wstatus);
    }

    /// Runs default actions or enters handlers for pending signals.
    fn deliver(&mut self, p: &mut Proc) {
        let d = self.deliverable(p);
        if d == 0 {
            return;
        }
        *self.pending.get_mut(&p.pid).unwrap() &= !d;
        for sig in 1..65usize {
            if d & (1 << (sig - 1)) == 0 || p.zombie.is_some() {
                continue;
            }
            let a = p.sig[sig];
            if sig == 9 || a.handler == 0 {
                // 17 CHLD, 18 CONT, 23 URG, 28 WINCH ignore; 19-22 would stop (no job stop
                // here); init only dies of signals it handles, as on Linux
                if !matches!(sig, 17..=23 | 28) && p.pid != 1 {
                    self.exit(p, sig as i32);
                }
                continue;
            }
            if a.handler == 1 {
                continue;
            }
            let cpu = &mut p.cpu;
            const WORDS: usize = 37 + 64;
            let frame = (WORDS as u64 * 8 + 128 + 15) & !15;
            let sp = (cpu.x[31] - frame) & !15;
            let mut w = [0u64; WORDS];
            w[..32].copy_from_slice(&cpu.x);
            w[32] = cpu.pc;
            w[33] = cpu.nzcv() as u64;
            w[34] = p.suspend_saved.take().unwrap_or(p.mask);
            w[35] = cpu.fpcr;
            w[36] = cpu.fpsr;
            for (k, v) in cpu.vr.iter().enumerate() {
                w[37 + 2 * k] = *v as u64;
                w[38 + 2 * k] = (*v >> 64) as u64;
            }
            let bytes: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
            mmu::copy_out(sp, &bytes);
            let info = sp + WORDS as u64 * 8;
            mmu::copy_out(info, &[(sig as u32).to_le_bytes(), [0; 4], [0; 4], [0; 4]].concat());
            p.mask |= a.mask;
            if a.flags & SA_NODEFER == 0 {
                p.mask |= 1 << (sig - 1);
            }
            cpu.x[0] = sig as u64;
            if a.flags & SA_SIGINFO != 0 {
                cpu.x[1] = info;
                cpu.x[2] = 0;
            }
            cpu.x[30] = if a.flags & SA_RESTORER != 0 { a.restorer } else { TRAMP };
            cpu.x[31] = sp;
            cpu.pc = a.handler;
            if a.flags & SA_RESETHAND != 0 {
                p.sig[sig] = SigAct::default();
            }
        }
    }

    pub fn sigreturn(p: &mut Proc) {
        let cpu = &mut p.cpu;
        let b = mmu::copy_in(cpu.x[31], (37 + 64) * 8);
        let w: Vec<u64> = b.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        cpu.x.copy_from_slice(&w[..32]);
        cpu.pc = w[32];
        cpu.set_nzcv(w[33] as u32);
        p.mask = w[34] & !(1 << 8 | 1 << 18);
        cpu.fpcr = w[35];
        cpu.fpsr = w[36];
        for k in 0..32 {
            cpu.vr[k] = w[37 + 2 * k] as u128 | (w[38 + 2 * k] as u128) << 64;
        }
    }

    /// After a process exits: release its resources and tell its parent.
    fn reap_resources(&mut self, p: &mut Proc) {
        p.fds.clear();
        p.mm = Mm::default();
        self.pending.remove(&p.pid);
        for c in self.procs.values_mut() {
            if c.ppid == p.pid {
                c.ppid = 1;
            }
        }
        if p.pid == 1 {
            let ws = p.zombie.unwrap_or(0);
            self.halted = Some(if ws & 0x10000 != 0 { ws & 0xff } else { 128 + ws });
        } else {
            let parent_ignores = self.procs.get(&p.ppid).is_some_and(|pp| pp.sig[17].handler == 1);
            self.signal(p.ppid, 17);
            if parent_ignores {
                return; // auto-reaped: dropped instead of kept as a zombie
            }
        }
        p.cpu = Cpu::default();
    }

    /// Runs processes round-robin for roughly `budget` instructions.
    pub fn run(&mut self, budget: u64) -> Status {
        if let Some(c) = self.halted {
            return Status::Halted(c);
        }
        let mut spent = 0u64;
        let mut progress = false;
        while spent < budget {
            let mut ran_any = false;
            let pids: Vec<i32> = self.procs.iter().filter(|(_, p)| p.zombie.is_none()).map(|(&k, _)| k).collect();
            for pid in pids {
                let mut p = self.procs.remove(&pid).unwrap();
                mmu::set_current(&mut p.mm);
                let mut blocked = false;
                self.deliver(&mut p);
                let mut n = 0u64;
                while n < 200_000 && p.zombie.is_none() {
                    n += 1;
                    match p.cpu.step() {
                        Ok(false) => {}
                        Ok(true) => {
                            if syscalls::syscall(self, &mut p) {
                                p.cpu.pc -= 4; // blocked: re-run the svc when retried
                                blocked = true;
                            }
                            self.deliver(&mut p);
                            if blocked {
                                break;
                            }
                        }
                        Err(e) => {
                            self.tty.write(format!("unlinux: pid {}: {e}\n", p.pid).as_bytes());
                            self.exit(&mut p, 4); // SIGILL
                        }
                    }
                    if let Some(a) = mmu::take_fault() {
                        if std::env::var_os("UNLINUX_DEBUG").is_some() {
                            self.tty.write(format!("unlinux: pid {} segfault at {a:#x} pc {:#x}\n", p.pid, p.cpu.pc).as_bytes());
                        }
                        self.exit(&mut p, 11);
                    }
                }
                spent += n;
                if !blocked || n > 1 {
                    ran_any = true;
                }
                let gone = p.zombie.is_some() && {
                    self.reap_resources(&mut p);
                    self.procs.get(&p.ppid).is_some_and(|pp| pp.sig[17].handler == 1) && p.pid != 1
                };
                if !gone {
                    self.procs.insert(pid, p);
                }
                if let Some(c) = self.halted {
                    return Status::Halted(c);
                }
            }
            progress |= ran_any;
            if !ran_any {
                break;
            }
        }
        if progress { Status::Busy } else { Status::Idle }
    }

    /// The earliest sleep/poll deadline, for the host's idle timer.
    pub fn next_deadline(&self) -> Option<f64> {
        self.procs.values().filter_map(|p| p.deadline).reduce(f64::min)
    }
}

// ---- host API (Rust and wasm) ----

/// Boots: loads the rootfs tarball and starts `/bin/sh -l` as pid 1 on the console.
pub fn boot(tar: &[u8], cols: u16, rows: u16) -> Result<(), String> {
    let mut fs = Fs::new();
    fs.load_tar(tar);
    fs.add_devices();
    // Alpine's /etc/profile sets PS1 unconditionally; profile.d runs after it.
    if let Ok(d) = fs.resolve(fs::ROOT, b"/etc/profile.d", true) {
        let prompt = b"PS1='\\[\\e[2m\\]\\w\\[\\e[0m\\] \\[\\e[35m\\]\xe2\x87\x92\\[\\e[0m\\] '\n";
        fs.add(d, b"zz-unlinux-prompt.sh", Kind::File(prompt.to_vec()), fs::S_IFREG | 0o644, 0);
    }
    let seed = mmu::now_ms().to_bits() | 1;
    let mut kern = Kernel { fs, tty: tty::Tty::new(cols, rows), procs: BTreeMap::new(), pending: HashMap::new(), next_pid: 2, halted: None, rng: seed };
    let console = Rc::new(RefCell::new(File { kind: FKind::Dev(3), flags: 2 }));
    let fd = || Some(Fd { file: console.clone(), cloexec: false });
    let mut p = Proc {
        pid: 1, ppid: 0, pgid: 1, sid: 1,
        cpu: Cpu::default(), mm: Mm::default(),
        fds: vec![fd(), fd(), fd()],
        cwd: fs::ROOT, umask: 0o022,
        sig: [SigAct::default(); 65], mask: 0, suspend_saved: None,
        zombie: None, deadline: None,
    };
    if let Ok(root) = kern.fs.resolve(fs::ROOT, b"/root", true) {
        p.cwd = root;
    }
    let env: Vec<Vec<u8>> = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "TERM=xterm-256color", "USER=root", "SHELL=/bin/sh", "PS1=\\u@unlinux:\\w\\$ "]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    kern.exec(&mut p, b"/bin/sh".to_vec(), vec![b"-sh".to_vec()], env).map_err(|e| format!("cannot start /bin/sh: errno {e}"))?;
    kern.procs.insert(1, p);
    unsafe { *std::ptr::addr_of_mut!(K) = Some(kern) };
    Ok(())
}

pub fn input(bytes: &[u8]) {
    let kern = k();
    for sig in kern.tty.input(bytes) {
        let fg = kern.tty.fg;
        kern.signal_group(fg, sig, None);
    }
}

pub fn resize(cols: u16, rows: u16) {
    let kern = k();
    kern.tty.cols = cols;
    kern.tty.rows = rows;
    let fg = kern.tty.fg;
    kern.signal_group(fg, 28, None); // SIGWINCH
}

pub fn take_output() -> Vec<u8> {
    std::mem::take(&mut k().tty.out)
}

#[cfg(target_arch = "wasm32")]
mod exports {
    static mut OUT: Vec<u8> = Vec::new();

    #[unsafe(no_mangle)]
    pub extern "C" fn un_alloc(len: usize) -> *mut u8 {
        let mut v = vec![0u8; len];
        let p = v.as_mut_ptr();
        std::mem::forget(v);
        p
    }
    /// Takes ownership of an un_alloc'd tarball. Returns 0 on success.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_boot(ptr: *mut u8, len: usize, cols: u32, rows: u32) -> i32 {
        let tar = unsafe { Vec::from_raw_parts(ptr, len, len) };
        match super::boot(&tar, cols as u16, rows as u16) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_input(ptr: *mut u8, len: usize) {
        let v = unsafe { Vec::from_raw_parts(ptr, len, len) };
        super::input(&v);
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_resize(cols: u32, rows: u32) {
        super::resize(cols as u16, rows as u16);
    }
    /// 0 busy, 1 idle, 2+code halted.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_run(budget: u32) -> i32 {
        match super::k().run(budget as u64) {
            super::Status::Busy => 0,
            super::Status::Idle => 1,
            super::Status::Halted(c) => 2 + c,
        }
    }
    /// Milliseconds until the next timer, or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_next_timer() -> f64 {
        super::k().next_deadline().map(|d| (d - super::mmu::now_ms()).max(0.0)).unwrap_or(-1.0)
    }
    /// Moves pending console output into a buffer; returns its length (see un_out_ptr).
    #[unsafe(no_mangle)]
    pub extern "C" fn un_take_output() -> usize {
        unsafe {
            *std::ptr::addr_of_mut!(OUT) = super::take_output();
            (*std::ptr::addr_of!(OUT)).len()
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_out_ptr() -> *const u8 {
        unsafe { (*std::ptr::addr_of!(OUT)).as_ptr() }
    }
}
