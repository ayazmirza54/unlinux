//! A small Linux-compatible kernel that runs aarch64 userlands with no host
//! kernel underneath: it is what unlinux runs on in the browser (compiled to
//! WebAssembly). Processes, fork/exec/wait, pipes, a tty with job control,
//! signals and an in-memory file system loaded from a rootfs tarball.

pub mod fs;
pub mod mmu;
pub mod net;
mod syscalls;
pub mod tty;

use crate::cpu::Cpu;
use fs::{Fs, Ino, Kind};
use mmu::{page_up, Mm, Shared};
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

/// A tab has no raw sockets, so HTTP goes out through the page's fetch(): the
/// program writes a request, its first read hands it to the host and blocks
/// until the host answers (see curl.sh for the format).
#[derive(Default)]
pub struct Fetch {
    pub req: Vec<u8>,
    pub sent: bool,
    pub resp: Option<Vec<u8>>,
    pub pos: usize,
}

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
    /// One end of a socketpair: reads the first pipe, writes the second.
    Pair(Rc<RefCell<Pipe>>, Rc<RefCell<Pipe>>),
    Dev(u32),
    /// Terminal n: one per tab in the page (0 is the console).
    Tty(usize),
    EventFd(Rc<RefCell<u64>>),
    /// /dev/fetch: one HTTP request, performed by the page with fetch().
    Fetch(Rc<RefCell<Fetch>>),
    /// An AF_INET socket: TCP carried by the page over Wisp, UDP only for DNS.
    Sock(Rc<RefCell<net::Sock>>),
    /// epoll: fd -> (events, data).
    Epoll(Rc<RefCell<BTreeMap<i32, (u32, u64)>>>),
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
            FKind::Pair(r, w) => {
                r.borrow_mut().readers -= 1;
                w.borrow_mut().writers -= 1;
            }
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

/// A thread. Threads of one process share `mm`, `fds` and `sig`; `tgid` is the
/// process id (the first thread's pid).
pub struct Proc {
    pub pid: i32,
    pub tgid: i32,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub cpu: Cpu,
    pub mm: Shared<Mm>,
    pub fds: Shared<Vec<Option<Fd>>>,
    pub cwd: Ino,
    pub umask: u32,
    pub sig: Shared<[SigAct; 65]>,
    pub mask: u64,
    pub suspend_saved: Option<u64>,
    /// Some(wait status) once exited.
    pub zombie: Option<i32>,
    /// Wake-up time for sleeps and poll timeouts, in ms.
    pub deadline: Option<f64>,
    /// Controlling terminal.
    pub tty: Option<usize>,
    /// Waiting in a syscall (input, a child, a timer), for process listings.
    pub blocked: bool,
    /// argv of the current image, for process listings.
    pub cmdline: Vec<u8>,
    /// Path of the current image (/proc/self/exe).
    pub exe: Vec<u8>,
    /// CLONE_CHILD_CLEARTID: zeroed and futex-woken when the thread exits.
    pub clear_tid: u64,
    /// Waiting in FUTEX_WAIT on (address space, address); `woken` once a FUTEX_WAKE picked it.
    pub futex: Option<(usize, u64)>,
    pub woken: bool,
}

impl Proc {
    pub fn new(pid: i32, tty: Option<usize>, cwd: Ino) -> Proc {
        Proc {
            pid, tgid: pid, ppid: 0, pgid: pid, sid: pid,
            cpu: Cpu::default(), mm: Shared::new(Mm::default()), fds: Shared::new(Vec::new()),
            cwd, umask: 0o022, sig: Shared::new([SigAct::default(); 65]), mask: 0, suspend_saved: None,
            zombie: None, deadline: None, tty, blocked: false, cmdline: Vec::new(), exe: Vec::new(),
            clear_tid: 0, futex: None, woken: false,
        }
    }
}

/// A POSIX timer (timer_create): sends `sig` to thread `tid` at `at`, then every `interval` ms.
pub struct Timer {
    pub id: i32,
    pub tid: i32,
    pub sig: u32,
    pub at: Option<f64>,
    pub interval: f64,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Status {
    Busy,
    Idle,
    Halted(i32),
}

pub struct Kernel {
    pub fs: Fs,
    pub ttys: Vec<tty::Tty>,
    pub procs: BTreeMap<i32, Proc>,
    /// Pending signals per pid (bit sig-1); kept apart so the running process can be signalled.
    pub pending: HashMap<i32, u64>,
    pub next_pid: i32,
    pub halted: Option<i32>,
    pub rng: u64,
    pub timers: Vec<Timer>,
    pub next_timer: i32,
    /// Requests waiting for the host, and those it is performing.
    pub fetch_queue: Vec<u32>,
    pub fetches: BTreeMap<u32, Rc<RefCell<Fetch>>>,
    pub next_fetch: u32,
    pub net: net::Net,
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
        // the new image is single-threaded: other threads of the process end here
        let others: Vec<i32> = self.procs.values().filter(|t| t.tgid == p.tgid && t.pid != p.pid).map(|t| t.pid).collect();
        for t in others {
            self.procs.remove(&t);
        }
        p.cmdline = argv.join(&b' ');
        p.exe = path;
        p.mm = Shared::new(mm);
        p.fds = Shared::new((*p.fds).clone());
        p.sig = Shared::new(*p.sig);
        p.clear_tid = 0;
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
        let mut pids: Vec<i32> = self.procs.values().filter(|p| p.pgid == pgid && p.pid == p.tgid && p.zombie.is_none()).map(|p| p.pid).collect();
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

    /// Ends the whole process `p` belongs to; the first thread keeps the status.
    pub fn exit(&mut self, p: &mut Proc, wstatus: i32) {
        let others: Vec<i32> = self.procs.values().filter(|t| t.tgid == p.tgid && t.pid != p.pid).map(|t| t.pid).collect();
        for t in others {
            let mut q = self.procs.remove(&t).unwrap();
            if q.pid == q.tgid {
                q.zombie = Some(wstatus);
                self.retire(q);
            }
        }
        p.zombie = Some(wstatus);
    }

    /// Ends one thread: CLONE_CHILD_CLEARTID, then gone. The last thread ends the process.
    pub fn exit_thread(&mut self, p: &mut Proc, wstatus: i32) {
        if p.clear_tid != 0 {
            mmu::st(p.clear_tid, 0u32);
            self.futex_wake(p.mm.id(), p.clear_tid, 1);
        }
        let alone = !self.procs.values().any(|t| t.tgid == p.tgid && t.zombie.is_none());
        if alone || p.pid == p.tgid {
            // shortcut: the first thread exiting ends the process even if others run
            self.exit(p, wstatus);
        } else {
            p.zombie = Some(wstatus);
        }
    }

    pub fn futex_wake(&mut self, mm: usize, addr: u64, n: usize) -> usize {
        let mut woke = 0;
        for t in self.procs.values_mut() {
            if woke >= n {
                break;
            }
            if t.futex == Some((mm, addr)) && !t.woken {
                t.woken = true;
                woke += 1;
            }
        }
        woke
    }

    /// Sends due POSIX timer signals.
    fn fire_timers(&mut self) {
        let now = mmu::now_ms();
        let mut due = Vec::new();
        for t in self.timers.iter_mut() {
            if let Some(at) = t.at.filter(|&at| now >= at) {
                due.push((t.tid, t.sig));
                t.at = if t.interval > 0.0 { Some(at.max(now - t.interval) + t.interval) } else { None };
            }
        }
        for (tid, sig) in due {
            self.signal(tid, sig);
        }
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
        p.fds = Shared::new(Vec::new());
        p.mm = Shared::new(Mm::default());
        self.timers.retain(|t| t.tid != p.pid);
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

    /// Puts an exited thread away: other threads vanish; a process is kept as a
    /// zombie for wait4 unless nobody will reap it.
    fn retire(&mut self, mut p: Proc) {
        self.pending.remove(&p.pid);
        if p.pid != p.tgid {
            return;
        }
        self.reap_resources(&mut p);
        let auto = p.pid != 1 && (p.ppid == 0 || self.procs.get(&p.ppid).is_some_and(|pp| pp.sig[17].handler == 1));
        if !auto {
            self.procs.insert(p.pid, p);
        }
    }

    /// Runs processes round-robin for roughly `budget` instructions.
    pub fn run(&mut self, budget: u64) -> Status {
        if let Some(c) = self.halted {
            return Status::Halted(c);
        }
        self.fire_timers();
        let mut spent = 0u64;
        let mut progress = false;
        while spent < budget {
            let mut ran_any = false;
            let pids: Vec<i32> = self.procs.iter().filter(|(_, p)| p.zombie.is_none()).map(|(&k, _)| k).collect();
            for pid in pids {
                let Some(mut p) = self.procs.remove(&pid) else { continue }; // ended by a sibling thread this pass
                mmu::set_current(&mut p.mm);
                let mut blocked = false;
                self.deliver(&mut p);
                let mut n = 0u64;
                while n < 200_000 && p.zombie.is_none() {
                    n += 1;
                    match p.cpu.step() {
                        Ok(false) => {}
                        Ok(true) => {
                            let outcome = syscalls::syscall(self, &mut p);
                            if outcome == syscalls::Outcome::Block {
                                p.cpu.pc -= 4; // blocked: re-run the svc when retried
                                blocked = true;
                            }
                            self.deliver(&mut p);
                            if outcome != syscalls::Outcome::Done {
                                break;
                            }
                        }
                        Err(e) => {
                            self.ttys[p.tty.unwrap_or(0)].write(format!("unlinux: pid {}: {e}\n", p.pid).as_bytes());
                            self.exit(&mut p, 4); // SIGILL
                        }
                    }
                    if let Some(a) = mmu::take_fault() {
                        if std::env::var_os("UNLINUX_DEBUG").is_some() {
                            self.ttys[p.tty.unwrap_or(0)].write(format!("unlinux: pid {} segfault at {a:#x} pc {:#x}\n", p.pid, p.cpu.pc).as_bytes());
                        }
                        self.exit(&mut p, 11);
                    }
                }
                spent += n;
                p.blocked = blocked;
                if !blocked || n > 1 {
                    ran_any = true;
                }
                if p.zombie.is_some() {
                    self.retire(p);
                } else {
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
        self.procs.values().filter_map(|p| p.deadline).chain(self.timers.iter().filter_map(|t| t.at)).reduce(f64::min)
    }
}

// ---- host API (Rust and wasm) ----

const ENV: [&str; 5] = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "TERM=xterm-256color", "USER=root", "SHELL=/bin/sh"];

impl Kernel {
    /// Starts a session leader on terminal `tty`: a login shell, or `sh -lc cmd`.
    fn start_session(&mut self, pid: i32, tty: usize, cmd: Option<&[u8]>) -> Result<(), String> {
        let file = Rc::new(RefCell::new(File { kind: FKind::Tty(tty), flags: 2 }));
        let fd = || Some(Fd { file: file.clone(), cloexec: false });
        let mut p = Proc::new(pid, Some(tty), self.fs.resolve(fs::ROOT, b"/root", true).unwrap_or(fs::ROOT));
        *p.fds = vec![fd(), fd(), fd()];
        let argv = match cmd {
            None => vec![b"-sh".to_vec()],
            Some(c) => vec![b"-sh".to_vec(), b"-c".to_vec(), c.to_vec()],
        };
        let env = ENV.iter().map(|s| s.as_bytes().to_vec()).collect();
        self.exec(&mut p, b"/bin/sh".to_vec(), argv, env).map_err(|e| format!("cannot start /bin/sh: errno {e}"))?;
        self.ttys[tty].fg = pid;
        self.ttys[tty].leader = pid;
        self.procs.insert(pid, p);
        Ok(())
    }
}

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
    if let Ok(d) = fs.resolve(fs::ROOT, b"/usr/bin", true) {
        if fs.entries(d).is_some_and(|e| !e.contains_key(&b"curl"[..])) {
            fs.add(d, b"curl", Kind::File(include_bytes!("curl.sh").to_vec()), fs::S_IFREG | 0o755, 0);
        }
    }
    let seed = mmu::now_ms().to_bits() | 1;
    let mut kern = Kernel { fs, ttys: vec![tty::Tty::new(cols, rows)], procs: BTreeMap::new(), pending: HashMap::new(), next_pid: 2, halted: None, rng: seed, timers: Vec::new(), next_timer: 1, fetch_queue: Vec::new(), fetches: BTreeMap::new(), next_fetch: 1, net: Default::default() };
    kern.start_session(1, 0, None)?;
    unsafe { *std::ptr::addr_of_mut!(K) = Some(kern) };
    Ok(())
}

/// Opens a new terminal with its own session; returns the terminal number.
pub fn spawn(cols: u16, rows: u16, cmd: Option<&[u8]>) -> Result<usize, String> {
    let kern = k();
    // reuse a terminal whose session has ended
    let n = (1..kern.ttys.len()).find(|&n| !tty_alive(n)).unwrap_or(kern.ttys.len());
    let t = tty::Tty::new(cols, rows);
    if n == kern.ttys.len() { kern.ttys.push(t) } else { kern.ttys[n] = t }
    let pid = kern.next_pid;
    kern.next_pid += 1;
    kern.start_session(pid, n, cmd)?;
    Ok(n)
}

/// Whether terminal n's session leader is still running.
pub fn tty_alive(n: usize) -> bool {
    let kern = k();
    kern.ttys.get(n).is_some_and(|t| kern.procs.get(&t.leader).is_some_and(|p| p.zombie.is_none()))
}

/// Closing a tab: SIGHUP to every process on that terminal.
pub fn hangup(n: usize) {
    let kern = k();
    let pids: Vec<i32> = kern.procs.values().filter(|p| p.tty == Some(n) && p.pid == p.tgid && p.zombie.is_none()).map(|p| p.pid).collect();
    for pid in pids {
        kern.signal(pid, 1);
        kern.signal(pid, 18); // SIGCONT
    }
}

/// The next HTTP request for the host to perform: (id, request bytes).
pub fn fetch_take() -> Option<(u32, Vec<u8>)> {
    let kern = k();
    if kern.fetch_queue.is_empty() {
        return None;
    }
    let id = kern.fetch_queue.remove(0);
    let req = kern.fetches.get(&id)?.borrow().req.clone();
    Some((id, req))
}

/// The host's answer to request `id`; the waiting reader wakes up on its next retry.
pub fn fetch_done(id: u32, resp: &[u8]) {
    if let Some(f) = k().fetches.remove(&id) {
        f.borrow_mut().resp = Some(resp.to_vec());
    }
}

/// Network host side: the next request ([op][id u32][payload], see net::Net::take).
pub fn net_take() -> Option<Vec<u8>> {
    k().net.take()
}
pub fn net_data(id: u32, d: &[u8]) {
    k().net.data(id, d)
}
pub fn net_closed(id: u32, reason: u8) {
    k().net.closed(id, reason)
}
/// Whether the page has a working proxy connection; without one, connect fails with ENETUNREACH.
pub fn net_up(up: bool) {
    k().net.set_up(up)
}

/// Unpacks another tarball over the file system (installing an app).
pub fn add_tar(tar: &[u8]) {
    k().fs.load_tar(tar);
}

/// Processes as JSON lines: pid, ppid, tty, state, memory pages, command line.
pub fn ps() -> String {
    let kern = k();
    let mut out = String::from("[");
    for (i, p) in kern.procs.values().filter(|p| p.pid == p.tgid).enumerate() {
        let threads = kern.procs.values().filter(|t| t.tgid == p.pid && t.zombie.is_none()).count();
        let cmd = String::from_utf8_lossy(&p.cmdline).replace('\\', "\\\\").replace('"', "\\\"");
        let state = if p.zombie.is_some() { "Z" } else if p.blocked { "S" } else { "R" };
        let tty = p.tty.map_or("null".to_string(), |t| t.to_string());
        out += &format!("{}{{\"pid\":{},\"ppid\":{},\"tty\":{},\"state\":\"{}\",\"kb\":{},\"threads\":{},\"cmd\":\"{}\"}}", if i > 0 { "," } else { "" }, p.pid, p.ppid, tty, state, p.mm.pages_len() * 4, threads, cmd);
    }
    out + "]"
}

pub fn input(n: usize, bytes: &[u8]) {
    let kern = k();
    let Some(t) = kern.ttys.get_mut(n) else { return };
    let sigs = t.input(bytes);
    let fg = t.fg;
    for sig in sigs {
        kern.signal_group(fg, sig, None);
    }
}

pub fn resize(n: usize, cols: u16, rows: u16) {
    let kern = k();
    let Some(t) = kern.ttys.get_mut(n) else { return };
    t.cols = cols;
    t.rows = rows;
    let fg = t.fg;
    kern.signal_group(fg, 28, None); // SIGWINCH
}

pub fn take_output(n: usize) -> Vec<u8> {
    k().ttys.get_mut(n).map(|t| std::mem::take(&mut t.out)).unwrap_or_default()
}

#[cfg(target_arch = "wasm32")]
mod exports {
    static mut OUT: Vec<u8> = Vec::new();

    fn out(v: Vec<u8>) -> usize {
        unsafe {
            *std::ptr::addr_of_mut!(OUT) = v;
            (*std::ptr::addr_of!(OUT)).len()
        }
    }
    fn take(ptr: *mut u8, len: usize) -> Vec<u8> {
        unsafe { Vec::from_raw_parts(ptr, len, len) }
    }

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
        match super::boot(&take(ptr, len), cols as u16, rows as u16) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
    /// New terminal running `cmd` (len 0: a login shell). Returns its number, or -1.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_spawn(cols: u32, rows: u32, ptr: *mut u8, len: usize) -> i32 {
        let cmd = take(ptr, len);
        match super::spawn(cols as u16, rows as u16, if cmd.is_empty() { None } else { Some(&cmd) }) {
            Ok(n) => n as i32,
            Err(_) => -1,
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_tty_alive(n: u32) -> i32 {
        super::tty_alive(n as usize) as i32
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_hangup(n: u32) {
        super::hangup(n as usize)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_kill(pid: i32, sig: u32) {
        super::k().signal(pid, sig);
    }
    /// The next HTTP request ("id\n" + request) into the out buffer; 0 if none.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_fetch_take() -> usize {
        match super::fetch_take() {
            Some((id, req)) => out([format!("{id}\n").into_bytes(), req].concat()),
            None => 0,
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_fetch_done(id: u32, ptr: *mut u8, len: usize) {
        super::fetch_done(id, &take(ptr, len));
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_net_take() -> usize {
        super::net_take().map_or(0, out)
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_net_data(id: u32, ptr: *mut u8, len: usize) {
        super::net_data(id, &take(ptr, len));
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_net_close(id: u32, reason: u32) {
        super::net_closed(id, reason as u8);
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_net_up(up: u32) {
        super::net_up(up != 0);
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_add_tar(ptr: *mut u8, len: usize) {
        super::add_tar(&take(ptr, len))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_input(n: u32, ptr: *mut u8, len: usize) {
        super::input(n as usize, &take(ptr, len));
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_resize(n: u32, cols: u32, rows: u32) {
        super::resize(n as usize, cols as u16, rows as u16);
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
    /// Moves terminal n's pending output into the out buffer; returns its length.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_take_output(n: u32) -> usize {
        out(super::take_output(n as usize))
    }
    /// The process list (JSON) into the out buffer; returns its length.
    #[unsafe(no_mangle)]
    pub extern "C" fn un_ps() -> usize {
        out(super::ps().into_bytes())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn un_out_ptr() -> *const u8 {
        unsafe { (*std::ptr::addr_of!(OUT)).as_ptr() }
    }
}
