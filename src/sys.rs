//! Linux syscall layer: aarch64 (asm-generic) syscalls served by the x86_64 host
//! kernel. Most pass straight through (guest pointers are host pointers); the
//! few whose numbers, flags or struct layouts differ are translated here.

use crate::cpu::{ld, st, Cpu};
use libc::c_long;
use std::ffi::{CStr, CString};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Fd holding our own executable, used to re-exec on guest execve.
pub const EXE_FD: i32 = 1023;

pub static PENDING: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Default)]
pub struct SigAct {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

pub struct State {
    pub brk_start: u64,
    pub brk_cur: u64,
    pub sig: [SigAct; 65],
}

const SA0: SigAct = SigAct { handler: 0, flags: 0, restorer: 0, mask: 0 };

/// Process-wide state shared by all guest threads.
pub static STATE: Mutex<State> = Mutex::new(State { brk_start: 0, brk_cur: 0, sig: [SA0; 65] });

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    /// CLONE_CHILD_CLEARTID address of this guest thread.
    static CLEAR_TID: Cell<u64> = const { Cell::new(0) };
}

impl State {
    pub fn init(brk: u64, sigpipe_ignored: bool) {
        let mut s = state();
        s.brk_start = brk;
        s.brk_cur = brk;
        // Rust's runtime ignores SIGPIPE; guests expect the inherited disposition.
        let pipe = if sigpipe_ignored { libc::SIG_IGN } else { libc::SIG_DFL };
        unsafe { libc::signal(libc::SIGPIPE, pipe) };
        for sig in 1..65 {
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) } == 0 && old.sa_sigaction == libc::SIG_IGN {
                s.sig[sig as usize].handler = 1;
            }
        }
    }
}

const SA_SIGINFO: u64 = 4;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;

pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn errno() -> i64 {
    -(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO) as i64)
}
fn ret(r: c_long) -> i64 {
    if r == -1 { errno() } else { r as i64 }
}
unsafe fn raw(nr: c_long, a: &[u64; 6]) -> i64 {
    ret(unsafe { libc::syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]) })
}

fn page_up(x: u64) -> u64 {
    (x + 4095) & !4095
}

// aarch64 and x86_64 disagree on four open(2) flag bits.
const G_DIRECTORY: u64 = 0x4000;
const G_NOFOLLOW: u64 = 0x8000;
const G_DIRECT: u64 = 0x10000;
const G_LARGEFILE: u64 = 0x20000;
const H_LARGEFILE: i32 = 0x8000; // the kernel value; libc says 0 on 64-bit
fn oflags_g2h(f: u64) -> u64 {
    let mut h = f & !(G_DIRECTORY | G_NOFOLLOW | G_DIRECT | G_LARGEFILE);
    for (g, hb) in [(G_DIRECTORY, libc::O_DIRECTORY), (G_NOFOLLOW, libc::O_NOFOLLOW), (G_DIRECT, libc::O_DIRECT), (G_LARGEFILE, H_LARGEFILE)] {
        if f & g != 0 {
            h |= hb as u64;
        }
    }
    h
}
fn oflags_h2g(h: u64) -> u64 {
    let hs = [(G_DIRECTORY, libc::O_DIRECTORY), (G_NOFOLLOW, libc::O_NOFOLLOW), (G_DIRECT, libc::O_DIRECT), (G_LARGEFILE, H_LARGEFILE)];
    let mut g = h;
    for (_, hb) in hs {
        g &= !(hb as u64);
    }
    for (gb, hb) in hs {
        if h & hb as u64 != 0 {
            g |= gb;
        }
    }
    g
}

/// Writes a host `struct stat` in the aarch64 (asm-generic) layout.
fn put_stat(s: &libc::stat, out: u64) {
    let mut b = [0u8; 128];
    let mut put = |off: usize, v: &[u8]| b[off..off + v.len()].copy_from_slice(v);
    put(0, &s.st_dev.to_le_bytes());
    put(8, &s.st_ino.to_le_bytes());
    put(16, &s.st_mode.to_le_bytes());
    put(20, &(s.st_nlink as u32).to_le_bytes());
    put(24, &s.st_uid.to_le_bytes());
    put(28, &s.st_gid.to_le_bytes());
    put(32, &s.st_rdev.to_le_bytes());
    put(48, &s.st_size.to_le_bytes());
    put(56, &(s.st_blksize as i32).to_le_bytes());
    put(64, &s.st_blocks.to_le_bytes());
    put(72, &s.st_atime.to_le_bytes());
    put(80, &s.st_atime_nsec.to_le_bytes());
    put(88, &s.st_mtime.to_le_bytes());
    put(96, &s.st_mtime_nsec.to_le_bytes());
    put(104, &s.st_ctime.to_le_bytes());
    put(112, &s.st_ctime_nsec.to_le_bytes());
    st(out, b);
}

fn cstr(p: u64) -> CString {
    unsafe { CStr::from_ptr(p as *const libc::c_char) }.to_owned()
}
fn cstr_array(mut p: u64) -> Vec<CString> {
    let mut v = Vec::new();
    if p == 0 {
        return v;
    }
    loop {
        let s: u64 = ld(p);
        if s == 0 {
            return v;
        }
        v.push(cstr(s));
        p += 8;
    }
}

/// Resolves `#!` scripts and checks the target is an aarch64 ELF, then replaces
/// this process with a fresh emulator running it. Returns only on error.
fn execve(stt: &State, path: CString, argv: Vec<CString>, envp: Vec<CString>) -> i64 {
    let (mut path, mut argv) = (path, argv);
    for _ in 0..4 {
        if unsafe { libc::access(path.as_ptr(), libc::X_OK) } != 0 {
            return errno();
        }
        let head = match std::fs::File::open(path.to_str().unwrap_or("")).and_then(|mut f| {
            let mut b = vec![0u8; 256];
            let n = std::io::Read::read(&mut f, &mut b)?;
            b.truncate(n);
            Ok(b)
        }) {
            Ok(b) => b,
            Err(e) => return -(e.raw_os_error().unwrap_or(libc::EIO) as i64),
        };
        if head.starts_with(b"#!") {
            let line = head[2..].split(|&c| c == b'\n').next().unwrap_or(&[]);
            let line = String::from_utf8_lossy(line);
            let line = line.trim();
            let (interp, arg) = match line.split_once([' ', '\t']) {
                Some((a, b)) => (a.to_string(), Some(b.trim().to_string())),
                None => (line.to_string(), None),
            };
            let mut na = vec![CString::new(interp.clone()).unwrap()];
            if let Some(a) = arg {
                na.push(CString::new(a).unwrap());
            }
            na.push(path);
            na.extend(argv.into_iter().skip(1));
            argv = na;
            path = CString::new(interp).unwrap();
            continue;
        }
        if head.len() < 20 || &head[..4] != b"\x7fELF" || u16::from_le_bytes([head[18], head[19]]) != 183 {
            return -(libc::ENOEXEC as i64);
        }
        let flag = if stt.sig[libc::SIGPIPE as usize].handler == 1 { c"--exec-ignpipe" } else { c"--exec" };
        let mut args: Vec<CString> = vec![c"unlinux".into(), flag.into(), path];
        args.extend(argv);
        let mut ap: Vec<*const libc::c_char> = args.iter().map(|s| s.as_ptr()).collect();
        ap.push(std::ptr::null());
        let mut ep: Vec<*const libc::c_char> = envp.iter().map(|s| s.as_ptr()).collect();
        ep.push(std::ptr::null());
        unsafe { libc::syscall(libc::SYS_execveat, EXE_FD, c"".as_ptr(), ap.as_ptr(), ep.as_ptr(), libc::AT_EMPTY_PATH) };
        return errno();
    }
    -(libc::ELOOP as i64)
}

extern "C" fn on_signal(sig: libc::c_int) {
    PENDING.fetch_or(1 << sig, Ordering::SeqCst);
}

fn host_sigmask(how: i32, set: u64) -> u64 {
    let mut old = 0u64;
    unsafe { libc::syscall(libc::SYS_rt_sigprocmask, how, &set as *const u64, &mut old as *mut u64, 8) };
    old
}

fn sigaction(stt: &mut State, sig: u64, act: u64, old: u64) -> i64 {
    if sig == 0 || sig > 64 {
        return -(libc::EINVAL as i64);
    }
    let s = sig as usize;
    if old != 0 {
        let a = stt.sig[s];
        st(old, [a.handler, a.flags, a.restorer, a.mask]);
    }
    if act == 0 {
        return 0;
    }
    if sig == libc::SIGKILL as u64 || sig == libc::SIGSTOP as u64 {
        return -(libc::EINVAL as i64);
    }
    let w: [u64; 4] = ld(act);
    let a = SigAct { handler: w[0], flags: w[1], restorer: w[2], mask: w[3] };
    stt.sig[s] = a;
    // Faults are the emulator's own; the guest never sees them as signals.
    if [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP].contains(&(sig as i32)) {
        return 0;
    }
    unsafe {
        let mut h: libc::sigaction = std::mem::zeroed();
        h.sa_sigaction = if a.handler <= 1 { a.handler as usize } else { on_signal as *const () as usize };
        h.sa_flags = (a.flags & SA_RESTART) as i32;
        libc::sigfillset(&mut h.sa_mask);
        if libc::sigaction(sig as i32, &h, std::ptr::null_mut()) != 0 {
            return errno();
        }
    }
    0
}

const SA_RESTORER: u64 = 0x0400_0000;

/// What the kernel's vDSO provides on aarch64: `mov x8, #139; svc #0`.
/// glibc relies on it instead of passing SA_RESTORER.
fn sigreturn_trampoline() -> u64 {
    static TRAMP: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *TRAMP.get_or_init(|| {
        let p = unsafe {
            libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        } as u64;
        st(p, [0xd280_1168u32, 0xd400_0001]);
        p
    })
}

// Signal frame: x0..x30, sp, pc, nzcv, mask, fpcr, fpsr, v0..v31, then siginfo.
const FRAME_WORDS: u64 = 37 + 64;
const FRAME: u64 = (FRAME_WORDS * 8 + 128 + 15) & !15;

/// Runs guest handlers for signals the host delivered to us.
pub fn deliver(cpu: &mut Cpu) {
    let p = PENDING.swap(0, Ordering::SeqCst);
    let stt = &mut *state();
    for sig in 1..65u64 {
        if p & (1 << sig) == 0 {
            continue;
        }
        let a = stt.sig[sig as usize];
        if a.handler <= 1 {
            continue;
        }
        let sp = (cpu.x[31] - FRAME) & !15;
        let mut w = [0u64; FRAME_WORDS as usize];
        w[..32].copy_from_slice(&cpu.x);
        w[32] = cpu.pc;
        w[33] = cpu.nzcv() as u64;
        let mut block = a.mask;
        if a.flags & SA_NODEFER == 0 {
            block |= 1 << (sig - 1);
        }
        w[34] = host_sigmask(libc::SIG_BLOCK, block);
        w[35] = cpu.fpcr;
        w[36] = cpu.fpsr;
        for (k, v) in cpu.vr.iter().enumerate() {
            w[37 + 2 * k] = *v as u64;
            w[38 + 2 * k] = (*v >> 64) as u64;
        }
        st(sp, w);
        let info = sp + FRAME_WORDS * 8;
        st(info, [sig as u32, 0, 0, 0]);
        cpu.x[0] = sig;
        if a.flags & SA_SIGINFO != 0 {
            cpu.x[1] = info;
            cpu.x[2] = 0;
        }
        cpu.x[30] = if a.flags & SA_RESTORER != 0 { a.restorer } else { sigreturn_trampoline() };
        cpu.x[31] = sp;
        cpu.pc = a.handler;
        if a.flags & SA_RESETHAND != 0 {
            stt.sig[sig as usize] = SigAct::default();
            unsafe { libc::signal(sig as i32, libc::SIG_DFL) };
        }
    }
}

fn sigreturn(cpu: &mut Cpu) {
    let w: [u64; FRAME_WORDS as usize] = ld(cpu.x[31]);
    cpu.x.copy_from_slice(&w[..32]);
    cpu.pc = w[32];
    cpu.set_nzcv(w[33] as u32);
    host_sigmask(libc::SIG_SETMASK, w[34]);
    cpu.fpcr = w[35];
    cpu.fpsr = w[36];
    for k in 0..32 {
        cpu.vr[k] = w[37 + 2 * k] as u128 | (w[38 + 2 * k] as u128) << 64;
    }
}

/// Handles the SVC the guest just executed. Returns Some(code) to exit.
pub fn syscall(cpu: &mut Cpu) -> Option<i32> {
    use libc::*;
    let nr = cpu.x[8];
    let a: [u64; 6] = cpu.x[..6].try_into().unwrap();
    let pass = |n: c_long| unsafe { raw(n, &a) };
    let r: i64 = match nr {
        17 => pass(SYS_getcwd),
        19 => pass(SYS_eventfd2),
        20 => pass(SYS_epoll_create1),
        21 => {
            let mut ev = epoll_event { events: 0, u64: 0 };
            if a[3] != 0 {
                ev.events = ld::<u32>(a[3]);
                ev.u64 = ld::<u64>(a[3] + 8);
            }
            unsafe { ret(syscall(SYS_epoll_ctl, a[0], a[1], a[2], &mut ev as *mut _)) }
        }
        22 => {
            let n = (a[2] as i32).clamp(0, 1024) as usize;
            let mut evs = vec![epoll_event { events: 0, u64: 0 }; n];
            let r = unsafe { ret(syscall(SYS_epoll_pwait, a[0], evs.as_mut_ptr(), a[2], a[3], a[4], a[5])) };
            for k in 0..r.max(0) as usize {
                let e = evs[k];
                st(a[1] + 16 * k as u64, [e.events as u64, e.u64]);
            }
            r
        }
        23 => pass(SYS_dup),
        24 if a[1] as i32 == EXE_FD => -(EBADF as i64),
        24 => pass(SYS_dup3),
        25 if a[0] as i32 == EXE_FD => 0, // keep our exe fd open across exec
        25 => {
            let mut b = a;
            if a[1] == F_SETFL as u64 {
                b[2] = oflags_g2h(a[2]);
            }
            let r = unsafe { raw(SYS_fcntl, &b) };
            if a[1] == F_GETFL as u64 && r >= 0 { oflags_h2g(r as u64) as i64 } else { r }
        }
        26 => pass(SYS_inotify_init1),
        27 => pass(SYS_inotify_add_watch),
        28 => pass(SYS_inotify_rm_watch),
        29 => pass(SYS_ioctl),
        32 => pass(SYS_flock),
        33 => pass(SYS_mknodat),
        34 => pass(SYS_mkdirat),
        35 => pass(SYS_unlinkat),
        36 => pass(SYS_symlinkat),
        37 => pass(SYS_linkat),
        38 => pass(SYS_renameat),
        39 => pass(SYS_umount2),
        40 => pass(SYS_mount),
        43 => pass(SYS_statfs),
        44 => pass(SYS_fstatfs),
        45 => pass(SYS_truncate),
        46 => pass(SYS_ftruncate),
        47 => pass(SYS_fallocate),
        48 => pass(SYS_faccessat),
        49 => pass(SYS_chdir),
        50 => pass(SYS_fchdir),
        51 => pass(SYS_chroot),
        52 => pass(SYS_fchmod),
        53 => pass(SYS_fchmodat),
        54 => pass(SYS_fchownat),
        55 => pass(SYS_fchown),
        56 => {
            let mut b = a;
            b[2] = oflags_g2h(a[2]);
            unsafe { raw(SYS_openat, &b) }
        }
        57 => {
            if a[0] as i32 == EXE_FD { 0 } else { pass(SYS_close) }
        }
        59 => pass(SYS_pipe2),
        61 => pass(SYS_getdents64),
        62 => pass(SYS_lseek),
        63 => pass(SYS_read),
        64 => pass(SYS_write),
        65 => pass(SYS_readv),
        66 => pass(SYS_writev),
        67 => pass(SYS_pread64),
        68 => pass(SYS_pwrite64),
        69 => pass(SYS_preadv),
        70 => pass(SYS_pwritev),
        71 => pass(SYS_sendfile),
        72 => pass(SYS_pselect6),
        73 => pass(SYS_ppoll),
        74 => pass(SYS_signalfd4),
        76 => pass(SYS_splice),
        78 => pass(SYS_readlinkat),
        79 | 80 => {
            let mut s: stat = unsafe { std::mem::zeroed() };
            let r = unsafe {
                if nr == 80 {
                    ret(syscall(SYS_fstat, a[0], &mut s as *mut stat))
                } else {
                    ret(syscall(SYS_newfstatat, a[0], a[1], &mut s as *mut stat, a[3]))
                }
            };
            if r == 0 {
                put_stat(&s, if nr == 80 { a[1] } else { a[2] });
            }
            r
        }
        81 => pass(SYS_sync),
        82 => pass(SYS_fsync),
        83 => pass(SYS_fdatasync),
        85 => pass(SYS_timerfd_create),
        86 => pass(SYS_timerfd_settime),
        87 => pass(SYS_timerfd_gettime),
        88 => pass(SYS_utimensat),
        90 => pass(SYS_capget),
        91 => pass(SYS_capset),
        93 => {
            let ctid = CLEAR_TID.get();
            if ctid != 0 {
                st(ctid, 0u32);
                unsafe { syscall(SYS_futex, ctid, FUTEX_WAKE, 1) };
            }
            // Ends only this thread; the last one out ends the process.
            unsafe { syscall(SYS_exit, a[0]) };
            unreachable!()
        }
        94 => return Some(a[0] as i32),
        95 => pass(SYS_waitid),
        96 => pass(SYS_set_tid_address),
        97 => pass(SYS_unshare),
        98 => pass(SYS_futex),
        99 => 0, // set_robust_list
        101 => pass(SYS_nanosleep),
        102 => pass(SYS_getitimer),
        103 => pass(SYS_setitimer),
        112 => pass(SYS_clock_settime),
        113 => pass(SYS_clock_gettime),
        114 => pass(SYS_clock_getres),
        115 => pass(SYS_clock_nanosleep),
        122 => pass(SYS_sched_setaffinity),
        123 => pass(SYS_sched_getaffinity),
        124 => pass(SYS_sched_yield),
        129 => pass(SYS_kill),
        130 => pass(SYS_tkill),
        131 => pass(SYS_tgkill),
        132 => 0, // sigaltstack: handlers run on the current stack
        133 => pass(SYS_rt_sigsuspend),
        134 => self::sigaction(&mut state(), a[0], a[1], a[2]),
        135 => pass(SYS_rt_sigprocmask),
        136 => pass(SYS_rt_sigpending),
        137 => pass(SYS_rt_sigtimedwait),
        139 => {
            sigreturn(cpu);
            return None;
        }
        140 => pass(SYS_setpriority),
        141 => pass(SYS_getpriority),
        142 => return Some(0), // reboot / poweroff: end the machine
        143 => pass(SYS_setregid),
        144 => pass(SYS_setgid),
        145 => pass(SYS_setreuid),
        146 => pass(SYS_setuid),
        147 => pass(SYS_setresuid),
        148 => pass(SYS_getresuid),
        149 => pass(SYS_setresgid),
        150 => pass(SYS_getresgid),
        151 => pass(SYS_setfsuid),
        152 => pass(SYS_setfsgid),
        153 => pass(SYS_times),
        154 => pass(SYS_setpgid),
        155 => pass(SYS_getpgid),
        156 => pass(SYS_getsid),
        157 => pass(SYS_setsid),
        158 => pass(SYS_getgroups),
        159 => pass(SYS_setgroups),
        160 => {
            let r = pass(SYS_uname);
            if r == 0 {
                st(a[0] + 4 * 65, *b"aarch64\0");
            }
            r
        }
        161 => pass(SYS_sethostname),
        163 => pass(SYS_getrlimit),
        164 => pass(SYS_setrlimit),
        165 => pass(SYS_getrusage),
        166 => pass(SYS_umask),
        167 => pass(SYS_prctl),
        169 => pass(SYS_gettimeofday),
        172 => pass(SYS_getpid),
        173 => pass(SYS_getppid),
        174 => pass(SYS_getuid),
        175 => pass(SYS_geteuid),
        176 => pass(SYS_getgid),
        177 => pass(SYS_getegid),
        178 => pass(SYS_gettid),
        179 => pass(SYS_sysinfo),
        198 => pass(SYS_socket),
        199 => pass(SYS_socketpair),
        200 => pass(SYS_bind),
        201 => pass(SYS_listen),
        202 => pass(SYS_accept),
        203 => pass(SYS_connect),
        204 => pass(SYS_getsockname),
        205 => pass(SYS_getpeername),
        206 => pass(SYS_sendto),
        207 => pass(SYS_recvfrom),
        208 => pass(SYS_setsockopt),
        209 => pass(SYS_getsockopt),
        210 => pass(SYS_shutdown),
        211 => pass(SYS_sendmsg),
        212 => pass(SYS_recvmsg),
        213 => pass(SYS_readahead),
        214 => {
            let stt = &mut *state();
            let want = a[0];
            if want >= stt.brk_start {
                let (old_end, new_end) = (page_up(stt.brk_cur), page_up(want));
                let ok = if new_end > old_end {
                    let p = unsafe {
                        mmap(old_end as *mut _, (new_end - old_end) as usize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0)
                    };
                    p as u64 == old_end
                } else {
                    if new_end < old_end {
                        unsafe { munmap(new_end as *mut _, (old_end - new_end) as usize) };
                    }
                    true
                };
                if ok {
                    stt.brk_cur = want;
                }
            }
            stt.brk_cur as i64
        }
        215 => pass(SYS_munmap),
        216 => pass(SYS_mremap),
        220 => {
            let flags = a[0];
            if flags & CLONE_THREAD as u64 != 0 {
                spawn_thread(cpu, flags, a)
            } else {
                let pid = unsafe { fork() };
                if pid == 0 {
                    if a[1] != 0 {
                        cpu.x[31] = a[1];
                    }
                    if flags & CLONE_SETTLS as u64 != 0 {
                        cpu.tpidr = a[3];
                    }
                    if flags & CLONE_CHILD_SETTID as u64 != 0 {
                        st(a[4], unsafe { getpid() });
                    }
                    0
                } else if pid < 0 {
                    errno()
                } else {
                    if flags & CLONE_PARENT_SETTID as u64 != 0 {
                        st(a[2], pid);
                    }
                    pid as i64
                }
            }
        }
        221 => self::execve(&state(), cstr(a[0]), cstr_array(a[1]), cstr_array(a[2])),
        222 => pass(SYS_mmap),
        223 => pass(SYS_fadvise64),
        226 => pass(SYS_mprotect),
        227 => pass(SYS_msync),
        228 => pass(SYS_mlock),
        229 => pass(SYS_munlock),
        232 => pass(SYS_mincore),
        233 => pass(SYS_madvise),
        242 => pass(SYS_accept4),
        243 => pass(SYS_recvmmsg),
        260 => pass(SYS_wait4),
        261 => pass(SYS_prlimit64),
        264 => pass(SYS_name_to_handle_at),
        267 => pass(SYS_syncfs),
        269 => pass(SYS_sendmmsg),
        276 => pass(SYS_renameat2),
        277 => pass(SYS_seccomp),
        278 => pass(SYS_getrandom),
        279 => pass(SYS_memfd_create),
        283 => 0, // membarrier: single-threaded
        285 => pass(SYS_copy_file_range),
        291 => pass(SYS_statx),
        293 => -(ENOSYS as i64), // rseq: glibc copes without it
        436 => {
            // close_range, sparing our exe fd
            let (lo, hi, fl) = (a[0] as u32, a[1] as u32, a[2]);
            let e = EXE_FD as u32;
            if lo <= e && e <= hi {
                let r1 = if lo < e { unsafe { ret(syscall(SYS_close_range, lo, e - 1, fl)) } } else { 0 };
                let r2 = if e < hi { unsafe { ret(syscall(SYS_close_range, e + 1, hi, fl)) } } else { 0 };
                r1.min(r2)
            } else {
                pass(SYS_close_range)
            }
        }
        439 => pass(SYS_faccessat2),
        _ => {
            if std::env::var_os("UNLINUX_DEBUG").is_some() {
                eprintln!("unlinux: unsupported syscall {nr}");
            }
            -(ENOSYS as i64)
        }
    };
    cpu.x[0] = r as u64;
    None
}

/// A guest thread is a host thread running its own Cpu over the shared memory.
fn spawn_thread(cpu: &Cpu, flags: u64, a: [u64; 6]) -> i64 {
    use libc::*;
    let mut child = cpu.clone();
    child.x[0] = 0;
    child.excl = None;
    if a[1] != 0 {
        child.x[31] = a[1];
    }
    if flags & CLONE_SETTLS as u64 != 0 {
        child.tpidr = a[3];
    }
    let (tid_tx, tid_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let spawned = std::thread::Builder::new().stack_size(1 << 20).spawn(move || {
        let tid = unsafe { gettid() };
        if flags & CLONE_CHILD_SETTID as u64 != 0 {
            st(a[4], tid);
        }
        if flags & CLONE_CHILD_CLEARTID as u64 != 0 {
            CLEAR_TID.set(a[4]);
        }
        let _ = tid_tx.send(tid);
        let _ = go_rx.recv(); // parent writes ptid before the child runs, as on Linux
        run(child)
    });
    if spawned.is_err() {
        return -(EAGAIN as i64);
    }
    let tid = tid_rx.recv().unwrap();
    if flags & CLONE_PARENT_SETTID as u64 != 0 {
        st(a[2], tid);
    }
    let _ = go_tx.send(());
    tid as i64
}

thread_local! {
    static CUR: Cell<*const Cpu> = const { Cell::new(std::ptr::null()) };
}

fn dump(cpu: &Cpu) {
    for k in 0..31 {
        eprint!("x{k:<2}={:016x}{}", cpu.x[k], if k % 4 == 3 { "\n" } else { " " });
    }
    eprintln!("sp ={:016x}", cpu.x[31]);
}

/// A host fault inside the interpreter is a guest memory fault: report where.
extern "C" fn on_fault(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let cpu = CUR.get();
    if !cpu.is_null() {
        let cpu = unsafe { &*cpu };
        let addr = unsafe { (*info).si_addr() } as u64;
        let pc = cpu.pc.wrapping_sub(4);
        eprintln!("unlinux: guest fault (signal {sig}) at pc {pc:#x} accessing {addr:#x}");
        if std::env::var_os("UNLINUX_DEBUG").is_some() {
            eprintln!("insn {:08x} tpidr {:#x}", ld::<u32>(pc), cpu.tpidr);
        }
        dump(cpu);
    }
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// The interpreter loop for one guest thread.
pub fn run(mut cpu: Cpu) -> ! {
    CUR.set(&cpu);
    unsafe {
        let mut h: libc::sigaction = std::mem::zeroed();
        h.sa_sigaction = on_fault as *const () as usize;
        h.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
        libc::sigaction(libc::SIGSEGV, &h, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &h, std::ptr::null_mut());
    }
    loop {
        match cpu.step() {
            Ok(false) => {}
            Ok(true) => {
                if let Some(code) = syscall(&mut cpu) {
                    unsafe { libc::_exit(code) }
                }
            }
            Err(e) => {
                eprintln!("unlinux: {e}");
                dump(&cpu);
                unsafe { libc::_exit(132) } // like SIGILL
            }
        }
        if PENDING.load(Ordering::Relaxed) != 0 {
            deliver(&mut cpu);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oflags_roundtrip() {
        for f in [0x4000u64, 0x8000, 0x10000, 0x20000, 0x80000 | 0x800 | 0x4000] {
            assert_eq!(oflags_h2g(oflags_g2h(f)), f);
        }
        assert_eq!(oflags_g2h(G_DIRECTORY), libc::O_DIRECTORY as u64);
    }
}
