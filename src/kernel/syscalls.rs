//! aarch64 Linux syscalls, implemented by the simulated kernel.

use super::fs::{self, Ino, Kind, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use super::mmu::{self, copy_in, copy_out, ld, page_up, read_cstr, st};
use super::*;
use super::net;
use mmu::Shared;

const EPERM: i64 = 1;
const ESRCH: i64 = 3;
const EBADF: i64 = 9;
const ECHILD: i64 = 10;
const EAGAIN: i64 = 11;
const EACCES: i64 = 13;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const ENOTTY: i64 = 25;
const ESPIPE: i64 = 29;
const EPIPE: i64 = 32;
const ERANGE: i64 = 34;
const ENOSYS: i64 = 38;
const ENOTEMPTY: i64 = 39;
const EAFNOSUPPORT: i64 = 97;
const EOPNOTSUPP: i64 = 95;
const ENOTSOCK: i64 = 88;
const ENOTCONN: i64 = 107;

const AT_FDCWD: i32 = -100;
const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_TRUNC: u64 = 0x200;
const O_APPEND: u64 = 0x400;
const O_NONBLOCK: u64 = 0x800;
const O_DIRECTORY: u64 = 0x4000;
const O_NOFOLLOW: u64 = 0x8000;
const O_CLOEXEC: u64 = 0x80000;
const O_PATH: u64 = 0x20_0000;

enum R {
    Ret(i64),
    Block,
    NoRet,
    /// sched_yield: return 0 and let other threads run.
    Yield,
}

#[derive(PartialEq)]
pub enum Outcome {
    Done,
    Block,
    Yield,
}
use R::*;

fn get(p: &Proc, fd: u64) -> Result<FileRef, i64> {
    p.fds.get(fd as i32 as usize).and_then(|f| f.as_ref()).map(|f| f.file.clone()).ok_or(-EBADF)
}

fn alloc_fd(p: &mut Proc, file: FileRef, cloexec: bool, min: usize) -> i64 {
    let slot = (min..1024).find(|&k| p.fds.get(k).is_none_or(|f| f.is_none()));
    match slot {
        Some(k) => {
            if p.fds.len() <= k {
                p.fds.resize(k + 1, None);
            }
            p.fds[k] = Some(Fd { file, cloexec });
            k as i64
        }
        None => -EMFILE,
    }
}

fn new_file(kind: FKind, flags: u64) -> FileRef {
    Rc::new(RefCell::new(File { kind, flags }))
}

fn dir_base(p: &Proc, dirfd: u64) -> Result<Ino, i64> {
    if dirfd as i32 == AT_FDCWD {
        return Ok(p.cwd);
    }
    match &get(p, dirfd)?.borrow().kind {
        FKind::Dir { ino, .. } => Ok(*ino),
        _ => Err(-ENOTDIR),
    }
}

fn stat_bytes(k: &Kernel, ino: Option<Ino>, mode_fallback: u32, rdev: u64) -> [u8; 128] {
    let mut b = [0u8; 128];
    let mut put = |off: usize, v: &[u8]| b[off..off + v.len()].copy_from_slice(v);
    let (mode, uid, gid, size, mtime, nlink, ino_n, rdev) = match ino {
        Some(i) => {
            let n = &k.fs.nodes[i];
            let size = match &n.kind {
                Kind::File(d) => d.len() as u64,
                Kind::Link(t) => t.len() as u64,
                Kind::Dir(e) => 4096 + e.len() as u64,
                Kind::Dev(_) => 0,
            };
            let rdev = match n.kind {
                Kind::Dev(1) => 0x103,
                Kind::Dev(2) => 0x105,
                Kind::Dev(3) => 0x500,
                Kind::Dev(5) => 0x501,
                Kind::Dev(4) => 0x109,
                _ => 0,
            };
            (n.mode, n.uid, n.gid, size, n.mtime, n.nlink, i as u64 + 1, rdev)
        }
        None => (mode_fallback, 0, 0, 0, (mmu::now_ms() / 1000.0) as i64, 1, 0, rdev),
    };
    put(0, &1u64.to_le_bytes());
    put(8, &ino_n.to_le_bytes());
    put(16, &mode.to_le_bytes());
    put(20, &nlink.to_le_bytes());
    put(24, &uid.to_le_bytes());
    put(28, &gid.to_le_bytes());
    put(32, &rdev.to_le_bytes());
    put(48, &size.to_le_bytes());
    put(56, &4096u32.to_le_bytes());
    put(64, &size.div_ceil(512).to_le_bytes());
    for off in [72, 88, 104] {
        put(off, &mtime.to_le_bytes());
    }
    b
}

fn file_stat(k: &Kernel, f: &File) -> [u8; 128] {
    match &f.kind {
        FKind::File { ino, .. } | FKind::Dir { ino, .. } => stat_bytes(k, Some(*ino), 0, 0),
        FKind::PipeR(_) | FKind::PipeW(_) => stat_bytes(k, None, 0o010600, 0),
        FKind::Tty(n) => stat_bytes(k, None, S_IFCHR | 0o620, 0x8800 + *n as u64),
        FKind::EventFd(_) | FKind::Epoll(_) | FKind::Fetch(_) => stat_bytes(k, None, 0o600, 0),
        FKind::Sock(_) | FKind::Pair(..) => stat_bytes(k, None, 0o140777, 0),
        FKind::Dev(_) => stat_bytes(k, None, S_IFCHR | 0o666, 0x103),
    }
}

/// Reads up to `n` bytes from an open file. Ok(None) means it would block.
fn do_read(k: &mut Kernel, f: &FileRef, n: usize) -> Result<Option<Vec<u8>>, i64> {
    let mut f = f.borrow_mut();
    let nonblock = f.flags & O_NONBLOCK != 0;
    if f.flags & O_ACCMODE == 1 {
        return Err(-EBADF);
    }
    match &mut f.kind {
        FKind::File { ino, off } => {
            let d = k.file_data(*ino).ok_or(-EISDIR)?;
            let s = (*off as usize).min(d.len());
            let e = (s + n).min(d.len());
            *off = e as u64;
            Ok(Some(d[s..e].to_vec()))
        }
        FKind::Dir { .. } => Err(-EISDIR),
        FKind::PipeR(pipe) | FKind::Pair(pipe, _) => {
            let mut pp = pipe.borrow_mut();
            if pp.buf.is_empty() {
                if pp.writers == 0 {
                    return Ok(Some(Vec::new()));
                }
                return if nonblock { Err(-EAGAIN) } else { Ok(None) };
            }
            let m = n.min(pp.buf.len());
            Ok(Some(pp.buf.drain(..m).collect()))
        }
        FKind::PipeW(_) => Err(-EBADF),
        FKind::Dev(1) => Ok(Some(Vec::new())),
        FKind::Dev(2) => Ok(Some(vec![0; n])),
        FKind::Dev(4) => Ok(Some((0..n).map(|_| k.random() as u8).collect())),
        FKind::Dev(_) | FKind::Epoll(_) => Ok(Some(Vec::new())),
        FKind::Sock(s) => net::Net::recv(s, n, nonblock, false).map(|r| r.map(|(v, _)| v)),
        FKind::Fetch(fr) => {
            let mut f = fr.borrow_mut();
            if !f.sent {
                f.sent = true;
                let id = k.next_fetch;
                k.next_fetch += 1;
                k.fetches.insert(id, fr.clone());
                k.fetch_queue.push(id);
            }
            let pos = f.pos;
            let Some(r) = &f.resp else { return if nonblock { Err(-EAGAIN) } else { Ok(None) } };
            let chunk = r[pos.min(r.len())..(pos + n).min(r.len())].to_vec();
            f.pos += chunk.len();
            Ok(Some(chunk))
        }
        FKind::EventFd(c) => {
            if n < 8 {
                return Err(-EINVAL);
            }
            let mut c = c.borrow_mut();
            if *c == 0 {
                return if nonblock { Err(-EAGAIN) } else { Ok(None) };
            }
            let v = std::mem::take(&mut *c);
            Ok(Some(v.to_le_bytes().to_vec()))
        }
        FKind::Tty(t) => match k.ttys[*t].read(n) {
            Some(v) => Ok(Some(v)),
            None if nonblock => Err(-EAGAIN),
            None => Ok(None),
        },
    }
}

fn do_write(k: &mut Kernel, p: &Proc, f: &FileRef, data: &[u8]) -> Result<usize, i64> {
    let mut f = f.borrow_mut();
    if f.flags & O_ACCMODE == 0 && !matches!(f.kind, FKind::PipeW(_) | FKind::Dev(_) | FKind::Fetch(_) | FKind::Sock(_)) {
        return Err(-EBADF);
    }
    let append = f.flags & O_APPEND != 0;
    match &mut f.kind {
        FKind::File { ino, off } => {
            let now = (mmu::now_ms() / 1000.0) as i64;
            let node = &mut k.fs.nodes[*ino];
            node.mtime = now;
            let Kind::File(d) = &mut node.kind else { return Err(-EISDIR) };
            if append {
                *off = d.len() as u64;
            }
            let s = *off as usize;
            if d.len() < s + data.len() {
                d.resize(s + data.len(), 0);
            }
            d[s..s + data.len()].copy_from_slice(data);
            *off += data.len() as u64;
            Ok(data.len())
        }
        FKind::PipeW(pipe) | FKind::Pair(_, pipe) => {
            let mut pp = pipe.borrow_mut();
            if pp.readers == 0 {
                k.signal(p.pid, 13);
                return Err(-EPIPE);
            }
            pp.buf.extend(data); // shortcut: unbounded pipe buffer, writers never block
            Ok(data.len())
        }
        FKind::Tty(t) => {
            k.ttys[*t].write(data);
            Ok(data.len())
        }
        FKind::Dev(_) => Ok(data.len()),
        FKind::Sock(s) => {
            let r = k.net.send(s, data, None);
            if r == Err(-EPIPE) {
                k.signal(p.pid, 13);
            }
            r
        }
        FKind::Fetch(fr) => {
            let mut f = fr.borrow_mut();
            if f.sent {
                return Err(-EINVAL); // the request is already on its way
            }
            f.req.extend_from_slice(data);
            Ok(data.len())
        }
        FKind::EventFd(c) => {
            if data.len() < 8 {
                return Err(-EINVAL);
            }
            *c.borrow_mut() += u64::from_le_bytes(data[..8].try_into().unwrap());
            Ok(8)
        }
        _ => Err(-EBADF),
    }
}

fn readable(k: &Kernel, f: &File) -> bool {
    match &f.kind {
        FKind::PipeR(pp) | FKind::Pair(pp, _) => {
            let pp = pp.borrow();
            !pp.buf.is_empty() || pp.writers == 0
        }
        FKind::Tty(t) => k.ttys[*t].readable(),
        FKind::EventFd(c) => *c.borrow() > 0,
        FKind::Sock(s) => net::Net::readable(&s.borrow()),
        FKind::Fetch(f) => { let f = f.borrow(); !f.sent || f.resp.is_some() } // unsent: let the read happen, it sends
        _ => true,
    }
}

/// Blocks until `deadline_ms` (absolute), or returns Ret(-EINTR) on a signal.
fn sleep_until(k: &Kernel, p: &mut Proc, deadline: f64) -> R {
    let d = *p.deadline.get_or_insert(deadline);
    if mmu::now_ms() >= d {
        p.deadline = None;
        return Ret(0);
    }
    if let Some(e) = k.interrupted(p) {
        p.deadline = None;
        return Ret(e);
    }
    Block
}

fn ts_ms(a: u64) -> f64 {
    ld::<i64>(a) as f64 * 1000.0 + ld::<i64>(a + 8) as f64 / 1e6
}

fn put_ts(a: u64, ms: f64) {
    st(a, (ms / 1000.0).floor() as i64);
    st(a + 8, ((ms % 1000.0) * 1e6) as i64);
}

fn unlink(k: &mut Kernel, dir: Ino, name: &[u8], rmdir: bool) -> i64 {
    let Some(&ino) = k.fs.entries(dir).and_then(|e| e.get(name)) else { return -fs::ENOENT };
    let is_dir = k.fs.is_dir(ino);
    if rmdir && !is_dir {
        return -ENOTDIR;
    }
    if !rmdir && is_dir {
        return -EISDIR;
    }
    if is_dir && !k.fs.entries(ino).unwrap().is_empty() {
        return -ENOTEMPTY;
    }
    k.fs.entries_mut(dir).unwrap().remove(name);
    let n = &mut k.fs.nodes[ino];
    n.nlink = n.nlink.saturating_sub(1);
    if n.nlink == 0 {
        if let Kind::File(d) = &mut n.kind {
            *d = Vec::new(); // shortcut: data freed at last unlink even if still open
        }
    }
    0
}

fn fork(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> i64 {
    let flags = a[0];
    let thread = flags & 0x10000 != 0; // CLONE_THREAD
    if thread && flags & 0x100 == 0 {
        return -EINVAL; // threads must share the address space (CLONE_VM)
    }
    let pid = k.next_pid;
    k.next_pid += 1;
    let mut cpu = p.cpu.clone();
    cpu.x[0] = 0;
    cpu.excl = None;
    if a[1] != 0 {
        cpu.x[31] = a[1];
    }
    if flags & 0x80000 != 0 {
        cpu.tpidr = a[3]; // CLONE_SETTLS
    }
    let mut child = Proc::new(pid, p.tty, p.cwd);
    child.cpu = cpu;
    child.pgid = p.pgid;
    child.sid = p.sid;
    child.umask = p.umask;
    child.mask = p.mask;
    child.cmdline = p.cmdline.clone();
    child.exe = p.exe.clone();
    if thread {
        child.tgid = p.tgid;
        child.ppid = p.ppid;
        child.mm = p.mm.clone();
        child.fds = p.fds.clone();
        child.sig = p.sig.clone();
    } else {
        // fork, and vfork/posix_spawn (CLONE_VM without a thread): a copy
        child.ppid = p.tgid;
        child.mm = Shared::new((*p.mm).clone());
        child.fds = Shared::new((*p.fds).clone());
        child.sig = Shared::new(*p.sig);
    }
    if flags & 0x0020_0000 != 0 {
        child.clear_tid = a[4]; // CLONE_CHILD_CLEARTID
    }
    if flags & 0x0100_0000 != 0 {
        // CLONE_CHILD_SETTID: written in the child's address space
        mmu::set_current(&mut child.mm);
        st(a[4], pid);
        mmu::set_current(&mut p.mm);
    }
    if flags & 0x0010_0000 != 0 {
        st(a[2], pid); // CLONE_PARENT_SETTID
    }
    k.procs.insert(pid, child);
    pid as i64
}

const ETIMEDOUT: i64 = 110;

fn futex(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let key = (p.mm.id(), a[0]);
    match a[1] & 0x7f {
        0 | 9 => {
            // FUTEX_WAIT, FUTEX_WAIT_BITSET (absolute timeout)
            if p.futex == Some(key) {
                if p.woken {
                    p.futex = None;
                    p.woken = false;
                    p.deadline = None;
                    return Ret(0);
                }
                if p.deadline.is_some_and(|d| mmu::now_ms() >= d) {
                    p.futex = None;
                    p.deadline = None;
                    return Ret(-ETIMEDOUT);
                }
                if let Some(e) = k.interrupted(p) {
                    p.futex = None;
                    p.deadline = None;
                    return Ret(e);
                }
                return Block;
            }
            if ld::<u32>(a[0]) != a[2] as u32 {
                return Ret(-EAGAIN);
            }
            p.futex = Some(key);
            p.woken = false;
            p.deadline = (a[3] != 0).then(|| if a[1] & 0x7f == 9 { ts_ms(a[3]) } else { mmu::now_ms() + ts_ms(a[3]) });
            Block
        }
        1 | 10 => Ret(k.futex_wake(key.0, a[0], a[2] as usize) as i64), // FUTEX_WAKE, FUTEX_WAKE_BITSET
        3 | 4 => {
            // FUTEX_REQUEUE, FUTEX_CMP_REQUEUE: wake val, move up to val2 waiters to uaddr2
            if a[1] & 0x7f == 4 && ld::<u32>(a[0]) != a[5] as u32 {
                return Ret(-EAGAIN);
            }
            let woke = k.futex_wake(key.0, a[0], a[2] as usize);
            let mut moved = 0;
            for t in k.procs.values_mut() {
                if moved >= a[3] as usize {
                    break;
                }
                if t.futex == Some(key) && !t.woken {
                    t.futex = Some((key.0, a[4]));
                    moved += 1;
                }
            }
            Ret((woke + moved) as i64)
        }
        _ => Ret(-ENOSYS),
    }
}

/// epoll_pwait: level-triggered readiness of the registered fds.
fn epoll_wait(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let Ok(f) = get(p, a[0]) else { return Ret(-EBADF) };
    let FKind::Epoll(set) = &f.borrow().kind else { return Ret(-EINVAL) };
    let max = (a[2] as i32).clamp(1, 1024) as usize;
    let mut out = Vec::new();
    for (&fd, &(events, data)) in set.borrow().iter() {
        if out.len() >= max {
            break;
        }
        let Ok(t) = get(p, fd as u64) else { continue };
        let t = t.borrow();
        let mut rev = 0u32;
        if events & 1 != 0 && readable(k, &t) {
            rev |= 1;
        }
        if events & 4 != 0 {
            rev |= 4;
        }
        if let FKind::PipeR(pp) = &t.kind {
            if pp.borrow().writers == 0 {
                rev |= 0x10; // EPOLLHUP
            }
        }
        if rev != 0 {
            out.push((rev, data));
        }
    }
    if !out.is_empty() {
        p.deadline = None;
        for (i, (ev, data)) in out.iter().enumerate() {
            st(a[1] + 16 * i as u64, *ev as u64);
            st(a[1] + 16 * i as u64 + 8, *data);
        }
        return Ret(out.len() as i64);
    }
    match a[3] as i32 {
        0 => Ret(0),
        t if t > 0 => {
            let now = mmu::now_ms();
            sleep_until(k, p, now + t as f64)
        }
        _ => match k.interrupted(p) {
            Some(e) => Ret(e),
            None => Block,
        },
    }
}

/// rt_sigtimedwait: take a pending signal from `set`, or wait for one.
fn sigtimedwait(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let set = ld::<u64>(a[0]);
    let pend = k.pending.get(&p.pid).copied().unwrap_or(0) & set;
    if pend != 0 {
        let sig = pend.trailing_zeros() + 1;
        *k.pending.get_mut(&p.pid).unwrap() &= !(1 << (sig - 1));
        p.deadline = None;
        if a[1] != 0 {
            let mut info = [0u8; 128];
            info[..4].copy_from_slice(&sig.to_le_bytes());
            copy_out(a[1], &info);
        }
        return Ret(sig as i64);
    }
    if a[2] != 0 {
        let now = mmu::now_ms();
        return match sleep_until(k, p, now + ts_ms(a[2])) {
            Ret(0) => Ret(-EAGAIN),
            r => r,
        };
    }
    match k.interrupted(p) {
        Some(e) => Ret(e),
        None => Block,
    }
}

/// timer_create / timer_settime / timer_gettime / timer_delete.
fn timer(k: &mut Kernel, p: &mut Proc, nr: u64, a: [u64; 6]) -> i64 {
    match nr {
        107 => {
            let (sig, notify, tid) = if a[1] == 0 { (14, 0, p.tgid) } else { (ld::<i32>(a[1] + 8) as u32, ld::<i32>(a[1] + 12), ld::<i32>(a[1] + 16)) };
            let target = match notify {
                0 | 1 => p.tgid,      // SIGEV_SIGNAL, SIGEV_NONE
                4 => tid,             // SIGEV_THREAD_ID
                _ => return -EINVAL,
            };
            let id = k.next_timer;
            k.next_timer += 1;
            k.timers.push(Timer { id, tid: target, sig: if notify == 1 { 0 } else { sig }, at: None, interval: 0.0 });
            st(a[2], id);
            0
        }
        108 | 110 => {
            let Some(t) = k.timers.iter_mut().find(|t| t.id == a[0] as i32) else { return -EINVAL };
            let now = mmu::now_ms();
            let old = if nr == 108 { a[1] } else { a[3] };
            if old != 0 {
                put_ts(old, t.interval);
                put_ts(old + 16, t.at.map_or(0.0, |at| (at - now).max(0.0)));
            }
            if nr == 110 {
                t.interval = ts_ms(a[2]);
                let v = ts_ms(a[2] + 16);
                t.at = if v == 0.0 { None } else if a[1] & 1 != 0 { Some(v) } else { Some(now + v) };
            }
            0
        }
        109 => 0,
        _ => {
            k.timers.retain(|t| t.id != a[0] as i32);
            0
        }
    }
}

fn wait4(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let want = a[0] as i32;
    let matches = |c: &Proc| {
        c.ppid == p.tgid
            && c.pid == c.tgid
            && match want {
                -1 => true,
                0 => c.pgid == p.pgid,
                w if w > 0 => c.pid == w,
                w => c.pgid == -w,
            }
    };
    let mut any = false;
    let mut zombie = None;
    for c in k.procs.values() {
        if matches(c) {
            any = true;
            if c.zombie.is_some() {
                zombie = Some(c.pid);
                break;
            }
        }
    }
    if !any {
        return Ret(-ECHILD);
    }
    if let Some(pid) = zombie {
        let c = k.procs.remove(&pid).unwrap();
        let ws = c.zombie.unwrap();
        let status = if ws & 0x10000 != 0 { (ws & 0xff) << 8 } else { ws & 0x7f };
        if a[1] != 0 {
            st(a[1], status);
        }
        if a[3] != 0 {
            copy_out(a[3], &[0u8; 144]); // rusage: no CPU accounting
        }
        return Ret(pid as i64);
    }
    if a[2] & 1 != 0 {
        return Ret(0); // WNOHANG
    }
    match k.interrupted(p) {
        Some(e) => Ret(e),
        None => Block,
    }
}

fn poll(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let n = a[1] as usize;
    let mut ready = 0;
    for i in 0..n {
        let e = a[0] + 8 * i as u64;
        let fd = ld::<i32>(e);
        let events = ld::<i16>(e + 4);
        let mut rev: i16 = 0;
        if fd >= 0 {
            match get(p, fd as u64) {
                Ok(f) => {
                    let f = f.borrow();
                    if events & 1 != 0 && readable(k, &f) {
                        rev |= 1;
                    }
                    if events & 4 != 0 {
                        rev |= 4;
                    }
                    if let FKind::PipeR(pp) = &f.kind {
                        if pp.borrow().writers == 0 {
                            rev |= 0x10; // POLLHUP
                        }
                    }
                }
                Err(_) => rev = 0x20, // POLLNVAL
            }
        }
        st(e + 6, rev);
        if rev != 0 {
            ready += 1;
        }
    }
    if ready > 0 {
        p.deadline = None;
        return Ret(ready);
    }
    if a[2] != 0 {
        let ms = ts_ms(a[2]);
        if ms <= 0.0 {
            return Ret(0);
        }
        let now = mmu::now_ms();
        return sleep_until(k, p, now + ms);
    }
    match k.interrupted(p) {
        Some(e) => Ret(e),
        None => Block,
    }
}

fn select(k: &mut Kernel, p: &mut Proc, a: [u64; 6]) -> R {
    let n = (a[0] as usize).min(1024);
    let words = n.div_ceil(64);
    let get_set = |ptr: u64| -> Vec<u64> { if ptr == 0 { vec![0; words] } else { (0..words).map(|w| ld::<u64>(ptr + 8 * w as u64)).collect() } };
    let (rs, ws) = (get_set(a[1]), get_set(a[2]));
    let (mut ro, mut wo) = (vec![0u64; words], vec![0u64; words]);
    let mut count = 0;
    for fd in 0..n {
        let (w, b) = (fd / 64, 1u64 << (fd % 64));
        if (rs[w] | ws[w]) & b == 0 {
            continue;
        }
        let Ok(f) = get(p, fd as u64) else { return Ret(-EBADF) };
        if rs[w] & b != 0 && readable(k, &f.borrow()) {
            ro[w] |= b;
            count += 1;
        }
        if ws[w] & b != 0 {
            wo[w] |= b;
            count += 1;
        }
    }
    if count > 0 || (a[4] != 0 && ts_ms(a[4]) <= 0.0) {
        p.deadline = None;
        for (ptr, v) in [(a[1], &ro), (a[2], &wo), (a[3], &vec![0; words])] {
            if ptr != 0 {
                for (k2, x) in v.iter().enumerate() {
                    st(ptr + 8 * k2 as u64, *x);
                }
            }
        }
        return Ret(count);
    }
    if a[4] != 0 {
        let now = mmu::now_ms();
        let r = sleep_until(k, p, now + ts_ms(a[4]));
        if let Ret(0) = r {
            for ptr in [a[1], a[2], a[3]] {
                if ptr != 0 {
                    for w in 0..words {
                        st(ptr + 8 * w as u64, 0u64);
                    }
                }
            }
        }
        return r;
    }
    match k.interrupted(p) {
        Some(e) => Ret(e),
        None => Block,
    }
}

fn openat(k: &mut Kernel, p: &mut Proc, dirfd: u64, path: &[u8], flags: u64, mode: u64) -> i64 {
    let base = match dir_base(p, dirfd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    if path.is_empty() {
        return -fs::ENOENT;
    }
    let ino = match k.fs.resolve(base, path, flags & O_NOFOLLOW == 0) {
        Ok(i) => {
            if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                return -EEXIST;
            }
            i
        }
        Err(fs::ENOENT) if flags & O_CREAT != 0 => match k.fs.resolve_parent(base, path) {
            Ok((d, name)) => {
                let now = (mmu::now_ms() / 1000.0) as i64;
                k.fs.add(d, &name, Kind::File(Vec::new()), S_IFREG | (mode as u32 & !p.umask & 0o7777), now)
            }
            Err(e) => return -e,
        },
        Err(e) => return -e,
    };
    let write = flags & O_ACCMODE != 0;
    let kind = match &mut k.fs.nodes[ino].kind {
        Kind::Dir(_) if write => return -EISDIR,
        Kind::Dir(_) => FKind::Dir { ino, pos: 0 },
        _ if flags & O_DIRECTORY != 0 => return -ENOTDIR,
        Kind::File(d) => {
            if flags & O_TRUNC != 0 && write {
                d.clear();
            }
            FKind::File { ino, off: 0 }
        }
        Kind::Dev(3) => match p.tty {
            Some(t) => FKind::Tty(t),
            None => return -6, // ENXIO: no controlling terminal
        },
        Kind::Dev(5) => FKind::Tty(0),
        Kind::Dev(6) => FKind::Fetch(Default::default()),
        Kind::Dev(id) => FKind::Dev(*id),
        Kind::Link(_) if flags & O_PATH != 0 => FKind::File { ino, off: 0 },
        Kind::Link(_) => return -fs::ELOOP,
    };
    alloc_fd(p, new_file(kind, flags & !(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC)), flags & O_CLOEXEC != 0, 0)
}

fn getdents(k: &Kernel, f: &FileRef, buf: u64, size: usize) -> i64 {
    let mut f = f.borrow_mut();
    let FKind::Dir { ino, pos } = &mut f.kind else { return -ENOTDIR };
    let dir = *ino;
    let mut list: Vec<(Vec<u8>, Ino)> = vec![(b".".to_vec(), dir), (b"..".to_vec(), k.fs.nodes[dir].parent)];
    list.extend(k.fs.entries(dir).unwrap().iter().map(|(n, &i)| (n.clone(), i)));
    let mut out = Vec::new();
    while *pos < list.len() {
        let (name, i) = &list[*pos];
        let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
        if out.len() + reclen > size {
            break;
        }
        let typ = match k.fs.nodes[*i].mode & S_IFMT {
            S_IFDIR => 4,
            S_IFLNK => 10,
            S_IFCHR => 2,
            _ => 8,
        };
        let mut rec = vec![0u8; reclen];
        rec[0..8].copy_from_slice(&(*i as u64 + 1).to_le_bytes());
        rec[8..16].copy_from_slice(&(*pos as u64 + 1).to_le_bytes());
        rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        rec[18] = typ;
        rec[19..19 + name.len()].copy_from_slice(name);
        out.extend(rec);
        *pos += 1;
    }
    if out.is_empty() && *pos < list.len() {
        return -EINVAL;
    }
    copy_out(buf, &out);
    out.len() as i64
}

fn tty_ioctl(k: &mut Kernel, p: &mut Proc, n: usize, req: u64, arg: u64) -> i64 {
    match req {
        0x540e => p.tty = Some(n), // TIOCSCTTY
        0x5422 => p.tty = None,    // TIOCNOTTY
        0x5401 => copy_out(arg, &k.ttys[n].termios),                        // TCGETS
        0x5402..=0x5404 => k.ttys[n].termios.copy_from_slice(&copy_in(arg, 36)), // TCSETS[WF]
        0x540f => st(arg, k.ttys[n].fg),                                    // TIOCGPGRP
        0x5410 => k.ttys[n].fg = ld::<i32>(arg),                            // TIOCSPGRP
        0x5413 => copy_out(arg, &[k.ttys[n].rows.to_le_bytes(), k.ttys[n].cols.to_le_bytes(), [0; 2], [0; 2]].concat()), // TIOCGWINSZ
        0x5414 => {
            k.ttys[n].rows = ld::<u16>(arg);
            k.ttys[n].cols = ld::<u16>(arg + 2);
        }
        0x541b => st(arg, k.ttys[n].pending() as i32), // FIONREAD
        0x5429 => st(arg, p.sid),                  // TIOCGSID
        0x540a | 0x540b | 0x5421 => {} // TCXONC, TCFLSH, FIONBIO
        _ => return -EINVAL,
    }
    0
}

/// Handles the SVC just executed.
pub fn syscall(k: &mut Kernel, p: &mut Proc) -> Outcome {
    let a: [u64; 6] = p.cpu.x[..6].try_into().unwrap();
    let r = dispatch(k, p, p.cpu.x[8], a);
    #[cfg(not(target_arch = "wasm32"))]
    if std::env::var_os("UNLINUX_TRACE").is_some() {
        let res = match &r { Ret(v) => v.to_string(), Block => "block".into(), NoRet => "-".into(), Yield => "yield".into() };
        eprintln!("[{}] {}({:#x}, {:#x}, {:#x}, {:#x}) = {res}", p.pid, p.cpu.x[8], a[0], a[1], a[2], a[3]);
    }
    match r {
        Ret(v) => {
            p.cpu.x[0] = v as u64;
            Outcome::Done
        }
        Block => Outcome::Block,
        NoRet => Outcome::Done,
        Yield => {
            p.cpu.x[0] = 0;
            Outcome::Yield
        }
    }
}

fn dispatch(k: &mut Kernel, p: &mut Proc, nr: u64, a: [u64; 6]) -> R {
    let now_s = || (mmu::now_ms() / 1000.0) as i64;
    macro_rules! tryr {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Ret(e),
            }
        };
    }
    Ret(match nr {
        17 => {
            let mut path = k.fs.path_of(p.cwd);
            path.push(0);
            if path.len() > a[1] as usize {
                -ERANGE
            } else {
                copy_out(a[0], &path);
                path.len() as i64
            }
        }
        23 => {
            let f = tryr!(get(p, a[0]));
            alloc_fd(p, f, false, 0)
        }
        24 => {
            let f = tryr!(get(p, a[0]));
            if a[0] == a[1] {
                -EINVAL
            } else if a[1] >= 1024 {
                -EBADF
            } else {
                let n = a[1] as usize;
                if p.fds.len() <= n {
                    p.fds.resize(n + 1, None);
                }
                p.fds[n] = Some(Fd { file: f, cloexec: a[2] & O_CLOEXEC != 0 });
                n as i64
            }
        }
        25 => {
            let fd = a[0] as usize;
            let f = tryr!(get(p, a[0]));
            match a[1] {
                0 | 1030 => alloc_fd(p, f, a[1] == 1030, a[2] as usize),
                1 => p.fds[fd].as_ref().unwrap().cloexec as i64,
                2 => {
                    p.fds[fd].as_mut().unwrap().cloexec = a[2] & 1 != 0;
                    0
                }
                3 => f.borrow().flags as i64,
                4 => {
                    let mut f = f.borrow_mut();
                    f.flags = (f.flags & !(O_APPEND | O_NONBLOCK)) | (a[2] & (O_APPEND | O_NONBLOCK));
                    0
                }
                _ => 0, // locks and the rest: nobody else to contend with
            }
        }
        29 => {
            let f = tryr!(get(p, a[0]));
            let tty = match f.borrow().kind {
                FKind::Tty(n) => Some(n),
                _ => None,
            };
            if let (FKind::Sock(s), 0x541b) = (&f.borrow().kind, a[1]) {
                st(a[2], s.borrow().rx.len() as i32); // FIONREAD
                return Ret(0);
            }
            match tty {
                Some(n) => tty_ioctl(k, p, n, a[1], a[2]),
                None if a[1] == 0x5421 => 0,
                None => -ENOTTY,
            }
        }
        33 => -EPERM, // mknodat
        34 => {
            let base = tryr!(dir_base(p, a[0]));
            let (d, name) = tryr!(k.fs.resolve_parent(base, &read_cstr(a[1])).map_err(|e| -e));
            if k.fs.entries(d).unwrap().contains_key(&name) {
                -EEXIST
            } else {
                let mode = S_IFDIR | (a[2] as u32 & !p.umask & 0o7777);
                k.fs.add(d, &name, Kind::Dir(Default::default()), mode, now_s());
                0
            }
        }
        35 => {
            let base = tryr!(dir_base(p, a[0]));
            let (d, name) = tryr!(k.fs.resolve_parent(base, &read_cstr(a[1])).map_err(|e| -e));
            unlink(k, d, &name, a[2] & 0x200 != 0)
        }
        36 => {
            let target = read_cstr(a[0]);
            let base = tryr!(dir_base(p, a[1]));
            let (d, name) = tryr!(k.fs.resolve_parent(base, &read_cstr(a[2])).map_err(|e| -e));
            if k.fs.entries(d).unwrap().contains_key(&name) {
                -EEXIST
            } else {
                k.fs.add(d, &name, Kind::Link(target), S_IFLNK | 0o777, now_s());
                0
            }
        }
        37 => {
            let b1 = tryr!(dir_base(p, a[0]));
            let src = tryr!(k.fs.resolve(b1, &read_cstr(a[1]), a[4] & 0x400 != 0).map_err(|e| -e));
            let b2 = tryr!(dir_base(p, a[2]));
            let (d, name) = tryr!(k.fs.resolve_parent(b2, &read_cstr(a[3])).map_err(|e| -e));
            if k.fs.is_dir(src) {
                -EPERM
            } else if k.fs.entries(d).unwrap().contains_key(&name) {
                -EEXIST
            } else {
                k.fs.link(d, &name, src);
                0
            }
        }
        38 | 276 => {
            let b1 = tryr!(dir_base(p, a[0]));
            let (d1, n1) = tryr!(k.fs.resolve_parent(b1, &read_cstr(a[1])).map_err(|e| -e));
            let b2 = tryr!(dir_base(p, a[2]));
            let (d2, n2) = tryr!(k.fs.resolve_parent(b2, &read_cstr(a[3])).map_err(|e| -e));
            let Some(&ino) = k.fs.entries(d1).unwrap().get(&n1) else { return Ret(-fs::ENOENT) };
            if let Some(&old) = k.fs.entries(d2).unwrap().get(&n2) {
                if old == ino {
                    return Ret(0);
                }
                if k.fs.is_dir(old) && !k.fs.entries(old).unwrap().is_empty() {
                    return Ret(-ENOTEMPTY);
                }
            }
            k.fs.entries_mut(d1).unwrap().remove(&n1);
            k.fs.entries_mut(d2).unwrap().insert(n2, ino);
            if k.fs.is_dir(ino) {
                k.fs.nodes[ino].parent = d2;
            }
            0
        }
        43 | 44 => {
            let mut b = [0u8; 120];
            b[0..8].copy_from_slice(&0x0102_1994u64.to_le_bytes()); // tmpfs magic
            b[8..16].copy_from_slice(&4096u64.to_le_bytes());
            for off in [16, 24, 32] {
                b[off..off + 8].copy_from_slice(&(1u64 << 18).to_le_bytes());
            }
            b[64..72].copy_from_slice(&255u64.to_le_bytes());
            copy_out(a[1], &b);
            0
        }
        45 | 46 => {
            let ino = if nr == 46 {
                match &get(p, a[0]).map(|f| f.borrow().kind_ino()) {
                    Ok(Some(i)) => *i,
                    _ => return Ret(-EINVAL),
                }
            } else {
                tryr!(k.fs.resolve(p.cwd, &read_cstr(a[0]), true).map_err(|e| -e))
            };
            match &mut k.fs.nodes[ino].kind {
                Kind::File(d) => {
                    d.resize(a[1] as usize, 0);
                    0
                }
                _ => -EINVAL,
            }
        }
        47 => 0, // fallocate
        48 | 439 => {
            let base = tryr!(dir_base(p, a[0]));
            match k.fs.resolve(base, &read_cstr(a[1]), a[3] & 0x100 == 0) {
                Ok(i) if a[2] & 1 != 0 && k.fs.nodes[i].mode & 0o111 == 0 && !k.fs.is_dir(i) => -EACCES,
                Ok(_) => 0,
                Err(e) => -e,
            }
        }
        49 | 50 => {
            let ino = if nr == 49 {
                tryr!(k.fs.resolve(p.cwd, &read_cstr(a[0]), true).map_err(|e| -e))
            } else {
                tryr!(dir_base(p, a[0]))
            };
            if !k.fs.is_dir(ino) {
                -ENOTDIR
            } else {
                p.cwd = ino;
                0
            }
        }
        51 => -EPERM, // chroot
        52 | 53 | 54 | 55 => {
            // fchmod, fchmodat, fchownat, fchown
            let ino = match nr {
                52 | 55 => match get(p, a[0]).map(|f| f.borrow().kind_ino()) {
                    Ok(Some(i)) => i,
                    Ok(None) => return Ret(0),
                    Err(e) => return Ret(e),
                },
                _ => {
                    let base = tryr!(dir_base(p, a[0]));
                    let follow = nr == 53 || a[4] & 0x100 == 0;
                    tryr!(k.fs.resolve(base, &read_cstr(a[1]), follow).map_err(|e| -e))
                }
            };
            let n = &mut k.fs.nodes[ino];
            match nr {
                52 => n.mode = (n.mode & S_IFMT) | (a[1] as u32 & 0o7777),
                53 => n.mode = (n.mode & S_IFMT) | (a[2] as u32 & 0o7777),
                54 => {
                    if a[2] as i32 != -1 {
                        n.uid = a[2] as u32;
                    }
                    if a[3] as i32 != -1 {
                        n.gid = a[3] as u32;
                    }
                }
                _ => {
                    if a[1] as i32 != -1 {
                        n.uid = a[1] as u32;
                    }
                    if a[2] as i32 != -1 {
                        n.gid = a[2] as u32;
                    }
                }
            }
            0
        }
        56 => {
            let path = read_cstr(a[1]);
            openat(k, p, a[0], &path, a[2], a[3])
        }
        57 => match p.fds.get_mut(a[0] as i32 as usize) {
            Some(f @ Some(_)) => {
                *f = None;
                0
            }
            _ => -EBADF,
        },
        59 => {
            let pipe = Rc::new(RefCell::new(Pipe { readers: 1, writers: 1, ..Default::default() }));
            let fl = a[1] & O_NONBLOCK;
            let r = alloc_fd(p, new_file(FKind::PipeR(pipe.clone()), fl), a[1] & O_CLOEXEC != 0, 0);
            let w = alloc_fd(p, new_file(FKind::PipeW(pipe), fl | 1), a[1] & O_CLOEXEC != 0, 0);
            st(a[0], r as i32);
            st(a[0] + 4, w as i32);
            0
        }
        61 => {
            let f = tryr!(get(p, a[0]));
            getdents(k, &f, a[1], a[2] as usize)
        }
        62 => {
            let f = tryr!(get(p, a[0]));
            let mut f = f.borrow_mut();
            match &mut f.kind {
                FKind::File { ino, off } => {
                    let len = k.file_data(*ino).map_or(0, |d| d.len()) as i64;
                    let n = match a[2] {
                        0 => a[1] as i64,
                        1 => *off as i64 + a[1] as i64,
                        2 => len + a[1] as i64,
                        _ => return Ret(-EINVAL),
                    };
                    if n < 0 {
                        -EINVAL
                    } else {
                        *off = n as u64;
                        n
                    }
                }
                FKind::Dir { pos, .. } => {
                    *pos = a[1] as usize;
                    a[1] as i64
                }
                _ => -ESPIPE,
            }
        }
        63 | 65 => {
            let f = tryr!(get(p, a[0]));
            let iov: Vec<(u64, usize)> = if nr == 63 { vec![(a[1], a[2] as usize)] } else { (0..a[2]).map(|i| (ld::<u64>(a[1] + 16 * i), ld::<u64>(a[1] + 16 * i + 8) as usize)).collect() };
            let mut total = 0usize;
            for (base, len) in iov {
                match do_read(k, &f, len) {
                    Ok(Some(v)) => {
                        copy_out(base, &v);
                        total += v.len();
                        if v.len() < len {
                            break;
                        }
                    }
                    Ok(None) if total == 0 => {
                        return match k.interrupted(p) {
                            Some(e) => Ret(e),
                            None => Block,
                        }
                    }
                    Ok(None) => break,
                    Err(e) if total == 0 => return Ret(e),
                    Err(_) => break,
                }
            }
            total as i64
        }
        64 | 66 => {
            let f = tryr!(get(p, a[0]));
            let iov: Vec<(u64, usize)> = if nr == 64 { vec![(a[1], a[2] as usize)] } else { (0..a[2]).map(|i| (ld::<u64>(a[1] + 16 * i), ld::<u64>(a[1] + 16 * i + 8) as usize)).collect() };
            let mut total = 0usize;
            for (base, len) in iov {
                match do_write(k, p, &f, &copy_in(base, len)) {
                    Ok(n) => total += n,
                    Err(e) if total == 0 => return Ret(e),
                    Err(_) => break,
                }
            }
            total as i64
        }
        67 | 68 => {
            let f = tryr!(get(p, a[0]));
            let saved = match &f.borrow().kind {
                FKind::File { off, .. } => *off,
                _ => return Ret(-ESPIPE),
            };
            let set = |off: u64| {
                if let FKind::File { off: o, .. } = &mut f.borrow_mut().kind {
                    *o = off;
                }
            };
            set(a[3]);
            let r = if nr == 67 {
                match do_read(k, &f, a[2] as usize) {
                    Ok(Some(v)) => {
                        copy_out(a[1], &v);
                        v.len() as i64
                    }
                    Ok(None) => 0,
                    Err(e) => e,
                }
            } else {
                match do_write(k, p, &f, &copy_in(a[1], a[2] as usize)) {
                    Ok(n) => n as i64,
                    Err(e) => e,
                }
            };
            set(saved);
            r
        }
        72 => return select(k, p, a),
        73 => return poll(k, p, a),
        78 => {
            let path = read_cstr(a[1]);
            if path == b"/proc/self/exe" {
                let n = p.exe.len().min(a[3] as usize);
                copy_out(a[2], &p.exe[..n]);
                return Ret(n as i64);
            }
            let base = tryr!(dir_base(p, a[0]));
            let ino = tryr!(k.fs.resolve(base, &path, false).map_err(|e| -e));
            match &k.fs.nodes[ino].kind {
                Kind::Link(t) => {
                    let n = t.len().min(a[3] as usize);
                    copy_out(a[2], &t[..n]);
                    n as i64
                }
                _ => -EINVAL,
            }
        }
        79 | 80 => {
            let b = if nr == 80 {
                let f = tryr!(get(p, a[0]));
                file_stat(k, &f.borrow())
            } else {
                let path = read_cstr(a[1]);
                if path.is_empty() && a[3] & 0x1000 != 0 {
                    let f = tryr!(get(p, a[0]));
                    file_stat(k, &f.borrow())
                } else {
                    let base = tryr!(dir_base(p, a[0]));
                    let ino = tryr!(k.fs.resolve(base, &path, a[3] & 0x100 == 0).map_err(|e| -e));
                    stat_bytes(k, Some(ino), 0, 0)
                }
            };
            copy_out(if nr == 80 { a[1] } else { a[2] }, &b);
            0
        }
        81..=83 => 0, // sync, fsync, fdatasync
        88 => 0,      // utimensat
        93 => {
            k.exit_thread(p, 0x10000 | (a[0] as i32 & 0xff));
            return NoRet;
        }
        94 => {
            k.exit(p, 0x10000 | (a[0] as i32 & 0xff));
            return NoRet;
        }
        96 => {
            p.clear_tid = a[0];
            p.pid as i64
        }
        98 => return futex(k, p, a),
        99 => 0, // set_robust_list
        19 => {
            // eventfd2
            let file = new_file(FKind::EventFd(Rc::new(RefCell::new(a[0]))), 2 | (a[1] & O_NONBLOCK));
            alloc_fd(p, file, a[1] & O_CLOEXEC != 0, 0)
        }
        20 => {
            let file = new_file(FKind::Epoll(Default::default()), 2);
            alloc_fd(p, file, a[0] & O_CLOEXEC != 0, 0)
        }
        21 => {
            let f = tryr!(get(p, a[0]));
            let FKind::Epoll(set) = &f.borrow().kind else { return Ret(-EINVAL) };
            let fd = a[2] as i32;
            if get(p, fd as u64).is_err() {
                return Ret(-EBADF);
            }
            let mut set = set.borrow_mut();
            match a[1] {
                1 if set.contains_key(&fd) => -EEXIST,
                1 | 3 => {
                    set.insert(fd, (ld::<u32>(a[3]), ld::<u64>(a[3] + 8)));
                    0
                }
                2 => {
                    set.remove(&fd);
                    0
                }
                _ => -EINVAL,
            }
        }
        22 => return epoll_wait(k, p, a),
        90 => {
            if a[1] != 0 {
                copy_out(a[1], &[0u8; 24]); // capget: no capabilities to report
            }
            0
        }
        107..=111 => timer(k, p, nr, a),
        137 => return sigtimedwait(k, p, a),
        101 | 115 => {
            let (req, abs) = if nr == 101 { (a[0], false) } else { (a[2], a[1] & 1 != 0) };
            let ms = ts_ms(req);
            let now = mmu::now_ms();
            return sleep_until(k, p, if abs { ms } else { now + ms });
        }
        113 | 114 => {
            if a[1] != 0 {
                if nr == 114 { put_ts(a[1], 0.001) } else { put_ts(a[1], mmu::now_ms()) }
            }
            0
        }
        122 => 0,
        124 => return Yield,
        123 => {
            copy_out(a[2], &[1u8, 0, 0, 0, 0, 0, 0, 0]);
            8
        }
        129 | 130 | 131 => {
            let (pid, sig) = match nr {
                131 => (a[1] as i32, a[2] as u32),
                _ => (a[0] as i32, a[1] as u32),
            };
            if sig > 64 {
                return Ret(-EINVAL);
            }
            let targets: Vec<i32> = if pid > 0 {
                vec![pid]
            } else {
                let pg = if pid == 0 { p.pgid } else { -pid };
                let mut v: Vec<i32> = k.procs.values().filter(|c| c.zombie.is_none() && (pid == -1 && c.pid != 1 || pid != -1 && c.pgid == pg)).map(|c| c.pid).collect();
                if pid != -1 && p.pgid == pg || pid == -1 {
                    v.push(p.pid);
                }
                v
            };
            let alive = |x: &i32| *x == p.pid || k.procs.get(x).is_some_and(|c| c.zombie.is_none());
            let targets: Vec<i32> = targets.into_iter().filter(alive).collect();
            if targets.is_empty() {
                -ESRCH
            } else {
                if sig != 0 {
                    for t in targets {
                        k.signal(t, sig);
                    }
                }
                0
            }
        }
        132 => 0, // sigaltstack
        133 => {
            if p.suspend_saved.is_none() {
                p.suspend_saved = Some(p.mask);
                p.mask = ld::<u64>(a[0]) & !(1 << 8 | 1 << 18);
            }
            if k.deliverable_now(p) {
                -EINTR // the frame restores the pre-suspend mask
            } else {
                return Block;
            }
        }
        134 => {
            let sig = a[0] as usize;
            if !(1..=64).contains(&sig) || (a[1] != 0 && (sig == 9 || sig == 19)) {
                return Ret(-EINVAL);
            }
            if a[2] != 0 {
                let s = p.sig[sig];
                copy_out(a[2], &[s.handler, s.flags, s.restorer, s.mask].iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>());
            }
            if a[1] != 0 {
                p.sig[sig] = SigAct { handler: ld(a[1]), flags: ld(a[1] + 8), restorer: ld(a[1] + 16), mask: ld(a[1] + 24) };
            }
            0
        }
        135 => {
            let old = p.mask;
            if a[1] != 0 {
                let set = ld::<u64>(a[1]);
                p.mask = match a[0] {
                    0 => p.mask | set,
                    1 => p.mask & !set,
                    2 => set,
                    _ => return Ret(-EINVAL),
                } & !(1 << 8 | 1 << 18);
            }
            if a[2] != 0 {
                st(a[2], old);
            }
            0
        }
        136 => {
            st(a[0], k.pending.get(&p.pid).copied().unwrap_or(0));
            0
        }
        139 => {
            Kernel::sigreturn(p);
            return NoRet;
        }
        140 => 0,
        141 => 20,
        142 => {
            k.halted = Some(0); // reboot / poweroff
            return NoRet;
        }
        148 | 150 => {
            for ptr in &a[..3] {
                st(*ptr, 0u32); // getres[ug]id: root
            }
            0
        }
        143..=152 | 159 | 161 => 0, // set*id, setgroups, sethostname: everyone is root
        153 => {
            copy_out(a[0], &[0u8; 32]);
            0
        }
        154 => {
            let pid = if a[0] == 0 { p.pid } else { a[0] as i32 };
            let pg = if a[1] == 0 { pid } else { a[1] as i32 };
            if pid == p.pid {
                p.pgid = pg;
                0
            } else if let Some(c) = k.procs.get_mut(&pid).filter(|c| c.ppid == p.pid) {
                c.pgid = pg;
                0
            } else {
                -ESRCH
            }
        }
        155 | 156 => {
            let pid = if a[0] == 0 { p.pid } else { a[0] as i32 };
            let f = |c: &Proc| if nr == 155 { c.pgid } else { c.sid };
            if pid == p.pid {
                f(p) as i64
            } else {
                k.procs.get(&pid).map_or(-ESRCH, |c| f(c) as i64)
            }
        }
        157 => {
            p.sid = p.pid;
            p.pgid = p.pid;
            p.pid as i64
        }
        158 => 0,
        160 => {
            let mut u = [0u8; 390];
            for (k2, s) in [&b"Linux"[..], b"unlinux", b"6.12.0-unlinux", b"#1 SMP unlinux (simulated kernel, WebAssembly)", b"aarch64", b"(none)"].iter().enumerate() {
                u[65 * k2..65 * k2 + s.len()].copy_from_slice(s);
            }
            copy_out(a[0], &u);
            0
        }
        163 | 261 => {
            let (res, old) = if nr == 163 { (a[0], a[1]) } else { (a[1], a[3]) };
            if old != 0 {
                let (cur, max) = match res {
                    3 => (8u64 << 20, u64::MAX), // STACK
                    7 => (1024, 1024),           // NOFILE
                    _ => (u64::MAX, u64::MAX),
                };
                st(old, cur);
                st(old + 8, max);
            }
            0
        }
        164 => 0,
        165 => {
            copy_out(a[1], &[0u8; 144]);
            0
        }
        166 => {
            let old = p.umask;
            p.umask = a[0] as u32 & 0o777;
            old as i64
        }
        167 => 0, // prctl
        169 => {
            let ms = mmu::now_ms();
            st(a[0], (ms / 1000.0) as i64);
            st(a[0] + 8, ((ms % 1000.0) * 1000.0) as i64);
            0
        }
        172 => p.tgid as i64,
        178 => p.pid as i64,
        173 => p.ppid as i64,
        174..=177 => 0,
        179 => {
            let mut b = [0u8; 112];
            b[0..8].copy_from_slice(&((mmu::now_ms() / 1000.0) as i64 % 100000).to_le_bytes());
            b[32..40].copy_from_slice(&(1u64 << 30).to_le_bytes());
            b[40..48].copy_from_slice(&(1u64 << 29).to_le_bytes());
            b[80..82].copy_from_slice(&(k.procs.len() as u16 + 1).to_le_bytes());
            b[104..108].copy_from_slice(&1u32.to_le_bytes());
            copy_out(a[0], &b);
            0
        }
        198 => {
            // AF_INET only: programs fall back from IPv6, and there is no AF_UNIX networking here
            let ty = a[1] & 0xf;
            if a[0] != 2 || !(ty == 1 || ty == 2) {
                return Ret(-EAFNOSUPPORT);
            }
            let s = k.net.socket(ty == 2);
            alloc_fd(p, new_file(FKind::Sock(Rc::new(RefCell::new(s))), 2 | (a[1] & O_NONBLOCK)), a[1] & O_CLOEXEC != 0, 0)
        }
        199 => {
            // socketpair (AF_UNIX): two pipes, crossed
            if a[0] != 1 {
                return Ret(-EAFNOSUPPORT);
            }
            let pipe = || Rc::new(RefCell::new(Pipe { readers: 1, writers: 1, ..Default::default() }));
            let (x, y) = (pipe(), pipe());
            let fl = 2 | (a[1] & O_NONBLOCK);
            let s0 = alloc_fd(p, new_file(FKind::Pair(x.clone(), y.clone()), fl), a[1] & O_CLOEXEC != 0, 0);
            let s1 = alloc_fd(p, new_file(FKind::Pair(y, x), fl), a[1] & O_CLOEXEC != 0, 0);
            st(a[3], s0 as i32);
            st(a[3] + 4, s1 as i32);
            0
        }
        102 | 103 => {
            // getitimer / setitimer, ITIMER_REAL only (alarm): a POSIX timer sending SIGALRM
            if a[0] != 0 {
                return Ret(-EINVAL);
            }
            let id = -p.tgid; // one per process, apart from timer_create ids
            if !k.timers.iter().any(|t| t.id == id) {
                k.timers.push(Timer { id, tid: p.tgid, sig: 14, at: None, interval: 0.0 });
            }
            let t = k.timers.iter_mut().find(|t| t.id == id).unwrap();
            let now = mmu::now_ms();
            let tv = |ptr: u64| ld::<i64>(ptr) as f64 * 1000.0 + ld::<i64>(ptr + 8) as f64 / 1000.0;
            let put_tv = |ptr: u64, ms: f64| {
                st(ptr, (ms / 1000.0).floor() as i64);
                st(ptr + 8, ((ms % 1000.0) * 1000.0) as i64);
            };
            let old = if nr == 102 { a[1] } else { a[2] };
            if old != 0 {
                put_tv(old, t.interval);
                put_tv(old + 16, t.at.map_or(0.0, |at| (at - now).max(0.0)));
            }
            if nr == 103 && a[1] != 0 {
                t.interval = tv(a[1]);
                let v = tv(a[1] + 16);
                t.at = (v > 0.0).then_some(now + v);
            }
            0
        }
        201 | 202 | 242 => -EOPNOTSUPP, // listen, accept: outbound connections only
        200 | 208 | 210 => 0,                // bind, setsockopt, shutdown (Wisp has no half-close)
        203 | 206 | 207 | 204 | 205 | 209 | 211 | 212 => return sock_call(k, p, nr, a),
        32 => 0, // flock: one machine, nobody to contend with
        214 => {
            let mm = &mut p.mm;
            let want = a[0];
            if want >= mm.brk_start && want < mm.brk_start + (1 << 30) {
                let (old_end, new_end) = (page_up(mm.brk), page_up(want));
                if new_end > old_end {
                    mm.reserve(old_end, new_end - old_end);
                } else if new_end < old_end {
                    mm.unmap(new_end, old_end - new_end);
                }
                mm.brk = want;
            }
            mm.brk as i64
        }
        215 => {
            p.mm.unmap(a[0], page_up(a[1]));
            0
        }
        216 => {
            let (old, olen, nlen) = (a[0], page_up(a[1]), page_up(a[2]));
            if !p.mm.mapped(old, olen.max(1)) {
                -14 // EFAULT (musl probes the main thread's stack size this way)
            } else if nlen <= olen {
                p.mm.unmap(old + nlen, olen - nlen);
                old as i64
            } else if p.mm.is_free(old + olen, nlen - olen) {
                p.mm.reserve(old + olen, nlen - olen); // grow in place
                old as i64
            } else if a[3] & 1 == 0 {
                -12 // ENOMEM: can't grow in place without MREMAP_MAYMOVE
            } else {
                let new = p.mm.find_free(nlen);
                p.mm.relocate(old, new, olen);
                p.mm.reserve(new, nlen);
                new as i64
            }
        }
        220 => fork(k, p, a),
        221 => {
            let path = read_cstr(a[0]);
            let list = |mut ptr: u64| {
                let mut v = Vec::new();
                while ptr != 0 {
                    let s = ld::<u64>(ptr);
                    if s == 0 {
                        break;
                    }
                    v.push(read_cstr(s));
                    ptr += 8;
                }
                v
            };
            let (argv, envp) = (list(a[1]), list(a[2]));
            match k.exec(p, path, argv, envp) {
                Ok(()) => return NoRet,
                Err(e) => -e,
            }
        }
        222 => {
            let len = page_up(a[1]);
            if len == 0 {
                return Ret(-EINVAL);
            }
            let fixed = a[3] & 0x10 != 0;
            let addr = if fixed {
                p.mm.unmap(a[0], len);
                a[0]
            } else if a[0] != 0 && a[0] % mmu::PAGE == 0 && p.mm.is_free(a[0], len) {
                a[0]
            } else {
                p.mm.find_free(len)
            };
            if a[3] & 0x20 == 0 {
                // file-backed: a private copy (shortcut: MAP_SHARED writes don't reach the file)
                let f = tryr!(get(p, a[4]));
                let Some(ino) = f.borrow().kind_ino() else { return Ret(-EACCES) };
                let data = k.file_data(ino).cloned().unwrap_or_default();
                p.mm.map(addr, len);
                mmu::set_current(&mut p.mm);
                let s = (a[5] as usize).min(data.len());
                let e = (s + len as usize).min(data.len());
                copy_out(addr, &data[s..e]);
                mmu::zero(addr + (e - s) as u64, len as usize - (e - s));
            } else {
                p.mm.reserve(addr, len); // pages appear on first touch
                mmu::set_current(&mut p.mm);
            }
            addr as i64
        }
        233 => {
            if matches!(a[2], 4 | 8) {
                p.mm.discard(a[0], page_up(a[1])); // MADV_DONTNEED / MADV_FREE: back to zeros
                mmu::set_current(&mut p.mm);
            }
            0
        }
        226 | 227 | 228 | 229 | 232 | 283 => 0, // mprotect, msync, mlock, munlock, mincore, membarrier
        260 => return wait4(k, p, a),
        291 | 293 | 425 => -ENOSYS, // statx, rseq, io_uring_setup: libcs and libuv fall back quietly
        278 => {
            let v: Vec<u8> = (0..a[1]).map(|_| k.random() as u8).collect();
            copy_out(a[0], &v);
            a[1] as i64
        }
        _ => {
            if std::env::var_os("UNLINUX_DEBUG").is_some() {
                k.ttys[p.tty.unwrap_or(0)].write(format!("unlinux: unsupported syscall {nr}\n").as_bytes());
            }
            -ENOSYS
        }
    })
}


impl File {
    pub fn kind_ino(&self) -> Option<Ino> {
        match self.kind {
            FKind::File { ino, .. } | FKind::Dir { ino, .. } => Some(ino),
            _ => None,
        }
    }
}

impl Kernel {
    fn deliverable_now(&self, p: &Proc) -> bool {
        self.pending.get(&p.pid).copied().unwrap_or(0) & !p.mask != 0
    }
}

/// connect, sendto, recvfrom, getsockname, getpeername, getsockopt.
fn sock_call(k: &mut Kernel, p: &mut Proc, nr: u64, a: [u64; 6]) -> R {
    let f = match get(p, a[0]) {
        Ok(f) => f,
        Err(e) => return Ret(e),
    };
    let (s, nonblock) = match &f.borrow().kind {
        FKind::Sock(s) => (s.clone(), f.borrow().flags & O_NONBLOCK != 0),
        _ => return Ret(-ENOTSOCK),
    };
    let addr = |ptr: u64, len: u64| if ptr == 0 { None } else { net::sockaddr_in(&copy_in(ptr, (len as usize).min(16))) };
    let put_addr = |ptr: u64, lenp: u64, ip: [u8; 4], port: u16| {
        if ptr != 0 {
            copy_out(ptr, &net::sockaddr_bytes(ip, port));
            st(lenp, 16u32);
        }
    };
    Ret(match nr {
        203 => match addr(a[1], a[2]) {
            Some((ip, port)) => k.net.connect(&s, ip, port),
            None => -EAFNOSUPPORT,
        },
        206 => {
            let r = k.net.send(&s, &copy_in(a[1], a[2] as usize), addr(a[4], a[5]));
            if r == Err(-EPIPE) && a[3] & 0x4000 == 0 {
                k.signal(p.pid, 13); // unless MSG_NOSIGNAL
            }
            r.map_or_else(|e| e, |n| n as i64)
        }
        211 => {
            // sendmsg: gather msg_iov, address from msg_name
            let m = a[1];
            let iov: Vec<u8> = (0..ld::<u64>(m + 24)).flat_map(|i| copy_in(ld::<u64>(ld::<u64>(m + 16) + 16 * i), ld::<u64>(ld::<u64>(m + 16) + 16 * i + 8) as usize)).collect();
            let r = k.net.send(&s, &iov, addr(ld::<u64>(m), ld::<u32>(m + 8) as u64));
            if r == Err(-EPIPE) && a[2] & 0x4000 == 0 {
                k.signal(p.pid, 13);
            }
            r.map_or_else(|e| e, |n| n as i64)
        }
        212 => {
            // recvmsg: scatter into msg_iov, source into msg_name, no control data
            let m = a[1];
            let iovs: Vec<(u64, usize)> = (0..ld::<u64>(m + 24)).map(|i| (ld::<u64>(ld::<u64>(m + 16) + 16 * i), ld::<u64>(ld::<u64>(m + 16) + 16 * i + 8) as usize)).collect();
            match net::Net::recv(&s, iovs.iter().map(|v| v.1).sum(), nonblock || a[2] & 0x40 != 0, a[2] & 2 != 0) {
                Ok(Some((v, src))) => {
                    let mut at = 0;
                    for (base, len) in iovs {
                        let n = len.min(v.len() - at);
                        copy_out(base, &v[at..at + n]);
                        at += n;
                    }
                    if let Some((ip, port)) = src {
                        put_addr(ld::<u64>(m), m + 8, ip, port);
                    }
                    st(m + 40, 0u64);
                    st(m + 48, 0u32);
                    v.len() as i64
                }
                Ok(None) => return k.interrupted(p).map_or(Block, Ret),
                Err(e) => e,
            }
        }
        207 => match net::Net::recv(&s, a[2] as usize, nonblock || a[3] & 0x40 != 0, a[3] & 2 != 0) {
            Ok(Some((v, src))) => {
                copy_out(a[1], &v);
                if let Some((ip, port)) = src {
                    put_addr(a[4], a[5], ip, port);
                }
                v.len() as i64
            }
            Ok(None) => return k.interrupted(p).map_or(Block, Ret),
            Err(e) => e,
        },
        204 => {
            put_addr(a[1], a[2], [10, 0, 2, 15], 49152 + (s.borrow().id % 16384) as u16);
            0
        }
        205 => match s.borrow().peer {
            Some((ip, port)) => {
                put_addr(a[1], a[2], ip, port);
                0
            }
            None => -ENOTCONN,
        },
        _ => {
            // getsockopt: SO_ERROR is 0 (failures surface on read), SO_TYPE the socket type, the rest 0
            let v: i32 = if (a[1], a[2]) == (1, 3) { if s.borrow().udp { 2 } else { 1 } } else { 0 };
            if a[3] != 0 {
                st(a[3], v);
                st(a[4], 4u32);
            }
            0
        }
    })
}
