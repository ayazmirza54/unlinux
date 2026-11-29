//! unlinux: run unmodified aarch64 Linux programs (Alpine, Debian, ...) on an
//! x86_64 Linux host. An aarch64 interpreter plus a Linux syscall layer.

mod cpu;
#[cfg(test)]
mod cpu_tests;
mod mem;
mod simd;
mod sys;

use cpu::{st, Cpu};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

const EXE_BASE: u64 = 0x10_0000_0000;
const INTERP_BASE: u64 = 0x20_0000_0000;
const STACK_SIZE: u64 = 8 << 20;

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("unlinux: {msg}");
    std::process::exit(127)
}

struct Image {
    entry: u64,
    base: u64,
    phdr: u64,
    phnum: u64,
    end: u64,
    interp: Option<String>,
}

fn rd<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    b[off..off + N].try_into().unwrap()
}

/// Maps an aarch64 ELF at its address (ET_EXEC) or at `base` (ET_DYN).
fn load_elf(path: &str, base: u64) -> Result<Image, String> {
    let f = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if f.len() < 64 || &f[..4] != b"\x7fELF" || f[4] != 2 || u16::from_le_bytes(rd(&f, 18)) != 183 {
        return Err(format!("{path}: not a 64-bit aarch64 ELF"));
    }
    let base = if u16::from_le_bytes(rd(&f, 16)) == 3 { base } else { 0 };
    let phoff = u64::from_le_bytes(rd(&f, 32)) as usize;
    let phentsize = u16::from_le_bytes(rd(&f, 54)) as usize;
    let phnum = u16::from_le_bytes(rd(&f, 56)) as usize;
    let ph = |k: usize| {
        let o = phoff + k * phentsize;
        let w = |x: usize| u64::from_le_bytes(rd(&f, o + x));
        (u32::from_le_bytes(rd(&f, o)), w(8), w(16), w(32), w(40)) // type, offset, vaddr, filesz, memsz
    };
    let loads: Vec<_> = (0..phnum).map(ph).filter(|p| p.0 == 1).collect();
    let lo = loads.iter().map(|p| p.2).min().ok_or("no PT_LOAD")? & !4095;
    let hi = loads.iter().map(|p| p.2 + p.4).max().unwrap();
    let span = ((hi + 4095) & !4095) - lo;
    // shortcut: one RW mapping for all segments (the interpreter ignores X); a real
    // MMU with per-segment protections would be needed for W^X-sensitive programs.
    let p = unsafe {
        libc::mmap((base + lo) as *mut _, span as usize, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE, -1, 0)
    };
    if p as u64 != base + lo {
        return Err(format!("{path}: cannot map at {:#x}", base + lo));
    }
    for &(_, off, va, filesz, _) in &loads {
        let src = f.get(off as usize..(off + filesz) as usize).ok_or("truncated ELF")?;
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), (base + va) as *mut u8, src.len()) };
    }
    let mut phdr = base + lo + phoff as u64;
    let mut interp = None;
    for k in 0..phnum {
        let (t, off, va, filesz, _) = ph(k);
        if t == 6 {
            phdr = base + va;
        }
        if t == 3 {
            let s = &f[off as usize..(off + filesz) as usize];
            interp = Some(String::from_utf8_lossy(s.split(|&c| c == 0).next().unwrap()).into_owned());
        }
    }
    Ok(Image { entry: base + u64::from_le_bytes(rd(&f, 24)), base, phdr, phnum: phnum as u64, end: base + hi, interp })
}

/// Builds the initial stack: argc, argv, envp, auxv, and the strings they point to.
fn setup_stack(argv: &[CString], envp: &[CString], img: &Image, interp_base: u64, execfn: &CString) -> u64 {
    let stack = unsafe {
        libc::mmap(std::ptr::null_mut(), STACK_SIZE as usize, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_GROWSDOWN, -1, 0)
    } as u64;
    let mut sp = stack + STACK_SIZE;
    let mut push_str = |s: &[u8]| {
        sp -= s.len() as u64 + 1;
        unsafe {
            std::ptr::copy_nonoverlapping(s.as_ptr(), sp as *mut u8, s.len());
            *((sp + s.len() as u64) as *mut u8) = 0;
        }
        sp
    };
    let execfn_p = push_str(execfn.as_bytes());
    let plat = push_str(b"aarch64");
    let argp: Vec<u64> = argv.iter().map(|s| push_str(s.as_bytes())).collect();
    let envpp: Vec<u64> = envp.iter().map(|s| push_str(s.as_bytes())).collect();
    sp &= !15;
    sp -= 16;
    let random = sp;
    unsafe { libc::getrandom(random as *mut _, 16, 0) };
    let aux: [(u64, u64); 17] = [
        (3, img.phdr),        // AT_PHDR
        (4, 56),              // AT_PHENT
        (5, img.phnum),       // AT_PHNUM
        (6, 4096),            // AT_PAGESZ
        (7, interp_base),     // AT_BASE
        (8, 0),               // AT_FLAGS
        (9, img.entry),       // AT_ENTRY
        (11, unsafe { libc::getuid() } as u64),
        (12, unsafe { libc::geteuid() } as u64),
        (13, unsafe { libc::getgid() } as u64),
        (14, unsafe { libc::getegid() } as u64),
        (15, plat),           // AT_PLATFORM
        (16, 0b11),           // AT_HWCAP: FP | ASIMD
        (17, 100),            // AT_CLKTCK
        (23, 0),              // AT_SECURE
        (25, random),         // AT_RANDOM
        (31, execfn_p),       // AT_EXECFN
    ];
    let words = 1 + argp.len() + 1 + envpp.len() + 1 + 2 * (aux.len() + 1);
    sp -= 8 * words as u64;
    sp &= !15;
    let mut v: Vec<u64> = vec![argp.len() as u64];
    v.extend(&argp);
    v.push(0);
    v.extend(&envpp);
    v.push(0);
    for (k, val) in aux {
        v.push(k);
        v.push(val);
    }
    v.extend([0, 0]);
    for (k, w) in v.iter().enumerate() {
        st(sp + 8 * k as u64, *w);
    }
    sp
}

/// Gives the guest its own root: a private mount namespace (and a user
/// namespace when unprivileged) with /proc, /dev and /sys from the host.
fn enter_root(root: &str) {
    unsafe {
        let (uid, gid) = (libc::getuid(), libc::getgid());
        if uid != 0 {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                die(format!("unshare: {} (unprivileged user namespaces disabled?)", std::io::Error::last_os_error()));
            }
            let _ = std::fs::write("/proc/self/setgroups", "deny");
            let _ = std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"));
            let _ = std::fs::write("/proc/self/gid_map", format!("0 {gid} 1"));
        } else if libc::unshare(libc::CLONE_NEWNS) != 0 {
            eprintln!("unlinux: unshare: {}; running without /proc, /dev and /sys", std::io::Error::last_os_error());
        }
        libc::mount(c"none".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null());
        for d in ["proc", "dev", "sys"] {
            let (src, dst) = (CString::new(format!("/{d}")).unwrap(), CString::new(format!("{root}/{d}")).unwrap());
            libc::mount(src.as_ptr(), dst.as_ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REC, std::ptr::null());
        }
        let resolv = format!("{root}/etc/resolv.conf");
        if std::path::Path::new("/etc/resolv.conf").exists() {
            // Often a symlink to systemd-resolved's stub, which isn't running here.
            if std::fs::symlink_metadata(&resolv).map(|m| !m.is_file()).unwrap_or(true) {
                let _ = std::fs::remove_file(&resolv);
                let _ = std::fs::write(&resolv, "");
            }
            let dst = CString::new(resolv).unwrap();
            libc::mount(c"/etc/resolv.conf".as_ptr(), dst.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null());
        }
        let r = CString::new(root).unwrap();
        if libc::chroot(r.as_ptr()) != 0 || libc::chdir(c"/".as_ptr()) != 0 {
            die(format!("chroot {root}: {}", std::io::Error::last_os_error()));
        }
    }
}

fn usage() -> ! {
    eprintln!("usage: unlinux [--root DIR] [PROGRAM [ARGS...]]\n\
               Runs an aarch64 Linux program. With --root, DIR (e.g. an Alpine\n\
               minirootfs) becomes / and PROGRAM defaults to /bin/sh.");
    std::process::exit(2)
}

fn main() {
    let args: Vec<CString> = std::env::args_os().map(|a| CString::new(a.as_bytes()).unwrap()).collect();
    let s = |k: usize| args.get(k).map(|a| a.to_str().unwrap_or("")).unwrap_or("");
    let (path, argv, envp): (String, Vec<CString>, Vec<CString>);
    let exec = s(1) == "--exec" || s(1) == "--exec-ignpipe";
    if exec {
        // re-exec from a guest execve: already inside the root, environment is the guest's
        path = s(2).to_string();
        argv = args[3..].to_vec();
        envp = std::env::vars_os()
            .map(|(k, v)| CString::new([k.as_bytes(), b"=", v.as_bytes()].concat()).unwrap())
            .collect();
    } else {
        let mut k = 1;
        let mut root = None;
        while k < args.len() && s(k).starts_with('-') {
            match s(k) {
                "--root" | "-r" => {
                    root = Some(s(k + 1).to_string());
                    k += 2;
                }
                "--" => {
                    k += 1;
                    break;
                }
                _ => usage(),
            }
        }
        unsafe {
            let fd = libc::open(c"/proc/self/exe".as_ptr(), libc::O_RDONLY);
            if fd < 0 || libc::dup2(fd, sys::EXE_FD) < 0 {
                die("cannot open /proc/self/exe");
            }
            libc::close(fd);
        }
        if let Some(r) = &root {
            enter_root(r);
        }
        argv = if k < args.len() {
            args[k..].to_vec()
        } else if root.is_some() {
            vec![c"/bin/sh".into()]
        } else {
            usage()
        };
        path = argv[0].to_str().unwrap().to_string();
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm".into());
        envp = [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            "HOME=/root".into(),
            format!("TERM={term}"),
        ]
        .into_iter()
        .map(|e| CString::new(e).unwrap())
        .collect();
    }
    // Shebang scripts and PATH-less names are resolved by the guest's execve path.
    let img = load_elf(&path, EXE_BASE).unwrap_or_else(|e| die(e));
    let (entry, interp_base) = match &img.interp {
        Some(ip) => {
            let i = load_elf(ip, INTERP_BASE).unwrap_or_else(|e| die(e));
            (i.entry, i.base)
        }
        None => (img.entry, 0),
    };
    let mut cpu = Cpu::default();
    cpu.x[31] = setup_stack(&argv, &envp, &img, interp_base, &CString::new(path.clone()).unwrap());
    cpu.pc = entry;
    sys::State::init(img.end, s(1) == "--exec-ignpipe");
    sys::run(cpu)
}
