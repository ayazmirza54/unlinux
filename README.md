# unlinux

Run unmodified **aarch64 (arm64) Linux programs** on an x86_64 Linux host, in Rust.
Point it at an Alpine or Debian arm64 root filesystem and you get a shell, a package
manager, networking, threads and signals. It has no runtime dependencies (just `libc`)
and builds to one static binary.

Inspired by [unkernel](https://unkernel.dev/). unkernel compiles the real Linux kernel to
WebAssembly and emulates only user space. unlinux takes the *syscall emulator* route:
an aarch64 CPU interpreter runs the guest's user code, and its system calls are served
by the host's Linux kernel. That keeps it small (~3k lines). For the browser, it also has its own simulated kernel (below). The trade-off is that the
guest sees the host kernel, not its own.

```console
$ mkdir alpine && curl -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/alpine-minirootfs-3.22.8-aarch64.tar.gz | tar xz -C alpine
$ cargo build --release
$ ./target/release/unlinux --root alpine
/ # uname -m
aarch64
/ # apk add python3 gcc musl-dev
/ # python3 -c 'import platform; print(platform.machine())'
aarch64
```

## In the browser

The same CPU also runs in WebAssembly on top of a **simulated Linux kernel** written in
Rust (`src/kernel/`), because a browser has no host kernel to pass syscalls to. It boots
Alpine's real aarch64 busybox to an interactive shell in under a second.

```console
$ rustup target add wasm32-unknown-unknown
$ web/build.sh                          # builds web/unlinux.wasm, fetches the Alpine rootfs
$ python3 -m http.server -d web 8000    # then open http://localhost:8000
```

`web/` is a static site (the page, a ~200 KB wasm kernel and the 4 MB rootfs), so any
static host can serve it. `vercel.json` builds it on Vercel (`web/vercel-build.sh` installs
Rust there). The terminal is xterm.js; the desktop layout follows unkernel.dev (MIT).

The simulated kernel provides:

- **Processes:** `fork`, `execve` (ELF, PIE, dynamic linking through the guest's
  `ld.so`, and `#!` scripts), `wait4`, process groups and sessions. A round-robin
  scheduler runs them, and a syscall that would block is re-executed when retried.
- **Memory:** a software MMU, with per-process page tables and a small TLB. `fork`
  copies the address space. `brk`, `mmap` (anonymous and file-backed), `munmap` and
  `mremap` are supported.
- **Files:** an in-memory file system unpacked from the rootfs tarball, with `/dev/null`,
  `/dev/zero`, `/dev/urandom` and `/dev/tty`, plus pipes.
- **Terminal:** a tty with termios and a canonical-mode line editor. Ctrl-C and Ctrl-\
  signal the foreground process group, and `TIOCGWINSZ` follows the page size.
- **Signals:** handlers, masks, `sigsuspend`, `SA_RESTART`, and default actions.
- **Timers:** `poll`/`select` with timeouts, `nanosleep`, and clocks.

The page is a small desktop: a terminal window with tabs (each tab is its own tty and
session), Settings, a System window listing the kernel's processes, Docs, and a launcher
(`Ctrl-Shift-O`) with installable apps:

| Category | Apps |
| --- | --- |
| Runtimes | Node.js 22, Ruby 3.4, Python 3.12, Lua 5.4, Perl, QuickJS, TCC |
| Tools | Git, Vim, Nano, jq |
| Databases | SQLite |
| Games | NetHack, BSD games |
| Fun | FIGlet, cmatrix, sl |

Apps are listed in `web/apps.json`. At build time `web/fetch-apps.py` resolves each app's
Alpine packages and dependencies and packs them into `web/apps/<id>.tar.gz`. Opening an
app unpacks that bundle into the in-memory file system and runs it in a new tab.

Threads are real guest threads: `clone(CLONE_THREAD)` shares the address space, fd table
and signal handlers, with futexes, `epoll`, `eventfd` and POSIX timers, so Node (V8's
worker threads, libuv's event loop) and Ruby run. Anonymous memory is demand-paged, so
V8's large address-space reservations cost nothing until touched.

**Networking** works the way unkernel does it. A tab can't open TCP connections, so each
guest TCP connection becomes a stream the page carries over [Wisp](https://github.com/MercuryWorkshop/wisp-protocol)
(TCP over one WebSocket) to a proxy, which opens the real connection. DNS is answered in the
kernel: every name gets a placeholder address in 198.18.0.0/15, and the proxy resolves the
real name when the guest connects. TLS runs inside the guest (OpenSSL), so the proxy sees
host names and ports, never content. With a proxy set, the real Alpine `curl` is installed
and `curl`, `wget` and `apk add` reach the internet as on any Linux box.

- **The proxy:** `server/` is a ready-to-run wisp-js server (`npm install && node index.mjs`, or the
  Dockerfile). It allows ports 80 and 443 only, blocks private and loopback addresses, and accepts
  only the origins in `ALLOWED_ORIGINS`. Vercel's acceptable use policy rules out proxies, so
  host it elsewhere.
- **Deploy it on Fly.io** (`server/fly.toml` is ready): `cd server`, `fly launch --copy-config --name <unique-name> --yes`,
  then `fly deploy`. It stops when idle and wakes on the next connection.
- **Point the page at it:** set `WISP_DEFAULT` in `web/index.html` for everyone, or per visitor in Settings,
  Network proxy, or `?wisp=wss://your-proxy/` in the URL.
- **Wisp limits** (as in unkernel): every name resolves and a bad one fails at connect time as a reset; no
  half-close; no UDP beyond DNS; no inbound connections.
- **Without a proxy,** `/usr/bin/curl` is a fallback that goes through the browser's `fetch()` via
  `/dev/fetch`, so only sites that allow cross-origin requests answer.

What it doesn't do: graphics, `/proc` (so `ps` shows nothing), stopping jobs with
Ctrl-Z, and persistence (files live in memory until reload). Threads take turns on one
CPU, and every instruction is interpreted: Node's REPL takes about 4 s to start and irb
about 20 s.

`cargo test --test sim_kernel` boots the same kernel natively. Point
`UNLINUX_ROOTFS_TAR` at an uncompressed minirootfs tarball to enable it.

## Usage (native)

```
unlinux [--root DIR] [PROGRAM [ARGS...]]
```

- `--root DIR` makes `DIR` the guest's `/`, with the host's `/proc`, `/dev`, `/sys` and
  `/etc/resolv.conf` bind-mounted in. If you aren't root, this uses an unprivileged
  user namespace. `PROGRAM` defaults to `/bin/sh`.
- Without `--root`, `PROGRAM` is an aarch64 binary found on the host's file system.
- `UNLINUX_DEBUG=1` logs syscalls that aren't supported.

## What works

These have been tested on Alpine 3.22 (musl) and Debian 12 (glibc) arm64:

- busybox (ash, vi, awk, sed, tar, gzip, wget, ps, …), an interactive shell with job
  control, Ctrl-C and `trap`
- `apk update` / `apk add` over HTTPS (OpenSSL)
- bash, GNU coreutils
- CPython 3.12, including `threading`, `subprocess`, `zlib`, `decimal`. Its output
  matches the host's CPython byte for byte.
- gcc compiling and linking C inside the guest; pthreads with C11 atomics under contention
- Debian: bash, perl, `apt-get update` / `apt-get install` (signature checks, dpkg
  maintainer scripts), python3

## How it works

| Piece | File | Notes |
| --- | --- | --- |
| CPU | `src/cpu.rs` | ARMv8.0-A integer, branches, system registers, all load/store forms, exclusives, LSE atomics, CRC32 |
| FP / NEON | `src/simd.rs` | scalar FP, conversions, and the Advanced SIMD groups compilers emit (copy, modified-imm, shifts, three-same/different, misc, across-lanes, permutes, EXT, TBL) |
| Syscalls | `src/sys.rs` | ~200 aarch64 syscalls mapped to x86_64 ones; signals, threads, fork, execve |
| Loader | `src/main.rs` | ELF loader (static, PIE, dynamic via the guest's `ld.so`), initial stack/auxv, sandbox |

- **Identity-mapped memory.** A guest address is a host address, so loads and stores are
  plain pointer accesses. Syscall pointer arguments also pass through untouched. Guest
  `mmap` is host `mmap`.
- **Syscalls pass straight through** except where aarch64 and x86_64 differ: the numbers,
  four `open` flag bits, the `struct stat` and `epoll_event` layouts, `uname`'s machine,
  and `brk`.
- **fork** is a host `fork()`. **Threads** (`clone(CLONE_THREAD)`) are host threads, each
  running its own `Cpu` over the shared memory. `LDXR`/`STXR` become a compare-and-swap,
  so atomics are real across threads.
- **execve** re-executes the emulator itself (through a held fd, since the guest root
  has no x86_64 files) after resolving `#!` scripts. That is why the binary is built
  statically.
- **Signals**: host handlers mark signals pending, and the interpreter builds a frame on
  the guest stack and enters the guest handler. `rt_sigreturn` restores the frame.
  `SA_RESTART` is mirrored, so `EINTR` behaves as on Linux.

## Limits

- It's an interpreter (~60M guest instructions/s). Shells and scripts feel fine; CPU-heavy
  work is many times slower than native. There's no JIT yet.
- The host must be x86_64 Linux. The guest sees the host kernel (`/proc`, network,
  users), and there's no isolation beyond the chroot and namespaces.
- `HWCAP` advertises only FP and ASIMD, so libraries skip the AES/SHA/PMULL paths. SVE,
  half precision, and saturating and by-element NEON ops are missing. An unknown
  instruction or a bad memory access stops the program with the guest PC and a
  register dump.
- No ptrace or seccomp, and only a minimal `siginfo`/`ucontext` for signal handlers.

## Tests

```console
$ cargo test --release      # CPU, file system and tty unit tests
$ tests/smoke.sh            # native: downloads an Alpine rootfs and checks real commands
$ UNLINUX_ROOTFS_TAR=alpine.tar cargo test --release --test sim_kernel   # simulated kernel
```
