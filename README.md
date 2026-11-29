# unlinux

Run unmodified **aarch64 (arm64) Linux programs** on an x86_64 Linux host, in Rust.
Point it at an Alpine or Debian arm64 root filesystem and you get a shell, a package
manager, networking, threads and signals. It has no runtime dependencies (just `libc`)
and builds to one static binary.

Inspired by [unkernel](https://unkernel.dev/). unkernel compiles the real Linux kernel to
WebAssembly and emulates only user space. unlinux takes the *syscall emulator* route:
an aarch64 CPU interpreter runs the guest's user code, and its system calls are served
by the host's Linux kernel. That keeps it small (~3k lines). The trade-off is that the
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

## Usage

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
$ cargo test --release      # instruction-level unit tests
$ tests/smoke.sh            # downloads an Alpine rootfs and checks real commands
```
