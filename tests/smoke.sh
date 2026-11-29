#!/bin/sh
# End-to-end check: boot an Alpine aarch64 minirootfs under unlinux and compare
# command output with what it should be. Usage: tests/smoke.sh [ROOTFS_DIR]
set -eu
cd "$(dirname "$0")/.."
cargo build --release -q
ROOT=${1:-target/alpine-rootfs}
if [ ! -x "$ROOT/bin/busybox" ]; then
    mkdir -p "$ROOT"
    curl -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/alpine-minirootfs-3.22.8-aarch64.tar.gz | tar xz -C "$ROOT"
fi
U="target/release/unlinux --root $ROOT"
fail=0
check() { # name, expected, command
    got=$($U /bin/sh -c "$3" 2>&1) || true
    if [ "$got" = "$2" ]; then echo "ok   $1"; else echo "FAIL $1: expected [$2] got [$got]"; fail=1; fi
}
check uname    "aarch64"                          'uname -m'
check arith    "42"                               'echo $((6*7))'
check pipe     "C B A"                            'printf "a\nb\nc\n" | tr a-z A-Z | sort -r | tr "\n" " " | sed "s/ $//"'
check float    "7 1.41421"                        'awk "BEGIN{print 3.5*2, sqrt(2)}"'
check sha256   "$(printf hello | sha256sum)"      'printf hello | sha256sum'
check gzip     "hello"                            'echo hello | gzip | gunzip'
check exitcode "rc=3"                             '(exit 3); echo rc=$?'
check fork     "bg"                               'sleep 0.1 & wait; echo bg'
check trap     "caught"                           'trap "echo caught" USR1; kill -USR1 $$'
check script   "from script"                      'printf "#!/bin/sh\necho from script\n" > /tmp/s && chmod +x /tmp/s && /tmp/s'
exit $fail
