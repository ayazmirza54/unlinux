//! Boots the simulated kernel (the one the browser runs) natively against an
//! Alpine aarch64 rootfs. Set UNLINUX_ROOTFS_TAR to an uncompressed minirootfs
//! tarball; the test is skipped without it.

use unlinux::kernel::{self, Status};

fn session(script: &str) -> Option<String> {
    let path = std::env::var("UNLINUX_ROOTFS_TAR").ok()?;
    let tar = std::fs::read(path).unwrap();
    kernel::boot(&tar, 80, 24).unwrap();
    let mut out = Vec::new();
    let mut fed = false;
    for _ in 0..20_000 {
        let s = kernel::k().run(2_000_000);
        out.extend(kernel::take_output(0));
        if let Status::Halted(_) = s {
            break;
        }
        if s == Status::Idle {
            if !fed {
                kernel::input(0, script.as_bytes());
                fed = true;
            } else {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn boots_alpine_shell() {
    let script = "echo hi $((6*7)); uname -m; cat /etc/os-release | head -1; ls / | wc -l; \
                  echo abc > /tmp/f && cat /tmp/f; sleep 0.1; awk 'BEGIN{print 3.5*2}'; \
                  sh -c 'exit 3'; echo rc=$?; trap 'echo caught' USR1; kill -USR1 $$; \
                  printf 'b\\na\\n' | sort | tr '\\n' ' '; echo; exit 5\n";
    let Some(out) = session(script) else { return };
    println!("{out}");
    for want in ["hi 42", "aarch64", "NAME=\"Alpine Linux\"", "abc", "7", "rc=3", "caught", "a b"] {
        assert!(out.contains(want), "missing {want:?}");
    }
    assert_eq!(kernel::k().run(1), Status::Halted(5));
}
