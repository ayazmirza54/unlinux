//! Boots the simulated kernel (the one the browser runs) natively against an
//! Alpine aarch64 rootfs. Set UNLINUX_ROOTFS_TAR to an uncompressed minirootfs
//! tarball; the test is skipped without it.

use unlinux::kernel::{self, Status};

/// The kernel is a process-wide singleton: tests take turns.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn session(script: &str) -> Option<String> {
    session_with(script, |_| None)
}

/// Runs `script` on the console; `host` answers /dev/fetch requests, as the page does.
fn session_with(script: &str, mut host: impl FnMut(&[u8]) -> Option<Vec<u8>>) -> Option<String> {
    let _turn = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = std::env::var("UNLINUX_ROOTFS_TAR").ok()?;
    let tar = std::fs::read(path).unwrap();
    kernel::boot(&tar, 80, 24).unwrap();
    let mut out = Vec::new();
    let mut fed = false;
    for _ in 0..20_000 {
        let s = kernel::k().run(2_000_000);
        out.extend(kernel::take_output(0));
        while let Some((id, req)) = kernel::fetch_take() {
            if let Some(resp) = host(&req) {
                kernel::fetch_done(id, &resp);
            }
        }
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

#[test]
fn curl_through_dev_fetch() {
    let script = "curl -s https://api.test/hello; echo rc=$?; curl -s -f https://api.test/missing; echo rc=$?; \
                  curl https://blocked.test/; echo rc=$?; \
                  curl -s -o /tmp/r -H 'X-Key: 1' -d 'q=1' https://api.test/post; echo rc=$?; cat /tmp/r; \
                  curl -sI api.test/hello | head -1; curl -fsSL -XPOST -dq=2 https://api.test/post; exit 0\n";
    let mut posted = false;
    let Some(out) = session_with(script, |req| {
        let req = String::from_utf8_lossy(req).into_owned();
        let first = req.lines().next().unwrap_or("").to_string();
        Some(match first.as_str() {
            "GET https://api.test/hello" => b"200 OK\nhello from fetch\n".to_vec(),
            "GET https://api.test/missing" => b"404 Not Found\nnope\n".to_vec(),
            "POST https://api.test/post" => {
                posted |= req.starts_with("POST https://api.test/post\nbody\nX-Key: 1\n\nq=1");
                b"200 OK\nposted q=1\n".to_vec()
            }
            "HEAD https://api.test/hello" => b"200 OK\nHTTP/2 200\r\ncontent-type: text/plain\r\n\r\n".to_vec(),
            _ => format!("0 Failed to fetch {}: blocked by CORS\n", &first[4..]).into_bytes(),
        })
    }) else { return };
    println!("{out}");
    for want in ["hello from fetch", "rc=0", "rc=22", "curl: (7) Failed to fetch https://blocked.test/: blocked by CORS", "rc=7", "posted q=1", "HTTP/2 200"] {
        assert!(out.contains(want), "missing {want:?}");
    }
    assert!(posted, "POST request carried the wrong method, header or body");
}
