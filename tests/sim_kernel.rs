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

#[test]
fn tcp_and_dns_through_the_host() {
    // A local web server stands in for the internet; the test plays the Wisp proxy.
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for c in server.incoming().flatten() {
            let mut c = c;
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut c, &mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = format!("served {}", req.lines().next().unwrap_or(""));
            let _ = std::io::Write::write_all(&mut c, format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let script = format!("wget -qO- http://unlinux.test:{port}/hello; echo; echo rc=$?; wget -qO- http://unlinux.test:1/; echo rc=$?; exit 0\n");
    let _turn = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(path) = std::env::var("UNLINUX_ROOTFS_TAR") else { return };
    kernel::boot(&std::fs::read(path).unwrap(), 80, 24).unwrap();
    kernel::net_up(true);
    let mut conns: std::collections::HashMap<u32, std::net::TcpStream> = Default::default();
    let (mut out, mut fed, mut hosts) = (Vec::new(), false, Vec::new());
    for _ in 0..20_000 {
        let s = kernel::k().run(2_000_000);
        out.extend(kernel::take_output(0));
        while let Some(m) = kernel::net_take() {
            let id = u32::from_le_bytes(m[1..5].try_into().unwrap());
            match m[0] {
                1 => {
                    let (p, host) = (u16::from_le_bytes([m[5], m[6]]), String::from_utf8_lossy(&m[7..]).into_owned());
                    hosts.push(host.clone());
                    match std::net::TcpStream::connect(("127.0.0.1", p)) {
                        Ok(c) if host == "unlinux.test" => { conns.insert(id, c); }
                        _ => kernel::net_closed(id, 0x42),
                    }
                }
                2 => {
                    let Some(c) = conns.get_mut(&id) else { continue }; // data for a stream that already failed, as a proxy drops it
                    std::io::Write::write_all(c, &m[5..]).unwrap();
                    let mut resp = Vec::new();
                    let _ = std::io::Read::read_to_end(c, &mut resp); // HTTP/1.0: the server closes when done
                    kernel::net_data(id, &resp);
                    kernel::net_closed(id, 2);
                }
                _ => { conns.remove(&id); }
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
    let out = String::from_utf8_lossy(&out);
    println!("{out}");
    assert!(hosts.iter().all(|h| h == "unlinux.test"), "the proxy must get the name, not a placeholder address: {hosts:?}");
    assert!(out.contains("served GET /hello HTTP/1.1") || out.contains("served GET /hello HTTP/1.0"), "the request went through");
    assert!(out.contains("rc=0"), "a fetch that worked");
    assert!(out.contains("Connection reset by peer") && out.contains("rc=1"), "an unreachable port fails as a reset, as over Wisp");
}
