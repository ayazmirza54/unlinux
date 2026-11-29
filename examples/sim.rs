//! Drives the simulated (browser) kernel natively, for trying apps quickly:
//!   cargo run --release --example sim -- ROOTFS.tar [APP.tar ...] -- 'commands'
//! Boots, installs the app tarballs, types the commands on a new terminal and
//! prints what it shows until it has been idle for two seconds.

use std::io::{Read, Write as _};
use std::net::TcpStream;
use std::sync::mpsc;
use unlinux::kernel::{self, Status};

/// Plays the page's role natively: carries guest TCP streams over real sockets
/// (what the page's Wisp client does through the proxy).
struct HostNet {
    socks: std::collections::HashMap<u32, TcpStream>,
    tx: mpsc::Sender<(u32, Option<Vec<u8>>)>,
    rx: mpsc::Receiver<(u32, Option<Vec<u8>>)>,
}
impl HostNet {
    fn new() -> HostNet {
        let (tx, rx) = mpsc::channel();
        kernel::net_up(true);
        HostNet { socks: Default::default(), tx, rx }
    }
    /// Moves requests out of the kernel and data back in; true if anything happened.
    fn pump(&mut self) -> bool {
        let mut busy = false;
        while let Some(m) = kernel::net_take() {
            busy = true;
            let id = u32::from_le_bytes(m[1..5].try_into().unwrap());
            match m[0] {
                1 => {
                    let port = u16::from_le_bytes([m[5], m[6]]);
                    let host = String::from_utf8_lossy(&m[7..]).into_owned();
                    match TcpStream::connect((host.as_str(), port)) {
                        Ok(s) => {
                            let (mut r, tx) = (s.try_clone().unwrap(), self.tx.clone());
                            std::thread::spawn(move || {
                                let mut b = [0u8; 65536];
                                loop {
                                    match r.read(&mut b) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => tx.send((id, Some(b[..n].to_vec()))).unwrap(),
                                    }
                                }
                                let _ = tx.send((id, None));
                            });
                            self.socks.insert(id, s);
                        }
                        Err(_) => kernel::net_closed(id, 0x42),
                    }
                }
                2 => {
                    if let Some(s) = self.socks.get_mut(&id) {
                        let _ = s.write_all(&m[5..]);
                    }
                }
                _ => {
                    self.socks.remove(&id);
                }
            }
        }
        while let Ok((id, d)) = self.rx.try_recv() {
            busy = true;
            match d {
                Some(d) => kernel::net_data(id, &d),
                None => kernel::net_closed(id, 2),
            }
        }
        busy
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let split = args.iter().position(|a| a == "--").expect("usage: sim ROOTFS.tar [APP.tar...] -- 'commands'");
    let tars = &args[..split];
    let script = args[split + 1..].join(" ") + "\nexit\n";
    kernel::boot(&std::fs::read(&tars[0]).unwrap(), 100, 30).unwrap();
    for t in &tars[1..] {
        kernel::add_tar(&std::fs::read(t).unwrap());
    }
    let n = kernel::spawn(100, 30, None).unwrap();
    let mut hostnet = HostNet::new();
    let mut fed = false;
    let mut idle_since = std::time::Instant::now();
    let start = std::time::Instant::now();
    use std::io::Write;
    while start.elapsed().as_secs() < 300 {
        let s = kernel::k().run(5_000_000);
        if hostnet.pump() {
            idle_since = std::time::Instant::now();
        }
        let out = kernel::take_output(n);
        std::io::stdout().write_all(&out).unwrap();
        std::io::stdout().flush().unwrap();
        if !out.is_empty() || s == Status::Busy {
            idle_since = std::time::Instant::now();
        }
        if !kernel::tty_alive(n) || matches!(s, Status::Halted(_)) {
            break;
        }
        if s == Status::Idle {
            if !fed {
                kernel::input(n, script.as_bytes());
                fed = true;
            } else if idle_since.elapsed().as_secs() >= 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    eprintln!("\n[sim: {:.1}s]", start.elapsed().as_secs_f64());
}
