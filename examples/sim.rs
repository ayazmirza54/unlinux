//! Drives the simulated (browser) kernel natively, for trying apps quickly:
//!   cargo run --release --example sim -- ROOTFS.tar [APP.tar ...] -- 'commands'
//! Boots, installs the app tarballs, types the commands on a new terminal and
//! prints what it shows until it has been idle for two seconds.

use unlinux::kernel::{self, Status};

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
    let mut fed = false;
    let mut idle_since = std::time::Instant::now();
    let start = std::time::Instant::now();
    use std::io::Write;
    while start.elapsed().as_secs() < 300 {
        let s = kernel::k().run(5_000_000);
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
