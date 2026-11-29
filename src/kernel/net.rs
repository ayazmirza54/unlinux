//! TCP for guests in a tab. A browser has no raw sockets, so every guest TCP
//! connection becomes a stream the page carries over Wisp (TCP over one
//! WebSocket to a proxy). DNS is answered here, as unkernel does: each name gets
//! a placeholder address in 198.18.0.0/15, and the proxy resolves the real name
//! when the guest connects to it. TLS stays end to end inside the guest.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::{Rc, Weak};

pub const ENETUNREACH: i64 = 101;
const ECONNRESET: i64 = 104;
const EPIPE: i64 = 32;
const EAGAIN: i64 = 11;
const EAFNOSUPPORT: i64 = 97;
const EDESTADDRREQ: i64 = 89;

/// Requests for the host, in order.
pub enum Out {
    Connect(u32, String, u16),
    Send(u32, Vec<u8>),
    Close(u32),
}
pub type Outbox = Rc<RefCell<VecDeque<Out>>>;

pub struct Sock {
    pub udp: bool,
    pub id: u32,
    pub open: bool,
    pub rx: VecDeque<u8>,
    /// Some(Wisp close reason) once the host closed the stream; 2 = a normal close.
    pub closed: Option<u8>,
    pub got_data: bool,
    pub peer: Option<([u8; 4], u16)>,
    /// UDP: answers waiting to be read, with their source address.
    pub dgrams: VecDeque<(Vec<u8>, [u8; 4], u16)>,
    outbox: Outbox,
}

impl Drop for Sock {
    fn drop(&mut self) {
        if self.open && self.closed.is_none() {
            self.outbox.borrow_mut().push_back(Out::Close(self.id));
        }
    }
}

#[derive(Default)]
pub struct Net {
    pub up: bool,
    pub out: Outbox,
    socks: HashMap<u32, Weak<RefCell<Sock>>>,
    next: u32,
    /// Placeholder address n (198.18.0.0 + n + 1) belongs to names[n].
    names: Vec<String>,
}

impl Net {
    pub fn socket(&self, udp: bool) -> Sock {
        Sock { udp, id: 0, open: false, rx: VecDeque::new(), closed: None, got_data: false, peer: None, dgrams: VecDeque::new(), outbox: self.out.clone() }
    }

    fn name_of(&self, ip: [u8; 4]) -> String {
        if ip[0] == 198 && (ip[1] == 18 || ip[1] == 19) {
            let n = ((ip[1] as usize - 18) << 16 | (ip[2] as usize) << 8 | ip[3] as usize).wrapping_sub(1);
            if let Some(name) = self.names.get(n) {
                return name.clone();
            }
        }
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    }

    fn address_of(&mut self, name: &str) -> [u8; 4] {
        let n = match self.names.iter().position(|x| x.eq_ignore_ascii_case(name)) {
            Some(n) => n,
            None => {
                self.names.push(name.to_ascii_lowercase());
                self.names.len() - 1
            }
        } + 1;
        [198, 18 + (n >> 16) as u8, (n >> 8) as u8, n as u8]
    }

    pub fn connect(&mut self, s: &Rc<RefCell<Sock>>, ip: [u8; 4], port: u16) -> i64 {
        let mut sk = s.borrow_mut();
        sk.peer = Some((ip, port));
        if sk.udp {
            return 0;
        }
        if !self.up {
            return -ENETUNREACH;
        }
        self.next += 1;
        sk.id = self.next;
        sk.open = true; // Wisp has no connect acknowledgement: failures arrive as a reset
        self.socks.insert(sk.id, Rc::downgrade(s));
        self.out.borrow_mut().push_back(Out::Connect(sk.id, self.name_of(ip), port));
        0
    }

    /// write/send/sendto. `dest` is sendto's address, for UDP.
    pub fn send(&mut self, s: &Rc<RefCell<Sock>>, data: &[u8], dest: Option<([u8; 4], u16)>) -> Result<usize, i64> {
        let mut sk = s.borrow_mut();
        if sk.udp {
            let (ip, port) = dest.or(sk.peer).ok_or(-EDESTADDRREQ)?;
            if port != 53 {
                return Err(-EAFNOSUPPORT); // shortcut: only DNS over UDP; Wisp's UDP streams could carry the rest
            }
            let reply = self.dns_answer(data).ok_or(-EAFNOSUPPORT)?;
            sk.dgrams.push_back((reply, ip, port));
            return Ok(data.len());
        }
        if !sk.open || sk.closed.is_some() {
            return Err(-EPIPE);
        }
        self.out.borrow_mut().push_back(Out::Send(sk.id, data.to_vec()));
        Ok(data.len())
    }

    /// read/recv/recvfrom. Ok(None) = would block.
    pub fn recv(s: &Rc<RefCell<Sock>>, n: usize, nonblock: bool, peek: bool) -> Result<Option<(Vec<u8>, Option<([u8; 4], u16)>)>, i64> {
        let mut sk = s.borrow_mut();
        if sk.udp {
            let Some((d, ip, port)) = (if peek { sk.dgrams.front().cloned() } else { sk.dgrams.pop_front() }) else {
                return if nonblock { Err(-EAGAIN) } else { Ok(None) };
            };
            return Ok(Some((d[..n.min(d.len())].to_vec(), Some((ip, port)))));
        }
        if sk.rx.is_empty() {
            return match sk.closed {
                Some(r) if r != 2 && !sk.got_data => Err(-ECONNRESET),
                Some(_) => Ok(Some((Vec::new(), None))),
                None if !sk.open => Err(-ENETUNREACH),
                None if nonblock => Err(-EAGAIN),
                None => Ok(None),
            };
        }
        let k = n.min(sk.rx.len());
        let v: Vec<u8> = if peek { sk.rx.iter().take(k).copied().collect() } else { sk.rx.drain(..k).collect() };
        Ok(Some((v, None)))
    }

    pub fn readable(s: &Sock) -> bool {
        !s.rx.is_empty() || s.closed.is_some() || !s.dgrams.is_empty()
    }

    // ---- host side ----

    /// The next request for the host: [op u8][id u32 LE][payload]; op 1 connect (port u16 LE + host), 2 send, 3 close.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        let m = self.out.borrow_mut().pop_front()?;
        let (op, id, payload) = match m {
            Out::Connect(id, host, port) => (1u8, id, [port.to_le_bytes().to_vec(), host.into_bytes()].concat()),
            Out::Send(id, d) => (2, id, d),
            Out::Close(id) => {
                self.socks.remove(&id);
                (3, id, Vec::new())
            }
        };
        Some([vec![op], id.to_le_bytes().to_vec(), payload].concat())
    }

    pub fn data(&mut self, id: u32, d: &[u8]) {
        if let Some(s) = self.socks.get(&id).and_then(|w| w.upgrade()) {
            let mut s = s.borrow_mut();
            s.rx.extend(d);
            s.got_data = true;
        }
    }

    pub fn closed(&mut self, id: u32, reason: u8) {
        if let Some(s) = self.socks.remove(&id).and_then(|w| w.upgrade()) {
            s.borrow_mut().closed = Some(reason);
        }
    }

    /// The proxy went away: every open connection is reset.
    pub fn set_up(&mut self, up: bool) {
        self.up = up;
        if !up {
            for id in self.socks.keys().copied().collect::<Vec<_>>() {
                self.closed(id, 0x03);
            }
        }
    }

    /// Answers an A query with a placeholder address and anything else with no records.
    fn dns_answer(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
            return None;
        }
        let (mut i, mut labels) = (12, Vec::new());
        while *q.get(i)? != 0 {
            let l = q[i] as usize;
            labels.push(String::from_utf8_lossy(q.get(i + 1..i + 1 + l)?).into_owned());
            i += 1 + l;
        }
        let qend = i + 5; // the terminating 0, type and class
        let qtype = u16::from_be_bytes([*q.get(i + 1)?, *q.get(i + 2)?]);
        let mut r = q[..2].to_vec();
        r.extend([0x81, 0x80, 0, 1, 0, (qtype == 1) as u8, 0, 0, 0, 0]); // response, recursion available, NOERROR
        r.extend(q.get(12..qend)?);
        if qtype == 1 {
            let ip = self.address_of(&labels.join("."));
            r.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]); // the queried name, A, IN, ttl 60, 4 bytes
            r.extend(ip);
        }
        Some(r)
    }
}

pub fn sockaddr_in(b: &[u8]) -> Option<([u8; 4], u16)> {
    (b.len() >= 8 && u16::from_le_bytes([b[0], b[1]]) == 2).then(|| ([b[4], b[5], b[6], b[7]], u16::from_be_bytes([b[2], b[3]])))
}

pub fn sockaddr_bytes(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&2u16.to_le_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, (qtype >> 8) as u8, qtype as u8, 0, 1]);
        q
    }

    #[test]
    fn fake_dns_and_streams() {
        let mut net = Net::default();
        net.up = true;
        let a = net.dns_answer(&query("example.com", 1)).unwrap();
        assert_eq!(&a[..2], &[0x12, 0x34]);
        assert_eq!(a[7], 1, "one answer");
        assert_eq!(&a[a.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(net.dns_answer(&query("EXAMPLE.com", 1)).unwrap()[a.len() - 4..], [198, 18, 0, 1], "names are stable");
        assert_eq!(net.dns_answer(&query("example.com", 28)).unwrap()[7], 0, "no AAAA records");
        assert_eq!(net.name_of([198, 18, 0, 1]), "example.com");
        assert_eq!(net.name_of([1, 1, 1, 1]), "1.1.1.1");

        let s = Rc::new(RefCell::new(net.socket(false)));
        assert_eq!(net.connect(&s, [198, 18, 0, 1], 443), 0);
        let c = net.take().unwrap();
        assert_eq!((c[0], &c[5..7], &c[7..]), (1, &443u16.to_le_bytes()[..], &b"example.com"[..]));
        net.send(&s, b"hi", None).unwrap();
        assert_eq!(net.take().unwrap()[5..], *b"hi");
        assert_eq!(Net::recv(&s, 10, true, false), Err(-EAGAIN));
        net.data(1, b"yo");
        assert_eq!(Net::recv(&s, 10, true, false).unwrap().unwrap().0, b"yo");
        net.closed(1, 2);
        assert_eq!(Net::recv(&s, 10, true, false).unwrap().unwrap().0, b"", "EOF after a normal close");
        drop(s);
        assert!(net.take().is_none(), "no close for a stream the host already closed");

        let s2 = Rc::new(RefCell::new(net.socket(false)));
        net.connect(&s2, [1, 1, 1, 1], 80);
        net.take();
        net.closed(2, 0x42);
        assert_eq!(Net::recv(&s2, 10, true, false), Err(-ECONNRESET), "unreachable before any data");
    }
}
