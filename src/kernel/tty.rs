//! The console tty: termios, a canonical-mode line editor, ^C/^\ signals and
//! output post-processing. Bytes typed in the page come in through `input`.

use std::collections::VecDeque;

const ISIG: u32 = 1;
const ICANON: u32 = 2;
const ECHO: u32 = 8;
const ICRNL: u32 = 0x100;
const OPOST: u32 = 1;
const ONLCR: u32 = 4;
const VINTR: usize = 0;
const VQUIT: usize = 1;
const VERASE: usize = 2;
const VKILL: usize = 3;
const VEOF: usize = 4;
const VMIN: usize = 6;

pub struct Tty {
    /// Kernel `struct termios`: iflag, oflag, cflag, lflag, line, cc[19].
    pub termios: [u8; 36],
    lines: VecDeque<Vec<u8>>, // completed canonical lines; empty = EOF
    raw: VecDeque<u8>,
    line: Vec<u8>,
    pub fg: i32,
    /// Session leader pid, for knowing when the terminal's session ended.
    pub leader: i32,
    pub rows: u16,
    pub cols: u16,
    pub out: Vec<u8>,
}

impl Tty {
    pub fn new(cols: u16, rows: u16) -> Tty {
        let mut t = [0u8; 36];
        t[0..4].copy_from_slice(&(ICRNL | 0x400).to_le_bytes()); // ICRNL | IXON
        t[4..8].copy_from_slice(&(OPOST | ONLCR).to_le_bytes());
        t[8..12].copy_from_slice(&0xbfu32.to_le_bytes()); // B38400 | CS8 | CREAD
        t[12..16].copy_from_slice(&(ISIG | ICANON | ECHO | 0x10 | 0x20 | 0x200 | 0x800 | 0x8000).to_le_bytes());
        let cc = [3u8, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0, 0, 0];
        t[17..36].copy_from_slice(&cc);
        Tty { termios: t, lines: VecDeque::new(), raw: VecDeque::new(), line: Vec::new(), fg: 1, leader: 1, rows, cols, out: Vec::new() }
    }

    fn flag(&self, k: usize) -> u32 {
        u32::from_le_bytes(self.termios[4 * k..4 * k + 4].try_into().unwrap())
    }
    fn cc(&self, k: usize) -> u8 {
        self.termios[17 + k]
    }

    /// Feeds typed bytes; returns the signals to send to the foreground group.
    pub fn input(&mut self, bytes: &[u8]) -> Vec<u32> {
        let (iflag, lflag) = (self.flag(0), self.flag(3));
        let mut sigs = Vec::new();
        for &b in bytes {
            let c = if iflag & ICRNL != 0 && b == b'\r' { b'\n' } else { b };
            if lflag & ISIG != 0 && (c == self.cc(VINTR) || c == self.cc(VQUIT)) {
                sigs.push(if c == self.cc(VINTR) { 2 } else { 3 });
                self.line.clear();
                self.raw.clear();
                if lflag & ECHO != 0 {
                    self.write(if c == 3 { b"^C" } else { b"^\\" }); // ECHOCTL; the shell prints the newline
                }
                continue;
            }
            if lflag & ICANON == 0 {
                self.raw.push_back(c);
                if lflag & ECHO != 0 {
                    self.write(&[c]);
                }
                continue;
            }
            if c == self.cc(VERASE) || c == 8 {
                if self.line.pop().is_some() && lflag & ECHO != 0 {
                    self.write(b"\x08 \x08");
                }
            } else if c == self.cc(VKILL) {
                for _ in 0..self.line.len() {
                    self.write(b"\x08 \x08");
                }
                self.line.clear();
            } else if c == self.cc(VEOF) {
                self.lines.push_back(std::mem::take(&mut self.line));
            } else {
                self.line.push(c);
                if lflag & ECHO != 0 {
                    self.write(&[c]);
                }
                if c == b'\n' {
                    self.lines.push_back(std::mem::take(&mut self.line));
                }
            }
        }
        sigs
    }

    pub fn readable(&self) -> bool {
        if self.flag(3) & ICANON != 0 { !self.lines.is_empty() } else { !self.raw.is_empty() || self.cc(VMIN) == 0 }
    }

    /// None: would block. Some(empty): end of file.
    pub fn read(&mut self, n: usize) -> Option<Vec<u8>> {
        if self.flag(3) & ICANON != 0 {
            let mut l = self.lines.pop_front()?;
            if l.len() > n {
                let rest = l.split_off(n);
                self.lines.push_front(rest);
            }
            return Some(l);
        }
        if self.raw.is_empty() {
            // completed lines typed before raw mode still count
            if let Some(l) = self.lines.pop_front() {
                self.raw.extend(l);
            } else {
                return if self.cc(VMIN) == 0 { Some(Vec::new()) } else { None };
            }
        }
        let k = n.min(self.raw.len());
        Some(self.raw.drain(..k).collect())
    }

    pub fn pending(&self) -> usize {
        self.lines.iter().map(|l| l.len()).sum::<usize>() + self.raw.len()
    }

    pub fn write(&mut self, data: &[u8]) {
        let o = self.flag(1);
        for &b in data {
            if b == b'\n' && o & OPOST != 0 && o & ONLCR != 0 {
                self.out.push(b'\r');
            }
            self.out.push(b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_and_raw() {
        let mut t = Tty::new(80, 24);
        assert!(t.read(100).is_none());
        t.input(b"ab\x7fc\r");
        assert_eq!(t.read(100).unwrap(), b"ac\n");
        assert_eq!(t.out, b"ab\x08 \x08c\r\n");
        assert_eq!(t.input(b"x\x03"), vec![2]);
        assert!(t.read(10).is_none());
        t.input(b"\x04");
        assert_eq!(t.read(10).unwrap(), b"");
        t.termios[12] &= !(ICANON as u8 | ECHO as u8);
        t.input(b"q");
        assert_eq!(t.read(10).unwrap(), b"q");
    }
}
