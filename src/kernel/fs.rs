//! In-memory file system, populated from a root filesystem tarball.

use std::collections::BTreeMap;

pub type Ino = usize;
pub const ROOT: Ino = 0;

pub const ENOENT: i64 = 2;
pub const ENOTDIR: i64 = 20;
pub const ELOOP: i64 = 40;
pub const EEXIST: i64 = 17;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFCHR: u32 = 0o020000;

pub enum Kind {
    Dir(BTreeMap<Vec<u8>, Ino>),
    File(Vec<u8>),
    Link(Vec<u8>),
    Dev(u32),
}

pub struct Inode {
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub nlink: u32,
    pub parent: Ino,
}

pub struct Fs {
    pub nodes: Vec<Inode>,
}

impl Fs {
    pub fn new() -> Fs {
        Fs { nodes: vec![Inode { kind: Kind::Dir(BTreeMap::new()), mode: S_IFDIR | 0o755, uid: 0, gid: 0, mtime: 0, nlink: 2, parent: ROOT }] }
    }

    pub fn is_dir(&self, i: Ino) -> bool {
        matches!(self.nodes[i].kind, Kind::Dir(_))
    }
    pub fn entries(&self, i: Ino) -> Option<&BTreeMap<Vec<u8>, Ino>> {
        match &self.nodes[i].kind {
            Kind::Dir(e) => Some(e),
            _ => None,
        }
    }
    pub fn entries_mut(&mut self, i: Ino) -> Option<&mut BTreeMap<Vec<u8>, Ino>> {
        match &mut self.nodes[i].kind {
            Kind::Dir(e) => Some(e),
            _ => None,
        }
    }

    /// Creates `name` in `dir` (replacing any entry) and returns its inode.
    pub fn add(&mut self, dir: Ino, name: &[u8], kind: Kind, mode: u32, mtime: i64) -> Ino {
        let i = self.nodes.len();
        self.nodes.push(Inode { kind, mode, uid: 0, gid: 0, mtime, nlink: 1, parent: dir });
        self.entries_mut(dir).unwrap().insert(name.to_vec(), i);
        i
    }

    /// Hard link: another name for an existing inode.
    pub fn link(&mut self, dir: Ino, name: &[u8], target: Ino) {
        self.nodes[target].nlink += 1;
        self.entries_mut(dir).unwrap().insert(name.to_vec(), target);
    }

    pub fn resolve(&self, cwd: Ino, path: &[u8], follow: bool) -> Result<Ino, i64> {
        self.walk(cwd, path, follow, 0)
    }

    fn walk(&self, start: Ino, path: &[u8], follow: bool, depth: u32) -> Result<Ino, i64> {
        if depth > 40 {
            return Err(ELOOP);
        }
        let mut cur = if path.first() == Some(&b'/') { ROOT } else { start };
        let comps: Vec<&[u8]> = path.split(|&c| c == b'/').filter(|c| !c.is_empty()).collect();
        for (k, c) in comps.iter().enumerate() {
            let e = self.entries(cur).ok_or(ENOTDIR)?;
            if *c == b"." {
                continue;
            }
            if *c == b".." {
                cur = self.nodes[cur].parent;
                continue;
            }
            let mut next = *e.get(*c).ok_or(ENOENT)?;
            if let Kind::Link(t) = &self.nodes[next].kind {
                if k + 1 < comps.len() || follow {
                    next = self.walk(cur, t, true, depth + 1)?;
                }
            }
            cur = next;
        }
        Ok(cur)
    }

    /// Splits a path into its (resolved) parent directory and final name.
    pub fn resolve_parent(&self, cwd: Ino, path: &[u8]) -> Result<(Ino, Vec<u8>), i64> {
        let trimmed = {
            let mut p = path;
            while p.len() > 1 && p.ends_with(b"/") {
                p = &p[..p.len() - 1];
            }
            p
        };
        let (dir, name) = match trimmed.iter().rposition(|&c| c == b'/') {
            Some(k) => (if k == 0 { &b"/"[..] } else { &trimmed[..k] }, &trimmed[k + 1..]),
            None => (&b"."[..], trimmed),
        };
        if name.is_empty() || name == b"." || name == b".." {
            return Err(EEXIST);
        }
        let d = self.resolve(cwd, dir, true)?;
        if !self.is_dir(d) {
            return Err(ENOTDIR);
        }
        Ok((d, name.to_vec()))
    }

    /// Absolute path of a directory (for getcwd).
    pub fn path_of(&self, mut i: Ino) -> Vec<u8> {
        let mut parts = Vec::new();
        while i != ROOT {
            let p = self.nodes[i].parent;
            let name = self.entries(p).and_then(|e| e.iter().find(|(_, v)| **v == i).map(|(k, _)| k.clone()));
            parts.push(name.unwrap_or_default());
            i = p;
        }
        if parts.is_empty() {
            return b"/".to_vec();
        }
        parts.iter().rev().flat_map(|p| [b"/".as_slice(), p].concat()).collect()
    }

    fn mkdir_p(&mut self, path: &[u8], mode: u32, mtime: i64) -> Ino {
        let mut cur = ROOT;
        for c in path.split(|&c| c == b'/').filter(|c| !c.is_empty() && *c != b".") {
            cur = match self.entries(cur).and_then(|e| e.get(c).copied()) {
                Some(i) if self.is_dir(i) => i,
                _ => self.add(cur, c, Kind::Dir(BTreeMap::new()), S_IFDIR | mode, mtime),
            };
        }
        cur
    }

    /// Loads a ustar/pax/GNU tar archive (uncompressed).
    pub fn load_tar(&mut self, tar: &[u8]) {
        let oct = |b: &[u8]| {
            let s = std::str::from_utf8(b).unwrap_or("").trim_matches(|c: char| c == '\0' || c == ' ');
            u64::from_str_radix(s, 8).unwrap_or(0)
        };
        let cstr = |b: &[u8]| b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())].to_vec();
        let mut off = 0;
        let mut long_name: Option<Vec<u8>> = None;
        let mut long_link: Option<Vec<u8>> = None;
        while off + 512 <= tar.len() {
            let h = &tar[off..off + 512];
            if h.iter().all(|&b| b == 0) {
                break;
            }
            let size = oct(&h[124..136]) as usize;
            let data = &tar[(off + 512).min(tar.len())..(off + 512 + size).min(tar.len())];
            off += 512 + size.div_ceil(512) * 512;
            let typ = h[156];
            match typ {
                b'L' => {
                    long_name = Some(cstr(data));
                    continue;
                }
                b'K' => {
                    long_link = Some(cstr(data));
                    continue;
                }
                b'x' => {
                    // pax records: "<len> key=value\n"
                    for rec in data.split(|&c| c == b'\n') {
                        let rec = rec.splitn(2, |&c| c == b' ').nth(1).unwrap_or(&[]);
                        if let Some(v) = rec.strip_prefix(b"path=") {
                            long_name = Some(v.to_vec());
                        } else if let Some(v) = rec.strip_prefix(b"linkpath=") {
                            long_link = Some(v.to_vec());
                        }
                    }
                    continue;
                }
                b'g' => continue,
                _ => {}
            }
            let mut name = long_name.take().unwrap_or_else(|| {
                let prefix = cstr(&h[345..500]);
                let n = cstr(&h[0..100]);
                if &h[257..262] == b"ustar" && !prefix.is_empty() { [prefix, b"/".to_vec(), n].concat() } else { n }
            });
            let link = long_link.take().unwrap_or_else(|| cstr(&h[157..257]));
            while name.ends_with(b"/") {
                name.pop();
            }
            let name = name.strip_prefix(b"./").map(|n| n.to_vec()).unwrap_or(name);
            if name.is_empty() || name == b"." {
                continue;
            }
            let mode = oct(&h[100..108]) as u32 & 0o7777;
            let mtime = oct(&h[136..148]) as i64;
            let (dir, base) = match name.iter().rposition(|&c| c == b'/') {
                Some(k) => (self.mkdir_p(&name[..k], 0o755, mtime), name[k + 1..].to_vec()),
                None => (ROOT, name.clone()),
            };
            let ino = match typ {
                b'5' => {
                    let d = self.mkdir_p(&name, mode, mtime);
                    self.nodes[d].mode = S_IFDIR | mode;
                    d
                }
                b'2' => self.add(dir, &base, Kind::Link(link), S_IFLNK | 0o777, mtime),
                b'1' => match self.resolve(ROOT, &link, false) {
                    Ok(t) => {
                        self.link(dir, &base, t);
                        t
                    }
                    Err(_) => continue,
                },
                b'0' | 0 | b'7' => self.add(dir, &base, Kind::File(data.to_vec()), S_IFREG | mode, mtime),
                _ => continue, // device nodes and fifos come from the kernel instead
            };
            self.nodes[ino].uid = oct(&h[108..116]) as u32;
            self.nodes[ino].gid = oct(&h[116..124]) as u32;
        }
    }

    /// The device nodes and directories the kernel provides.
    pub fn add_devices(&mut self) {
        let dev = self.mkdir_p(b"/dev", 0o755, 0);
        for (name, id) in [(&b"null"[..], 1), (b"zero", 2), (b"tty", 3), (b"console", 5), (b"urandom", 4), (b"random", 4), (b"fetch", 6)] {
            self.add(dev, name, Kind::Dev(id), S_IFCHR | 0o666, 0);
        }
        for d in [&b"/tmp"[..], b"/proc", b"/root", b"/dev/pts", b"/dev/shm"] {
            self.mkdir_p(d, if d == b"/tmp" { 0o1777 } else { 0o755 }, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_entry(name: &str, typ: u8, data: &[u8], link: &str) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000755");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = typ;
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[257..262].copy_from_slice(b"ustar");
        let mut v = h;
        v.extend(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
        v
    }

    #[test]
    fn tar_and_paths() {
        let mut t = tar_entry("./bin/", b'5', b"", "");
        t.extend(tar_entry("./bin/busybox", b'0', b"ELF", ""));
        t.extend(tar_entry("./bin/sh", b'2', b"", "/bin/busybox"));
        t.extend(tar_entry("./usr/bin/env", b'2', b"", "../../bin/busybox"));
        t.extend(vec![0; 1024]);
        let mut fs = Fs::new();
        fs.load_tar(&t);
        let bb = fs.resolve(ROOT, b"/bin/busybox", true).unwrap();
        assert_eq!(fs.resolve(ROOT, b"/bin/sh", true), Ok(bb));
        assert_eq!(fs.resolve(ROOT, b"/usr/bin/env", true), Ok(bb));
        assert_ne!(fs.resolve(ROOT, b"/bin/sh", false), Ok(bb));
        let usr = fs.resolve(ROOT, b"/usr/bin", true).unwrap();
        assert_eq!(fs.path_of(usr), b"/usr/bin");
        assert_eq!(fs.resolve(usr, b"../../bin/./busybox", true), Ok(bb));
        assert_eq!(fs.resolve(ROOT, b"/nope", true), Err(ENOENT));
        assert_eq!(fs.resolve_parent(ROOT, b"/tmp/x/").unwrap_err(), ENOENT);
    }
}
