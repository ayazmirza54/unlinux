#!/usr/bin/env python3
"""Packs each app in web/apps.json into web/apps/<id>.tar.gz: the app's Alpine
aarch64 packages plus every dependency the base minirootfs lacks, unpacked into
one plain tarball the browser kernel can lay over its file system.

usage: fetch-apps.py ROOTFS.tar.gz OUTDIR [APP_ID ...]"""
import gzip, io, json, os, re, sys, tarfile, urllib.request

MIRROR = "https://dl-cdn.alpinelinux.org/alpine/v3.22"
REPOS = ["main", "community"]

def get(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()

def index():
    pkgs, provides = {}, {}
    for repo in REPOS:
        raw = tarfile.open(fileobj=io.BytesIO(get(f"{MIRROR}/{repo}/aarch64/APKINDEX.tar.gz"))).extractfile("APKINDEX").read().decode()
        for block in raw.strip().split("\n\n"):
            f = {}
            for line in block.splitlines():
                if line[1:2] == ":":
                    f.setdefault(line[0], line[2:])
            if "P" not in f or f["P"] in pkgs:
                continue
            f["repo"] = repo
            pkgs[f["P"]] = f
            for p in f.get("p", "").split():
                provides.setdefault(re.split(r"[=<>~]", p)[0], f["P"])
    return pkgs, provides

def installed(rootfs):
    with tarfile.open(rootfs) as t:
        db = t.extractfile(next(n for n in t.getnames() if n.endswith("lib/apk/db/installed"))).read().decode()
    names = set(re.findall(r"^P:(.+)$", db, re.M))
    provided = set()
    for p in re.findall(r"^p:(.+)$", db, re.M):
        provided.update(re.split(r"[=<>~]", x)[0] for x in p.split())
    return names, provided

def resolve(wanted, pkgs, provides, base, base_provides):
    out, todo = [], list(wanted)
    while todo:
        dep = re.split(r"[=<>~]", todo.pop())[0]
        if dep.startswith("!") or dep in base or dep in base_provides:
            continue
        name = dep if dep in pkgs else provides.get(dep)
        if name is None:
            raise SystemExit(f"cannot resolve {dep}")
        if name in out or name in base:
            continue
        out.append(name)
        todo.extend(pkgs[name].get("D", "").split())
    return out

def pack(names, pkgs, dest):
    with tarfile.open(dest, "w:gz", format=tarfile.PAX_FORMAT) as out:
        seen = set()
        for name in names:
            f = pkgs[name]
            apk = get(f"{MIRROR}/{f['repo']}/aarch64/{name}-{f['V']}.apk")
            # an .apk is gzip members (signature, control, data) of one concatenated tar
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(apk)), mode="r:", ignore_zeros=True) as t:
                for m in t:
                    if m.name.startswith(".") or m.name in seen:
                        continue
                    seen.add(m.name)
                    m.pax_headers = {}  # drop apk checksums; long names get fresh headers
                    out.addfile(m, t.extractfile(m) if m.isfile() else None)

def main():
    rootfs, outdir, only = sys.argv[1], sys.argv[2], set(sys.argv[3:])
    apps = json.load(open(os.path.join(os.path.dirname(__file__), "apps.json")))
    pkgs, provides = index()
    base, base_provides = installed(rootfs)
    os.makedirs(outdir, exist_ok=True)
    for app in apps:
        if only and app["id"] not in only:
            continue
        names = resolve(app["packages"], pkgs, provides, base, base_provides)
        dest = os.path.join(outdir, app["id"] + ".tar.gz")
        pack(names, pkgs, dest)
        print(f"{app['id']}: {len(names)} packages, {os.path.getsize(dest) / 1048576:.1f} MiB")

if __name__ == "__main__":
    main()
