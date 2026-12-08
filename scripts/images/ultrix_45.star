"""Construct the Ultrix 4.5 system disk for a VAX-11/780 and RP06."""

_RP06_SECTORS = 815 * 19 * 22
_ROOT_SIZE = 96 << 20
_INSTALL_TIME = 811368000 # 1995-09-17 20:00 UTC
_START_OF_1995 = 788918400
_MODES = {
    "directory": 0o040000,
    "file": 0o100000,
    "hardlink": 0o100000,
    "symlink": 0o120000,
    "character_device": 0o020000,
    "block_device": 0o060000,
    "fifo": 0o010000,
}

def _file(path, data, mode = 0o644):
    return {"path": path, "mode": 0o100000 | mode, "data": data}

def _dump_rows(root):
    rows = {}
    by_inode = {}
    for e in root.entries:
        p = e.path[1:] or "."
        if p.startswith("install.tmp") or p in [".profile", ".updprofile", "sysupd", "vmunix.sas", "netload"]:
            continue
        row = {"path": p, "mode": e.mode, "uid": e.uid, "gid": e.gid, "mtime": e.modified}
        if e.entry_type == "file":
            if e.inode in by_inode:
                row.update(hardlink = True, target = by_inode[e.inode])
            else:
                row["data"] = e.data
                by_inode[e.inode] = p
        elif e.entry_type == "symlink":
            row["target"] = e.data.read()
        elif e.entry_type in ["character_device", "block_device"]:
            row.update(major = e.device >> 8, minor = e.device & 255)
        rows[p] = row
    return rows

def _package(rows, source, zero_padding = False):
    for e in archive.tar(archive.compress(source, zero_padding = zero_padding)).entries:
        kind = e.entry_type
        p = e.path[1:] or "."
        row = {"path": p, "mode": _MODES[kind] | (e.mode & 0o7777), "uid": e.uid, "gid": e.gid, "mtime": max(e.mtime, 0)}
        if kind == "file":
            row["data"] = e
        elif kind == "symlink":
            row["target"] = e.link
        elif kind == "hardlink":
            row.update(hardlink = True, target = e.link.removeprefix("./").lstrip("/"))
        elif kind in ["character_device", "block_device"]:
            row.update(major = e.major, minor = e.minor)
        rows[p] = row

def ultrix_system(source):
    disc = archive.bzip2(source) if source.bytes(0, 3) == b"BZh" else source
    volume = filesystem.ufs(disc)
    root = archive.bsd_dump(volume.find("/VAX/BASE/ROOT").data)
    rows = _dump_rows(root)
    for subset in ["ULTBASE450", "ULTBIN450", "ULTINET450"]:
        # The original ULTBIN450 ends with fixed-block zero padding.
        _package(rows, volume.find("/VAX/BASE/" + subset).data, zero_padding = subset == "ULTBIN450")
    for name in ["rc", "rc.local", "ttys", "passwd", "group", "hosts", "printcap", "termcap", "services", "protocols", "elcsd.conf"]:
        dest = "etc/" + name
        original = rows.get("etc/.new.." + name)
        if original != None and dest not in rows:
            rows[dest] = dict(original, path = dest)
    rows[".profile"] = _file(".profile", root.find("/real.profile").data)
    rows["etc/fstab"] = _file("etc/fstab", b"/dev/hp0a:/:rw:1:1:ufs::\n")
    startup = rows["etc/rc.local"]
    rows["etc/rc.local"] = dict(startup, data = startup["data"].read().replace("/bin/hostname myname\n", "/bin/hostname ultrix\n"))
    hosts = rows["etc/hosts"]
    rows["etc/hosts"] = dict(hosts, data = hosts["data"].read().rstrip("\n") + "\n127.0.0.1 ultrix\n")
    # /usr/adm links to var/adm. The stock elcsd configuration writes here.
    rows.setdefault("usr/var/adm/syserr", {"path": "usr/var/adm/syserr", "mode": 0o040755})
    rows["vmunix"] = _file("vmunix", root.find("/vmunix").data, 0o755)
    # The RP06 disk nodes specified by the distribution's MAKEDEV hp0 case.
    for minor, partition in enumerate(["a", "b", "c"]):
        for prefix, mode, major in [("hp", 0o060640, 0), ("rhp", 0o020640, 4)]:
            p = "dev/" + prefix + "0" + partition
            rows[p] = {"path": p, "mode": mode, "major": major, "minor": minor}
    for p in ["etc/init", "dev/console", "bin/sh", "ultrixboot", "vmb.exe", "etc/rc"]:
        if p not in rows:
            fail("Ultrix releases must provide " + p)
    for p, row in rows.items():
        if row.get("hardlink"):
            target = rows.get(row["target"])
            if target == None:
                fail("missing Ultrix hardlink target", p, row["target"])
            # setld uses link(2), which inherits the target's inode.
            rows[p] = dict(row, mode = target["mode"], uid = target["uid"], gid = target["gid"], mtime = target["mtime"])
    fs = filesystem.ffs_build(rows.values(), size = _ROOT_SIZE, layout = "ultrix", timestamp = _INSTALL_TIME)
    return filesystem.ultrix_disk(fs, disc.slice(0, 8192), _RP06_SECTORS), root.find("/vmb.exe").data

def ultrix_machine(disk, vmb, memory = 16 << 20, boot_flags = 0x10008):
    # The VAX TOD register counts hundredths of a second since January 1.
    todr = 0x10000000 + (_INSTALL_TIME - _START_OF_1995) * 100
    return emulator.vax(disk, memory = memory, writable = True, vmb = vmb, boot_flags = boot_flags, todr = todr)
