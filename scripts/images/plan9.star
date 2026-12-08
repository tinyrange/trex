"""Construct an installed Bell Labs Plan 9 Fourth Edition PC disk."""

_BOOT_LBA = 63
_BOOT_SIZE = 16 << 20
_ROOT_LBA = 34816
_ROOT_SIZE = 384 << 20

def _distribution(source):
    if source.bytes(0, 6) == b"7z\xbc\xaf\x27\x1c":
        images = [e for e in archive.sevenzip(source).entries if type(e) == "file" and e.path.lower().endswith(".iso")]
        if len(images) != 1:
            fail("expected one Bell Labs Plan 9 distribution ISO")
        source = images[0]
    iso = filesystem.iso9660(source)
    for p in ["/386/9load", "/386/9pcf", "/386/pbslba", "/dist/replica/plan9.db", "/usr/glenda/lib/profile"]:
        if iso.find(p) == None:
            fail("expected Plan 9 Fourth Edition distribution file", p)
    return iso

def _dir(path, mode = 0o555):
    return {"path": path, "owner": "adm", "group": "adm", "mode": 0x80000000 | mode}

def _root(iso):
    rows = [_dir("/"), _dir("/active"), _dir("/archive"), _dir("/snapshot")]
    pending = [p for p in iso["/"].files if p not in ["/$metadata", "/bootdisk.img"]]
    while pending:
        p = pending.pop()
        e = iso[p]
        row = {
            "path": "/active" + p,
            "owner": e.owner,
            "group": e.group,
            "mode": e.plan9_mode,
            "modified": e.mtime,
        }
        if type(e) == "directory":
            pending.extend(e.files)
        else:
            row["data"] = e
        rows.append(row)
    return filesystem.fossil_build(rows, size = _ROOT_SIZE,
                                   config = "fsys main config *\nfsys main open -AV\n")

def _boot(iso):
    root = directory()
    root.write("/9load", iso["/386/9load"])
    root.write("/9pcf", iso["/386/9pcf"])
    root.write("/plan9.ini", """bootfile=sdC0!dos!9pcf
nobootprompt=local!#S/sdC0/fossil
bootargs=local!#S/sdC0/fossil
bootdisk=/dev/sdC0/
user=glenda
console=0
monitor=vga
vgasize=800x600x32
mouseport=ps2
""")
    fat = filesystem.fat16(root, size = _BOOT_SIZE, boot_code = iso["/386/pbslba"],
                           hidden_sectors = _BOOT_LBA, file_order = ["/9load"], directory_label = False)
    # Plan 9's pbslba uses the FAT volume ID field for the absolute LBA
    # of the root directory. It reads 9LOAD sequentially from that volume.
    root_lba = _BOOT_LBA + binary.read_u16le(fat, 14) + binary.read_u8(fat, 16) * binary.read_u16le(fat, 22)
    return fat.splice(39, 4, binary.u32le(root_lba))

def plan9_disk(source):
    iso = _distribution(source)
    root = _root(iso)
    # The Plan 9 primary partition's second sector is its named slice table.
    label = bytes("part fossil 2 %d\n" % (2 + root.size // 512))
    partition = binary.concat([bytes([0]) * 512, label, bytes([0]) * (512 - len(label)), root])
    return filesystem.mbr(_ROOT_LBA * 512 + partition.size).partitions(primary = [
        {"filesystem": _boot(iso), "start_lba": _BOOT_LBA, "type": 0x06, "bootable": True},
        {"filesystem": partition, "start_lba": _ROOT_LBA, "type": 0x39},
    ])

def plan9_machine(disk, memory = 128 << 20):
    return vmm.start(vmm.machine(architecture = "i386", memory = memory,
        disks = [vmm.disk(disk, bus = "ide", unit = 0, snapshot = True)],
        channels = [vmm.channel("serial", name = "console")],
        display = vmm.display("capturable")), cc.backend(svga = True))
