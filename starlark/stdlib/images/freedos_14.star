"""Construct an installed FreeDOS 1.4 disk from the original LiteUSB ZIP."""

BIOS_CHS = (66, 16, 63)
_PARTITION_LBA = 63
_VOLUME_SIZE = 32 << 20

def freedos_14_disk(source):
    """Install the release's base packages and boot directly to FreeCOM."""
    images = [f for f in archive.zip(source).files if f.path == "FD14LITE.img"]
    if len(images) != 1:
        fail("FreeDOS 1.4 LiteUSB must contain FD14LITE.img")
    partitions = filesystem.mbr(images[0]).partitions
    if len(partitions) != 1 or not partitions[0].bootable:
        fail("FreeDOS LiteUSB must contain one active FAT partition")
    volume = filesystem.fat(partitions[0].file)

    root = directory()
    root.write("/KERNEL.SYS", volume["/KERNEL.SYS"])
    root.write("/COMMAND.COM", volume["/COMMAND.COM"])
    for path in volume["/PACKAGES/BASE"].files:
        if path.lower().endswith(".zip"):
            for member in archive.zip(volume[path]).files:
                name = member.path
                if member.entry_type == "directory":
                    continue
                if "\\" in name or any([part in ["", ".", ".."] for part in name.split("/")]):
                    fail("invalid FreeDOS package path " + name)
                root.write("/FREEDOS/" + name, member)
    for path in ["/FREEDOS/BIN/HimemX.exe", "/FREEDOS/BIN/EDIT.EXE"]:
        if root.find(path) == None:
            fail("FreeDOS LiteUSB base packages are missing " + path)

    root.write("/FDCONFIG.SYS", "DEVICE=C:\\FREEDOS\\BIN\\HIMEMX.EXE\r\nDOS=HIGH\r\nFILES=40\r\nBUFFERS=20\r\nSHELL=C:\\COMMAND.COM /P\r\n")
    root.write("/AUTOEXEC.BAT", "@ECHO OFF\r\nSET DOSDIR=C:\\FREEDOS\r\nPATH %DOSDIR%\\BIN\r\nPROMPT $P$G\r\n")
    partition = filesystem.fat16(root, size = _VOLUME_SIZE,
        boot_code = volume["/$metadata/boot_sector.bin"], hidden_sectors = _PARTITION_LBA,
        label = "FREEDOS", file_order = ["/KERNEL.SYS", "/COMMAND.COM"], directory_label = False)
    size = BIOS_CHS[0] * BIOS_CHS[1] * BIOS_CHS[2] * 512
    return filesystem.mbr(size, disk_signature = 0x34314446).partition(
        partition, bootable = True, type = 0x06, start_lba = _PARTITION_LBA)
