"""FreeDOS, KolibriOS and Haiku on CrumbleCracker."""

load("@stdlib//images:freedos_14.star", "BIOS_CHS", "freedos_14_disk")
load("@stdlib//images:haiku.star", "haiku_disk")
load("@stdlib//images:kolibrios.star", "kolibrios_disk")

def _source(media, urls, name):
    if "system" in media:
        return media["system"]
    lab_phase("preparing", "Opening the original " + name)
    return http_file(urls, name = name)

def freedos(kind, cfg, media, lan, mac, trust):
    source = _source(media, [
        "https://fd.lod.bz/releases/1.4/FD14-LiteUSB.zip",
        "https://ftp.icm.edu.pl/pub/msdos/freedos/distributions/1.4/FD14-LiteUSB.zip",
    ], "FreeDOS 1.4 LiteUSB ZIP")
    lab_phase("preparing", "Installing the FreeDOS base packages into a FAT16 disk")
    disk = block.overlay(block.device(freedos_14_disk(source)), max_dirty_bytes = 64 << 20)
    vm = vmm.start(vmm.machine(architecture = "i386", memory = cfg["memoryMiB"] << 20,
        disks = [vmm.disk(disk, bus = "ide", unit = 0, chs = BIOS_CHS)],
        display = vmm.display("capturable")), cc.backend())
    return {"vm": vm}

def kolibrios(kind, cfg, media, lan, mac, trust):
    source = _source(media, [
        "https://builds.kolibrios.org/ci/0.7.7.0-9272-g275c7e28/en_US/kolibrios-0.7.7.0-9272-g275c7e28-en_US.raw",
    ], "KolibriOS hybrid image")
    lab_phase("preparing", "Constructing the KolibriOS EFI and RAM disk filesystems")
    disk = kolibrios_disk(source)
    vm = vmm.start(vmm.machine(architecture = "x86_64", memory = cfg["memoryMiB"] << 20,
        disks = [vmm.disk(disk, bus = "ide", unit = 0, snapshot = True)],
        display = vmm.display("capturable")), cc.backend(uefi = True, acpi = True, pci_ide = True, hpet = True))
    return {"vm": vm, "display_ready": {"width": 800, "height": 600, "detail": 0.08}}

def haiku(kind, cfg, media, lan, mac, trust):
    iso = _source(media, [
        "https://mirror.aarnet.edu.au/pub/haiku/r1beta6/haiku-r1beta6-x86_64-anyboot.iso",
        "https://ftp.osuosl.org/pub/haiku/r1beta6/haiku-r1beta6-x86_64-anyboot.iso",
    ], "Haiku R1/beta6 x86-64 anyboot ISO")
    lab_phase("preparing", "Constructing the Haiku EFI and BFS volumes")
    disk = haiku_disk(iso)
    vm = vmm.start(vmm.machine(architecture = "x86_64", memory = cfg["memoryMiB"] << 20,
        disks = [vmm.disk(disk, bus = "nvme", unit = 0, snapshot = True)],
        channels = [vmm.channel("serial", name = "console")],
        display = vmm.display("capturable")), cc.backend(uefi = True, acpi = True, hpet = True))
    return {"vm": vm, "console": vm.channel("console"), "display_ready": {"width": 800, "height": 600, "detail": 0.10}}
