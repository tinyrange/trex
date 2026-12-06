"""Optional NETWORK construction smoke using current Alpine v3.22 packages.

Run: go run ./cmd/trex scripts/smoke/alpine_formats.star
The packages are the versions Alpine's signed index lists at run time.
No files are extracted/written, no install effects executed and no VM started.
This is deliberately excluded from the offline test.star suite.
"""

load("@stdlib//unix:alpine.star", "current_packages")
load("//scripts/examples:linux_image.star", "construct")

def main(args):
    if args:
        fail("alpine_formats.star takes no arguments")
    packages = current_packages(["busybox", "musl", "linux-virt"])
    result = construct(
        packages,
        init = "#!/bin/sh\nexec /bin/busybox sh\n",
        modifications = [{"path": "bin/sh", "mode": 0o120777, "target": "busybox"}],
        requested_modules = ["virtio_blk", "virtio_pci", "ext4"],
        module_aliases = {"crc32c": "crc32c_generic"},
        # Native initramfs construction replaces this package capability for
        # this experiment; it does not claim to install Alpine's generator.
        external = ["initramfs-generator"],
    )
    disk = {e.path: e for e in filesystem.ext4(result["rootfs"]).entries}
    initrd = {e["path"]: e for e in archive.cpio(result["initramfs"])}
    checked = 0
    for package in packages:
        for entry in package["entries"]:
            if entry["mode"] & 0o170000 != 0o100000 or entry.get("hardlink", False):
                continue
            path = entry["path"]
            if digest(entry["data"]) != digest(disk[path].data):
                fail("ext4 payload identity mismatch: " + path)
            if path in initrd and digest(entry["data"]) != digest(initrd[path]["data"]):
                fail("CPIO payload identity mismatch: " + path)
            checked += 1
    print("PASS Alpine formats:", checked, "file hashes; release", result["kernel"]["release"], "initramfs bytes", result["initramfs"].size, "ext4 bytes", result["rootfs"].size, "effects retained", len(result["plan"]["effects"]))
