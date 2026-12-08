"""Boot the installed Ultrix 4.5 RP06 and verify a writable UFS root."""

load("//scripts/images:ultrix_45.star", "ultrix_machine", "ultrix_system")

def _expect(vm, lines, marker):
    received = ""
    deadline = clock.monotonic() + 180
    while clock.monotonic() < deadline:
        stop = vm.run(400000)
        raw = vm.console.read_available(maximum = 8192)
        if raw:
            chunk = str(bytes([b & 127 for b in raw.elems()]))
            lines.append(chunk)
            received = (received + chunk)[-8192:]
        if stop.reason != "budget":
            fail(stop.reason, received)
        if marker in received:
            return received
    fail("Ultrix did not reach " + marker, received)

def main(args):
    if len(args) != 2:
        fail("usage: scripts/smoke/ultrix_vax.star DISTRIBUTION.ufs-or.bz2 CONSOLE.txt")
    disk, vmb = ultrix_system(open(args[0]))
    vm = ultrix_machine(disk, vmb)
    lines = []
    boot = _expect(vm, lines, "login: ")
    if "/dev/hp0a:" not in boot or "fragmentation)" not in boot:
        fail("Ultrix did not report the root filesystem check", boot)
    vm.console.write_available(b"root\r")
    _expect(vm, lines, "# ")
    vm.console.write_available(b"uname -a\r/etc/mount\recho trex-ultrix-proof > /tmp/trex-proof\rcat /tmp/trex-proof\r")
    verified = _expect(vm, lines, "# # trex-ultrix-proof\r\n# ")
    if "ULTRIX ultrix 4.5 0 VAX" not in verified or "/dev/hp0a on / type ufs" not in verified:
        fail("Ultrix did not identify the installed VAX system and its UFS root", verified)
    write(args[1], "".join(lines).replace("\r\n", "\n").replace("\n\r", "\n"))
    print("Ultrix completed fsck, logged in as root and saved and reopened a file on UFS.")
