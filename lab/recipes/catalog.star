"""Built-in machines, network appliances and boot entry points."""

load("@stdlib//lab:catalog.star", "LAN", "disk", "field", "machine", "memory", "option")

def _address():
    return field("address", "Static IPv4 address", "Network", "string", default = "",
                 help = "Optional address on the isolated Ethernet segment. Use CIDR notation, for example 10.20.0.30/24.")

def _router():
    return machine("router", "Router", 0, "Infrastructure", "Networking", "Provide DHCP and local DNS on an isolated switch.", "", "router", "",
                   ports = [dict(id = "lan", label = "LAN", kind = "ethernet")], fields = [
                       field("routerAddress", "LAN address", "Network", "string", default = "10.20.0.1/24", help = "IPv4 address of the router with its subnet prefix."),
                       field("dhcp", "DHCP server", "Network", "boolean", default = True),
                       field("dhcpStart", "First lease address", "Network", "string", default = "10.20.0.100"),
                       field("dhcpEnd", "Last lease address", "Network", "string", default = "10.20.0.199"),
                       field("dhcpMinutes", "Lease length (minutes)", "Network", "number", default = 1440, min = 1, max = 10080),
                       field("dhcpDNS", "DHCP DNS override", "Network", "string", default = "", help = "Leave blank to use the router's DNS server for lab.test names."),
                   ])

def _web_server():
    return machine("web-server", "Web Server", 0, "Infrastructure", "Services", "Serve configurable HTTP responses on the lab network.", "", "web_server", "",
                   ports = LAN, fields = [
                       _address(),
                       field("port", "HTTP port", "Network", "number", default = 80, min = 1, max = 65535),
                       field("content", "Website content", "HTTP", "select", default = "example", options = [
                           option("example", "Example website"), option("html", "HTML file"), option("routes", "Routes only"),
                       ]),
                       field("routes", "HTTP routes (JSON)", "HTTP", "multiline", default = "", max = 32768,
                             help = "Add or override responses with an array of objects containing method, path, status, headers, and body."),
                   ], media = [disk("document", "Website HTML file", "A self-contained HTML page of up to 4 MiB", when = "content", equals = "html")])

def _irix():
    discs = [
        ("foundation1", "IRIX 6.5 Foundation 1"), ("foundation2", "IRIX 6.5 Foundation 2"),
        ("overlay1", "IRIX 6.5.22 Overlay 1"), ("overlay2", "IRIX 6.5.22 Overlay 2"), ("overlay3", "IRIX 6.5.22 Overlay 3"),
        ("applications", "IRIX 6.5.22 Applications (November 2003)"),
    ]
    media = [disk(id, label, "Original SGI CD in a .7z archive", when = "source", equals = "discs") for id, label in discs]
    media.append(disk("system", "Installed IRIX 6.5.22 disk", "SGI Indy system disk in CHD format", when = "source", equals = "installed"))
    return machine("irix-indy", "IRIX 6.5.22 (SGI Indy)", 2003, "UNIX", "SGI", "Boot the IRIX Interactive Desktop on a Newport Indy.",
                   "//_trex_lab:irix.star", "indy", "ip24", media = media, prepareFlag = "prepare-irix", prepareConfig = {"source": "discs"},
                   fields = [field("source", "Boot media", "General", "select", default = "discs",
                                   options = [option("discs", "Original installation discs"), option("installed", "Installed CHD disk")])])

def _pc_guest(id, title, year, family, description, ram, label, hint):
    source = field("source", "Boot media", "System", "select", default = "download", options = [
        option("download", "Download original media"),
        option("local", "Use a local media file"),
    ])
    return machine(id, title, year, family, family, description, "//_trex_lab:pc_guests.star", id, "cc",
                   fields = [memory(*ram), source], media = [disk("system", label, hint, when = "source", equals = "local")])

def recipes():
    ports = [dict(id = "port%d" % i, label = "Port %d" % i, kind = "ethernet") for i in range(1, 64)]
    dos = [disk("dos%d" % i, "MS-DOS 6.22 disk %d" % i, "Original floppy image") for i in range(1, 4)]
    win = dos + [disk(section, "Windows 1.01 " + section + " disk", "Original floppy image")
                 for section in ["setup", "build", "utilities", "applications", "write"]]
    eth0 = [dict(id = "lan", label = "eth0", kind = "ethernet")]
    machines = [
        machine("switch", "Isolated Ethernet switch", 0, "Infrastructure", "Networking", "Connect guests on a private layer-2 network.", "", "switch", "", ports = ports),
        _router(),
        machine("dos622", "MS-DOS 6.22", 1994, "DOS / Legacy", "MS-DOS", "Build and boot an installed system from original floppies.",
                "//_trex_lab:legacy.star", "dos622", "cc", fields = [memory(16, 16, 64)], media = dos),
        machine("win101", "Windows 1.01", 1985, "Windows", "Windows 1.x–3.x", "Build and boot an installed system from original floppies.",
                "//_trex_lab:legacy.star", "win101", "cc", fields = [memory(16, 16, 64)], media = win),
        _pc_guest("freedos", "FreeDOS 1.4", 2025, "DOS / Legacy",
                  "Install the FreeDOS base packages into a temporary FAT16 disk and boot to FreeCOM.",
                  (16, 16, 64), "FreeDOS LiteUSB", "Original FD14-LiteUSB.zip"),
        _pc_guest("kolibrios", "KolibriOS", 2026, "KolibriOS",
                  "Rebuild the FAT system and RAM disks and start KolibriOS with UEFI.",
                  (128, 32, 512), "KolibriOS hybrid image", "Original English hybrid UEFI/BIOS .raw"),
        _pc_guest("haiku", "Haiku R1/beta6", 2026, "Haiku",
                  "Rebuild a writable BFS system and EFI boot volume from the original anyboot release.",
                  (1024, 512, 4096), "Haiku anyboot image", "Original x86-64 anyboot ISO"),
        machine("alpine", "Alpine Linux 3.22", 2025, "Linux", "Linux", "Build and boot an Alpine shell from selected packages in memory.",
                "//_trex_lab:linux.star", "alpine", "cc", ports = eth0,
                fields = [memory(512, 128, 1024), _address(), field("packages", "Alpine packages", "Software", "alpine-packages", default = [])]),
        _web_server(),
    ]
    for id, title, desc, mem, label, hint in [
        ("debian-live", "Debian Live", "Boot Debian’s original x64 live environment on the lab network.", (1536, 768, 2048), "Debian amd64 Live ISO", "Original Debian Live ISO, with /live/vmlinuz and /live/initrd.img"),
        ("ubuntu-live", "Ubuntu Desktop Live", "Boot Ubuntu's x64 live environment.", (2048, 1024, 2048), "Ubuntu Desktop amd64 ISO", "Original Ubuntu Desktop ISO, with /casper/vmlinuz and /casper/initrd"),
        ("fedora-rescue", "Fedora Server Rescue", "Boot the original Fedora Server rescue environment from its installation media.", (2048, 1024, 2048), "Fedora Server amd64 ISO", "Original Fedora Server DVD or netinstall ISO"),
    ]:
        machines.append(machine(id, title, 0, "Linux", "Linux", desc, "//_trex_lab:linux.star", "live_linux", "cc",
                                fields = [memory(*mem)], media = [disk("system", label, hint)], ports = LAN))
    machines.append(_irix())
    for m in machines:
        if m["id"] in _ACCESS:
            m["hint"] = _ACCESS[m["id"]]
    return machines

def main(args):
    return json.encode({"recipes": recipes()})

_ACCESS = {
    "dos622": "No account. Boots to the C:\\> prompt.",
    "freedos": "No account. Boots to the C:\\> prompt. Run EDIT to open the FreeDOS editor.",
    "kolibrios": "No account. Boots to the desktop with a relative mouse.",
    "haiku": "Choose a language and select Try Haiku to open the live desktop. No account is required.",
    "win101": "No account. Starts Windows from MS-DOS.",
    "alpine": "A root shell runs on the serial console; there is no login.",
    "debian-live": "The live session signs in automatically as user, password \"live\".",
    "ubuntu-live": "The live session signs in automatically as ubuntu (no password).",
    "fedora-rescue": "Anaconda rescue runs in text mode on the serial console; choose a shell to get root.",
    "irix-indy": "At the IRIX login, choose root; it has no password.",
}
