# CrumbleCracker PC backend

For new hardware experiments, use the [portable native device attachment API](device-models.md)
with `cc.backend(devices=[...])`, rather than adding model-specific exit branches.

`cc.backend()` implements `vmm.Backend` in process on Linux/amd64 with KVM.
It runs a caller-supplied boot disk through the VMM block interface, using
BIOS by default or native Go UEFI with `cc.backend(uefi=True)`.
Guest image construction and operating-system setup belong to the caller.
Go constructs the BIOS data areas and supplies interrupt services through
small real-mode firmware entrypoints. Video calls exchange register values
through I/O packets, including when a guest interprets the BIOS ROM. No external firmware binary or process
is used.

### Linux direct boot

Use `vmm.linux_boot(kernel=..., initramfs=..., command_line=...)` on a
single-CPU `x86_64` machine with `cc.backend()`. The kernel is an x86-64
bzImage using boot protocol 2.12 or later. The loader places the original
protected-mode payload and optional initramfs into guest RAM. It builds the
boot parameters, E820 map, firmware pointer, bootloader RNG seed, and initial
CPU state before the first guest instruction. A disk is optional.

### Firmware boot

UEFI requires `x86_64` and enables ACPI. Storage defaults to PCI IDE;
`vmm.disk(..., bus="nvme")` selects the shared NVMe controller instead. It reads the GPT and FAT
EFI System Partition through native parsers, loads `EFI/Boot/BootX64.efi`,
and executes the original AMD64 image. Its firmware services share the
portable `emulator/uefi` implementation and the selected device's disk overlay.
The graphics output protocol exposes a 1280×720 BGRX framebuffer with a
hardware device path. Guest page tables translate firmware-call arguments;
runtime address mapping updates the firmware tables and their checksums.
Usable low RAM remains available for Windows startup stubs; VGA and firmware
ranges are reserved. BIOS, direct Darwin, and direct Linux x86_64 machines accept 16 MiB–8 GiB RAM. i386 accepts up to 3 GiB and native x86_64 UEFI accepts up to 16 GiB. Low RAM ends at the PCI MMIO window (0xc0000000). Additional RAM is mapped above 4 GiB, with compact host backing. The E820 and Darwin/native UEFI maps describe both ranges. E801 reports only low RAM. Native memory inspection and DMA reject accesses to the PCI hole.
The `efi` inspection field contains the last 32 firmware calls and statuses.
Unsupported firmware services stop execution with their name and arguments.


### Native UEFI multicore

Use `vmm.machine(architecture="x86_64", cpus=4, ...)` with
`cc.backend(uefi=True, ...)` for four cores. The UEFI PC accepts one through
four CPUs. Legacy BIOS, direct Darwin, direct Linux, and ARM64 use one CPU.
The default remains one CPU.

Multicore CPUID describes one package, one hardware thread per core, and local
APIC IDs matching the ACPI MADT and AML processors. It adds sanitized cache and
extended topology enumeration without enabling XSAVE/AVX. Each CPU executes
concurrently through KVM, including architectural INIT/SIPI startup. A single
coordinator serializes device exits and polls timers independently of CPU0.
Pause, stop, inspection and capture join every CPU; close also joins storage
before releasing shared RAM. Machine-wide A20 changes run at an all-CPU stop.

`vm.extension("cc.v1").cpus()` returns a bounded list of per-CPU register
summaries (`id`, `rip`, `rsp`, `cr0`, `cr3`, `cr4`, `efer`) from one all-CPU stop.
Existing `state()` and virtual-address inspection use CPU0. Execution breakpoints
and instruction stepping are explicitly unavailable on multicore machines.

Windows 11 build 26300 has been verified from a fresh in-memory image through
the Trex REPL with four cores, 16 GiB RAM, USB input, per-core affinity workloads,
all-core pause/resume, and clean ACPI S5 shutdown. This does not change the
standalone desktop application's CPU default or establish a performance speedup.

Fixed-disk BIOS services include EDD probing, extended reads/writes, verification,
seek and drive parameters. Larger disks use translated BIOS CHS independently
of ATA's 16-head task-file geometry. Explicit caller-supplied CHS remains intact.
The single-CPU model exposes basic CPUID leaves through 3 with supported legacy
features, without SMT or XSAVE/AVX enumeration. CPUID policy uses the portable
accelerator interface rather than patching guest instructions. The vendor is
GenuineIntel, the signature is family 6/model 6/stepping 3, and the extended
brand is TinyRangeX Virtual CPU, independent of the accelerator host.
The `x86_64` target also exposes supported long-mode, SYSCALL, NX and
CMPXCHG16B, SSE3, SSSE3, SSE4.1, SSE4.2 and POPCNT features when supported
by the accelerator.

The PC defaults to one CPU and contains KVM PIC/PIT, a CMOS RTC with periodic IRQ8, one primary
ATA PIO disk, standard planar VGA and i8042 keyboard/mouse. The disk uses the
portable block interface; snapshot attachments use bounded memory overlays.
`cc.backend(overlay_limit=...)` sets the dirty-memory bound in bytes; the
default is 256 MiB. Larger Windows images can require a larger limit during
first logon. The limit reserves no memory until the guest writes.
The VGA aperture is unmapped RAM and generates MMIO exits. Win9x alias probes
may read past installed low RAM: the conventional gap below the PCI aperture
returns zero on reads and ignores writes, matching the QEMU control. Real RAM
and device apertures are not converted to this unassigned bus range; wrapping
MMIO accesses are rejected. The firmware decode range from 0xff000000 up to
the BIOS alias at 0xfffe0000 has no flash behind it. Reads return zero and
writes are ignored, matching the QEMU control; no guest probes this range for
an absent device, unlike the TPM window. ReactOS 0.4.16's rosload.exe reads
0xffdff124 there before it enables paging. Other unassigned
addresses above the PCI aperture base still stop the machine. Guest RAM, disk
and firmware are never transferred through temporary host files.
The E820 memory map omits the VGA device aperture while reserving ROM and
firmware memory. Advertising VGA as firmware-owned memory conflicts with
NT 3.51's video resource allocation.

RTC periodic interrupts raise IRQ8 without cancelling native execution.
Register C latches the interrupt until the guest acknowledges it. Native
execution slices allow progress through host split-lock mitigation delays;
repeated millisecond cancellation can otherwise starve NT10 x86 atomic
operations that cross cache-line boundaries.

An `x86_64` machine enables ACPI automatically; `cc.backend(acpi=True)` also
enables it for an i386 machine. Go builds the RSDP, RSDT/XSDT, FADT, FACS, MADT
and DSDT in reserved guest firmware memory. Fixed devices are children of the
PCI root so its interrupt-routing interface is initialized before their
resources are assigned. The root supplies PCI configuration mechanism 1.
The ACPI fixed registers provide a 24-bit
3.579545 MHz timer, SCI events, a power button and S5 shutdown.

`cc.backend(hpet=True)` adds an ACPI-described HPET at `0xfed00000`. Its
100 MHz main counter and three 64-bit comparators support one-shot, periodic,
32-bit wrap, and edge or level interrupts through IOAPIC inputs 20–23. Legacy
replacement and FSB delivery are not advertised. HPET and RTC deadlines share
asynchronous IRQ delivery, with register state serialized before guest access.
`cc.v1.state().hpet` reports the counter, configuration and comparators.

`cc.backend(pci_ide=True, ide_dma=False)` retains the PCI controller and
selects a PIO-only disk. This allows a guest profile to choose the transfer
mode independently of its bus topology.

`cc.backend(pci_display=True)` exposes the TRF1 aperture as PCI display
device `1234:cc02` at bus 0, device 2. Its fixed 8 MiB memory BAR starts at
`0xe0000000`; a compatible guest display driver owns mode selection.
Direct Darwin boot continues to expose this device automatically.

`cc.backend(pci_ide=True)` enables ACPI and a generic PCI IDE controller at
00:01.0 (1234:cc01). It retains compatibility-mode ports and IRQ14/15 and
provides the standard 16-byte bus-master register block in BAR4. PIO and
multiword DMA use the portable block device. DMA validates guest physical
region descriptors before transferring, including RAM bounds, 64 KiB windows,
direction, and the PCI bus-master enable bit. The ATA disk advertises only the
implemented transfer modes. The ACPI namespace omits the separate legacy IDE
device when PCI owns the controller.
Inspection exposes the bus-master registers and the last eight ATA failures,
including the command, task file, and DMA validation or block-device error.

```starlark
vm = vmm.start(vmm.machine(
    architecture = "i386",
    memory = 64 << 20,
    disks = [vmm.disk(disk, bus = "ide", unit = 0,
                      chs = (520, 16, 63), snapshot = True)],
    display = vmm.display("capturable"),
    start_paused = True,
), cc.backend())
vm.resume()
# Use @stdlib//vmm:automation.star wait_duration for bounded event waits.
vm.pause()
frame = vm.screenshot()
vm.resume()
vm.chord(["control", "alt", "delete"])
vm.stop()
result = vm.wait(timeout = 2)
vm.close()
```

TinyRangeX supplies the NT 3.1 image recipes, guest drivers and integration
smokes in [tinyrangex](https://github.com/tinyrange/tinyrangex). Those are
consumer-level validation of this backend, not image-building features of trex.

## DOS and Win16 firmware

Legacy POST enables IRQ1 and installs a firmware keyboard handler. Translated
set-1 key events feed the standard BDA ring buffer. INT16 supports blocking
reads, non-consuming status queries, shift-state queries and buffered key
insertion. Blocking reads sleep in guest ROM with interrupts enabled; they do
not terminate the VM or block the host input loop. Protected-mode guest drivers
can replace IRQ1 and continue using the i8042 directly. The firmware translation
is a US-layout subset, not a complete international/enhanced keyboard BIOS.

Text mode starts with readable 8×16 ASCII cells padded from Go's BSD-licensed
basicfont (derived from public-domain X11 misc-fixed). Guest font uploads remain
authoritative; the screenshot renderer does not replace uploaded glyphs. Full
CP437 coverage is not supplied. CGA mode 06h uses 640×200 monochrome pixels in
the two alternating 8 KiB banks at B8000. BIOS EGA palette-table services and
six-bit EGA color decoding are implemented, including the 64-entry DAC colors.
VGA BIOS DAC services 1010/1012/1015/1017 program or read single entries and
RGB blocks through paged guest buffers. Screenshot DAC expansion matches the
QEMU comparison surface; the Windows 95 smoke checks exact UI color samples,
not only glyph silhouettes.

System-control port 61h exposes clock-driven AT refresh transitions on bit 4.
Its writable low bits are independent of refresh status. On Linux/amd64, the
8042 output-port and fast-A20 controls drive actual native RAM aliases with
physical address bit 20 cleared while disabled. Enabling the gate restores the
original high-memory backing without copying or overwriting it. VGA holes stay
unmapped and their MMIO aliases are decoded by the PC layer. BIOS INT15 A20
control/status services use the same gate. Unowned software-interrupt vectors use inert `IRET` entries, not host services
or null targets. CPU exceptions and implemented BIOS vectors retain their
explicit traps. No optional software-provider signature is supplied.

Consumer smokes build DOS 6.22 and Windows 2.03 from original media. They check
shell commands or exact Notepad title/document glyphs, real key chords, and
files saved by the guest through a native FAT disk snapshot. The separate DOS
HIMEM variant verifies a resident XMS driver and nonzero free extended memory;
the stock DOS recipe's configuration remains unchanged. Windows 95 RTM also
passes the exact original Notepad title/document glyphs and keyboard edit/save
proof from a fresh image. Its first-run mouse-detection warning is recorded
and explicitly acknowledged; pointer input is not part of that proof.

BIOS stack frames, CHS/EDD buffers and firmware output packets use guest
linear addresses. Firmware walks the current guest page tables for paged
virtual-8086 calls, including noncontiguous physical pages. Physical disk DMA
is kept separate. The disk-call inspection tail reports linear and translated
buffer addresses, CR0/CR3 and returned status; a successful disk status must
not conceal data written to the wrong RAM backing.

## Inspection and limitations

`vm.extension("cc.v1").state()` returns a serialized observation containing
PC, CR0/CR3, last BIOS service, ATA task registers and command count, VGA
access count, PIC/PIT state, and bounded keyboard/CMOS transaction tails.
Serial inspection reports the divisor, interrupt/line/modem registers, pending
cause and byte counts without consuming input or acknowledging interrupts.
PCI inspection includes the configuration-address latch, controller header,
and bitmaps of configuration dwords read and written.
It also exposes integer registers, CR2/CR4, the IDT base, CS/DS/ES/SS selectors
and bases, `a20_enabled`, VGA register/palette snapshots, and the last 16
`bios_calls` with arguments, caller addresses and returned AX/flags.
`bios_counts` records per-vector totals and `bios_disk_calls` retains the last
eight disk calls independently of keyboard polling. `read_physical(address,
size)` returns an owned snapshot of at most 64 KiB of RAM, including the display
aperture. `breakpoint(address)` replaces the single debugger-owned execution breakpoint;
zero disables it. `breakpoint(address, skip=N)` skips only the first N hits.
A hit pauses execution and `resume()` skips that occurrence. `step(count=1,
stop_below=0)` performs bounded native debug observations on a paused VM
(up to 4096 observations and five seconds), replacing the execution breakpoint.
Its structured result retains the trace on a guest fault rather than treating
the fault as success; `reason` distinguishes a limit, address bound, timeout
and guest failure. Devices use the same bus routing as ordinary execution.
Reading a screenshot or state serializes with execution. Closing the VM
releases KVM and RAM and is idempotent; stopping preserves inspection until
close. Events support `debug.select` and the portable automation helpers.

`descriptors(table="ldt", start=0, count=64)` reads up to 256 entries from the
current GDT or LDT in 16/32-bit protected mode. Each entry reports its selector,
base, effective limit, type, privilege level, present bit and operand-size flags.
The range is clipped at the descriptor-table limit; an offset beyond that limit
is an error. Reads use the current page tables and do not change guest state.
IA-32e tables and absent LDTs are rejected explicitly.

This platform supports one IDE disk (or one NVMe disk with x86_64 UEFI), BIOS modes 03h/06h/10h/12h, UEFI GOP, PNG capture,
keyboard transitions, chords and relative PS/2 pointer input. Text injection,
interactive host windows, reset, guest snapshots and debugger
channels are not advertised capabilities. ARM64 UEFI continuation remains
available through its existing emulator interface. Other host platforms return
an explicit unsupported-backend error for cc PC execution.

An optional Ethernet controller connects to an in-memory Ethernet switch. A
platform with ACPI tables (x86_64, or i386 with ACPI, PCI IDE or HPET) presents
a PCI Intel 82540EM (e1000, 8086:100E) on GSI 18, because the ACPI SCI uses
IRQ9. A legacy i386 platform presents an ISA NE2000 at I/O 300h and IRQ 9.
The e1000 accepts register reads of one, two or four bytes within a register
and four-byte writes; 32-bit Windows reads STATUS a byte at a time.
The ACPI `_PRT` routes PCI interrupts only to I/O APIC inputs and declares no
PIC-mode interrupt links, so a guest must use the I/O APIC to receive the
e1000's interrupts. ReactOS's PIC-mode ACPI HAL (`halacpi.dll`) gets none:
frames still leave the adapter, but no DHCP offer is processed and the guest
falls back to an automatic 169.254 address. With `halaacpi.dll` it leases.
Create one `lan = vmm.switch()` and attach each guest with
`vmm.network("ethernet", switch=lan, mac="02:00:00:00:00:01")`, using a distinct
MAC for each guest. The switch learns unicast destinations, floods broadcasts
and multicasts, and bounds each port's receive queue. It requires no host
network configuration. Guest NIC drivers and protocol bindings belong to the
image recipe; the identity of both adapters is fixed, so a recipe can install
a driver for it offline. Windows XP and Server 2003 R2 lease an address
through the NE2000; Windows XP x64, Vista to 11, Validation OS with the
Windows 11 inbox driver, and ReactOS 0.4.16 (ACPI APIC HAL) lease through the e1000. `cc.v1.state().network` reports device state and frame
counts.

`vm.extension("cc.v1").disk()` takes an immutable, in-memory snapshot of a
snapshot-attached disk for inspection with trex filesystem readers. It preserves
the blocks at that instant; it does not quiesce guest filesystem transactions or
capture CPU/RAM state. This allows guest crash logs to be inspected without
extracting a disk image to a host file.

## Native execution contract

CC's `hypervisor.X86` accepts architectural state and RAM mappings, with no
host paths or image-building policy. `MapRAMRegions` allows one RAM backing
allocation to leave MMIO holes. Calls are serialized except for `Cancel` and `SetIRQ`. Pending IRQ callbacks
are joined before closing the accelerator.
`CompleteIO` completes the pending operation without executing a further
instruction before the firmware reads or modifies CPU state. This follows the
[KVM I/O completion contract](https://docs.kernel.org/virt/kvm/api.html#the-kvm-run-structure).

Two firmware details are required by NT 3.1 and covered by regression tests:

- IRQ0 must invoke the INT 1Ch user timer hook; NTLDR uses it for calibration.
- The AT CMOS configuration checksum covers bytes 10h–2Dh and is stored
  big-endian at 2Eh–2Fh. NT's HAL uses its validity to choose century register
  32h; an invalid checksum selects 37h and produces an invalid system time.

NTDETECT also needs INT 15h C2h mouse reset/identification services to discover
the PS/2 auxiliary device. Without them, the kernel leaves IRQ12 masked and the
mouse disabled even though the BIOS equipment word advertises a pointing device.
The BIOS detection regression and PS/2 packet tests cover this path. See
[browser display](vnc.md) for the WebSocket/VNC frontend.

### VGA performance

KVM executes ordinary guest instructions in hardware, but the planar VGA
aperture generates device exits. NT 3.1 uses masked set/reset write mode 3
extensively (about 245,000 writes in one interactive-logon boot); these writes
combine CPU-supplied masks, VGA registers and read latches. Mapping the aperture
as ordinary RAM would lose those semantics. A RAM-backed linear framebuffer
needs a matching guest display driver.

The native x86 run path uses cancellation callbacks instead of starting and
joining a goroutine at every IO/MMIO exit. On an i7-1165G7, the isolated exit
benchmark improved from 8.6–8.9 microseconds to 3.7–3.8 microseconds. Four fresh
NT desktop dialog measurements, without a browser, improved from 2.1–2.4 seconds
to 1.0–1.1 seconds for roughly 305,000 VGA byte accesses. These timings include
input and screenshot caption checks, and are not general application speedups.

`go test ./vmm/cc -run '^$' -bench BenchmarkVGAExit` exercises the native
aperture path. VGA tests cover masked writes and latches; native CPU tests check
repeated cancellation followed by resumed IO.

### Serial byte channel

`vmm.channel("serial", name="agent")` attaches COM1 at I/O 3f8h, IRQ 4,
with BIOS data-area and ACPI enumeration. `vm.channel("agent")` provides the
portable bidirectional byte-channel interface. A PC can attach one COM1 or shared-memory endpoint. The channel preserves raw
bytes and applies backpressure when the receive FIFO fills.

The UART implements divisor latches, 1/16-byte receive buffering, FIFO interrupt
thresholds, the four-character receive timeout, line/modem status, loopback,
and OUT2-gated IRQ delivery. Receive deadlines use the VM clock. Transmit output
has a bounded queue and also remains visible in the existing console capture.
Fresh native USER communication smokes pass on Windows 1.01, 2.03 and 3.11.
BIOS INT14 initialization and status operate on the same advertised COM1;
absent ports and unimplemented BIOS functions retain explicit failure status.

### Virtio console byte channels

On a direct-boot x86-64 Linux PC, each `vmm.channel("virtio-console", name=...)`
attaches an independent PCI console. Up to 32 consoles can coexist with COM1.
The host accesses each port with `vm.channel(name)`. The guest virtio console
driver exposes the ports as `/dev/hvc*`. Each direction buffers up to 1 MiB
and resumes pending transfers as the receiver drains them.

### Shared-memory byte channel

`vmm.channel("shared-memory", name="agent")` attaches one optional 4 KiB
aperture at physical `0xe1000000`, outside BIOS-advertised RAM. Open the host
endpoint using `vm.channel("agent")`; it implements the ordinary byte-channel
read/write/deadline contract. Closing a handle leaves the VM running.

The guest maps this aperture using its own OS driver/API. Bytes 0–3 contain
`TRCH`, followed by little-endian version 1. Host-to-guest producer/consumer
counters are at offsets 32/36, with a 1024-byte ring at offset 64. Guest-to-host
counters are at 40/44, with its ring at 1088. Counters are monotonically
increasing uint32 values; unsigned producer-minus-consumer must be at most
1024. Index the payload modulo 1024. Each producer writes payload before
publishing its counter; each consumer advances its own counter after reading.
Host operations run with the vCPU stopped and preserve the other side's
counters. Backpressure and deadlines bound host operations. Guest provisioning
protocols remain in their owning recipes.

### RAM framebuffer protocol

The host maps an additional 8 MiB of ordinary RAM at physical `0xe0000000`,
outside the RAM advertised by the BIOS. Six little-endian uint32 fields describe the
TRF1 protocol: magic `0x31465254`, active, width, height, stride, and format
(`1` = BGRX; `2` = monochrome, most-significant bit first, zero black and one white). Stride is measured in bytes, including any row padding. Pixels begin at offset 4096. An optional `CUR1` cursor record at offset 512 supplies signed location and hotspot coordinates plus 32×32 AND/XOR masks; capture composites it without modifying guest pixels. The guest publishes cursor activation only after the shape is complete. A guest driver activates a mode
and renders into this allocation. Captures validate its dimensions and stride,
copy pixels while the guest CPU is stopped, and fall back to emulated VGA
before mode activation. The protocol and decoder live in `vmm/ramfb`.

Real-mode drivers can select a smaller aperture with one DWORD write of the
TRF1 magic to I/O port `0x514`. This replaces VGA/option-ROM memory routing at
`0xa0000..0xe0fff` with ordinary RAM: a 4 KiB header followed by 256 KiB of
pixels at `0xa1000`. Conventional RAM below 640 KiB and the system BIOS at
`0xf0000` remain intact. First activation clears this allocation; repeating
activation preserves its contents. A DWORD zero write disables it and restores
normal routing. Capture and resize use the selected aperture. Unmodified
guests retain VGA behavior. Monochrome rows are word-aligned and fit
1920×1080 pixels in this smaller allocation.

Live resolution changes require a guest driver and helper implementing the
optional RSZ1 mailbox in the same header. All entries are little-endian uint32:

| Byte offset | Owner | Meaning |
| --- | --- | --- |
| 24 | Guest | `0x315a5352` (`RSZ1`) |
| 28 | Guest | `1` only while the mode-switch endpoint is ready |
| 32, 36 | Host | Requested width and height |
| 40 | Host | Nonzero request sequence, published after dimensions |
| 44 | Guest | Completed request sequence, published last |
| 48 | Guest | Signed mode-switch result: zero means applied successfully |
| 52, 56 | Guest | Maximum supported width and height |

The host never rewrites the active framebuffer dimensions. The guest switches
Windows' mode, commits its new TRF1 layout, and only then acknowledges success.
Restart-required results count as failures. Old completions cannot satisfy newer
requests. Limits must fit the selected aperture and pixel format; the current
drivers advertise at most 1920×1080. Fixed
drivers and firmware GOP leave RSZ1 inactive, preserving their existing modes.
Host mailbox accesses use the same all-vCPU pause barrier as capture; the CPUs
run while waiting for the guest. `vm.resize_ready` observes readiness and
`vm.resize(width, height, timeout=60)` waits for acknowledgement and verifies the
committed layout. Cancellation stops waiting; it does not roll back a guest
mode switch that has already begun.

Guest-specific driver implementations and installation policy belong to the
image recipe. TinyRangeX provides implementations for its Win16, Win9x and NT
profiles. Trex supplies
`windows.pe32_link` for in-memory i386 object linking and stdcall adapters,
and `windows.pe(...).with_resources` for PE resource construction.

### Virtio absolute pointer

A modern virtio-MMIO input device occupies `0xe2000000..0xe2000fff`, IRQ10,
separate from the shared-memory byte channel. It advertises device type18,
VIRTIO_F_VERSION_1, absolute X/Y axes spanning0..65535, left/right/middle
buttons, and a vertical wheel. Two split queues accept up to128 descriptors
each. Events are delivered as complete SYN_REPORT batches; malformed rings
or DMA ranges set DEVICE_NEEDS_RESET. DMA cannot access the VGA/firmware hole,
device apertures, or memory outside guest RAM.

`vmm.Input` uses absolute coordinates0..32767; the backend scales these to the
virtio axes. `vmm.AbsolutePointerSource` reports when the guest has enabled the
device. RFB advertises that transition using Pointer Motion Change (-257),
and the JavaScript client maps CSS canvas positions to framebuffer pixels.
Relative mode uses the extension's0x7fff-biased deltas. Clients without the
extension retain the existing accumulated-coordinate input behavior.

`cc.v1.state().virtio_input` exposes negotiated status, queue addresses,
completion count, pending reports, and delivered report count. Windows-specific
driver source and installation policy live in TinyRangeX; no guest-driver
code is embedded in the backend or compiler.

## USB desktop input

`cc.backend(usb=True)` on x86_64 adds the UHCI PCI controller and native
USB HID keyboard/absolute pointer (including wheel), using guest inbox drivers.
Keyboard input falls back to PS/2 until the USB keyboard is configured.
`AbsolutePointer` reports availability only after the guest configures the HID
pointer, so frontends can release relative capture and switch coordinates safely.
Native Windows 11 build 26300 has been boot-tested with 16 GiB, USB keyboard,
absolute pointer, and wheel scrolling. This does not add SMP or an NVMe device.

`cc.v1.state().usb` includes a bounded history of the last 64 I/O register
accesses and PCI configuration writes, in access order. Values are the bytes
read or supplied by the guest, before write masking; frame counters identify
the controller progress at each access. `access_count` includes overwritten
history. Access rows also include the pre-write USB status, interrupt-enable
mask, and last successfully delivered IRQ level. Inspection returns detached
records and does not consume the history.
`frame_history` retains the final 64 serviced frame observations, even after
PCI disable: frame-list link, visited/active/IOC TD counts, status before/after,
and the final TD/QH address, fetched status and token. It does not retain RAM or
packet contents; the last descriptor need not be the one that raised USBINT.
`irq_asserted`, `irq_rises` and `irq_falls` describe successful native IRQ-line
updates, not guest interrupt acceptance or ISR execution.
`max_poll_gap_nanoseconds` records the largest interval between clock-service
polls (periodic owner wakeups and register accesses) while Run and PCI I/O/bus
mastering were enabled; it is host scheduling
evidence, not proof of a guest timeout or a USB transaction latency. These
observations do not change frame progression, interrupts, or HID queue limits.
Single-vCPU USB machines use the same device-owner coordinator as SMP machines:
USB polling and completed storage I/O do not wait for a native CPU exit. The
native CPU slice remains bounded at 50 ms; device progress does not require
shortening it and interfering with host split-lock handling. Register accesses
also service all frames due at the supplied hardware time before reading or
writing the registers. A late owner wakeup cannot make FRNUM reads freeze;
status acknowledgments are ordered after already-due completions. Repeated
accesses at the same time do not advance frames, and a halted controller's
frame counter remains stopped. Pause, inspection,
and shutdown still join the CPU worker first; one-vCPU execution breakpoints
retain their skip/resume semantics.
Inactive transfer descriptors with IOC set still generate a frame-end interrupt,
as required by the UHCI TD format. This does not execute a transaction or advance
a queue-head's inactive software tail; acknowledging USBINT permits the next
frame's IOC to assert it again.

## Native x86 NVMe

Use `vmm.disk(device, bus="nvme", unit=0)` with `cc.backend(uefi=True)`.
Do not also enable `pci_ide`, PIO-only mode, an alternate IDE model, or CHS
geometry. Legacy BIOS and `bus="auto"` retain IDE behavior.

The PC reuses cc's transport-independent NVMe controller at PCI 00:01.0
(1b36:0010, class 010802), with a relocatable 16-KiB MMIO BAR, namespace 1,
64-bit queue/DMA addresses and one I/O queue pair. PCI MSI is advertised when
supported by the accelerator, with INTx/GSI16 fallback. ACPI routing and the EFI
namespace device path match the controller; no IDE function or legacy ATA ports
are exposed for this profile. The existing snapshot/read-only disk policy is
preserved. `cc.v1.state().nvme` reports PCI configuration and controller registers.

Completion ownership is published only after read-data DMA and the completion
body. Mapped queues release-store the aligned final CID/status word; opaque
memory transports keep the phase invalid during the body write and publish its
ownership byte afterward. Guest polling therefore does not depend on interrupt
arrival to order completion data. Invalid host mapping alignment fails before
publication instead of exposing a partially updated entry.

This is a synchronous emulated block controller, not physical NVMe passthrough
or a multiqueue throughput promise. Guest boot policy must install an NVMe driver;
changing the VM bus alone does not make an IDE-specific image bootable.


## Hyper-V clock and timer enlightenments

The x86_64 machine enables a bounded Hyper-V interface when the accelerator
reports the required features. Legacy BIOS CPUID policy is unchanged. On Linux,
`KVM_GET_SUPPORTED_HV_CPUID` (system capability 191) is queried separately from
ordinary supported CPUID; kernels without it keep the existing hardware clocks.
The machine advertises `Hv#1`, reference-time counter and reference-TSC page,
and the guest-OS-ID/hypercall MSRs. It exposes SynIC, synthetic timers and VP
index only after `KVM_CAP_HYPERV_SYNIC` activation succeeds on each vCPU's
lifetime owner thread. Direct timers are exposed only if KVM reports support.
Clock-only support remains usable if SynIC activation is unavailable; ioctl
errors fail construction rather than claiming a feature that was not enabled.

Timer delivery and clock MSRs stay kernel-owned. SynIC configuration exits need
no userspace device routing in this machine. There is no VMBus implementation:
userspace hypercalls, including Windows' extended-capabilities query, receive
`HV_STATUS_INVALID_HYPERCALL_CODE`; unhandled Hyper-V exit kinds remain fatal.
Reset, crash, nested virtualization, TLB/IPI and APIC-assist enlightenments are
not advertised. This is not a claim of complete Hyper-V compatibility.

Paused `cc.v1.state().interrupts` includes bounded `hypervN.*` clock/timer MSR
values and rejected-hypercall count/last input. All CPU-local ioctls use the
same lifetime owner as execution. The usual pause/join requirement applies.
Native tests execute guest MSR instructions, validate the reference-TSC page,
and verify both SynIC message delivery and direct timer interrupts. Policy
coverage checks prerequisites, unavailable capability, activation errors and
legacy exclusion. ABI coverage verifies rejected-hypercall completion.

Specification references: Linux KVM API sections `KVM_GET_SUPPORTED_HV_CPUID`
and `KVM_CAP_HYPERV_SYNIC`; Hyper-V TLFS feature/MSR definitions; QEMU's
`docs/system/i386/hyperv.rst` describes the clock/timer dependencies. No QEMU
process is involved in this implementation.


## Opt-in ISA PCM audio

`cc.backend(sb16=True)` adds a native ISA Sound Blaster PCM device at 220h,
DSP version 4.05, IRQ5, DMA1 and DMA5. It is disabled by default and currently
requires a single x86 CPU. This is an in-process device, not a host sound-server
or QEMU audio fallback. The AT 8237 controllers implement byte/word addressing,
page wrapping, count-minus-one, masks, direction, terminal count and auto-init.
The DSP implements 8/16-bit PCM, signed/unsigned mono/stereo, sample rates,
single/auto DMA, pause/continue/exit, mixer levels and independent IRQ ACKs.
Timer callbacks wake the CPU only; DMA capture and IRQ state are serialized by
the platform owner before guest execution resumes.

`vm.extension("cc.v1").audio_capture()` returns an owned WAV file and
`sample_rate`, `channels`, `frames`, `total_frames`, `truncated`, and `fault`.
The sink converts guest PCM into 44100-Hz signed 16-bit stereo, applies master
and voice levels, and retains at most 16 MiB of PCM. Overflow is explicit,
not silent; total frames continue counting. `state()["audio"]` exposes a
bounded DSP command tail, DMA registers and transfer/IRQ state. The sink is
portable and does not require a host audio device. It does not play sound on
the host automatically; the WAV is an independently usable playback artifact.

FM synthesis, MIDI UART, ADC/recording and Creative ADPCM are not implemented.
Do not configure those optional guest devices or interpret successful PCM
playback as proof of them. Original IBM Warp 3 SB16/MCI output is checked by
waveform correlation against the supplied WAV, not merely a success return.
