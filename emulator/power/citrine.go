package power

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math/bits"

	"github.com/tinyrange/trex/block"
	"github.com/tinyrange/trex/scsi"
)

// Citrine is the PCI interface used by the IBM 571A SCSI IOA. Its BAR0
// registers are 32-bit little-endian words on the POWER5 PCI-X bus.
type citrineController struct {
	hcams                                       map[uint32]byte // immutable pending host-controlled asynchronous requests
	diskTimeouts                                map[byte]uint16 // per-opcode timeout in seconds, immutable after publication
	supportedDevices                            []byte          // immutable 40-byte AF device records
	firmwareLevel                               uint32
	firmwareComponents                          []byte // immutable, shared across checkpoints
	optical                                     scsi.Optical
	disk                                        scsi.Disk
	hasOptical, hasDisk                         bool
	shutdown                                    bool
	base                                        uint64
	enabled                                     bool
	status, mask, uproc                         uint32
	table                                       uint64
	responseBase, responseBytes, responseOffset uint32
	toggle                                      uint32
	recent                                      [citrineRecent]citrineCompletion // ring of completed requests, for inspection
	completed                                   uint64
}

const citrineRecent = 4096

// citrineCompletion records a completed IOARCB: its target resource, request
// type, CDB, the IOASC posted in its IOASA, and any device sense as
// key<<16|ASC<<8|ASCQ.
type citrineCompletion struct {
	resource uint32
	kind     byte
	cdb      [16]byte
	ioasc    uint32
	sense    uint32
}

// IOASC for a generic SCSI device that ended with a non-good status; the low
// byte is the SCSI status (Linux ipr IPR_IOASC_HW_DEV_BUS_STATUS).
const citrineDeviceBusStatus = 0x04448500

// citrineAutoSense extends a 12-byte IOASA with the sis32 auto-sense area:
// ioasc_specific at +28 flags valid auto sense, +44 holds its length and
// the sense bytes start at +48 (Linux ipr struct ipr_ioasa).
func citrineAutoSense(header, sense []byte) []byte {
	sense = sense[:min(len(sense), 96)]
	ioasa := make([]byte, 48+(len(sense)+3)&^3)
	copy(ioasa, header)
	binary.BigEndian.PutUint32(ioasa[28:], 0x40000000)
	binary.BigEndian.PutUint16(ioasa[44:], uint16(len(sense)))
	copy(ioasa[48:], sense)
	return ioasa
}

func (d *citrineController) contains(real uint64) bool {
	return d.enabled && real >= d.base && real-d.base < 4096
}

// AttachCitrineStorage assigns physical SCSI targets on bus zero. The
// protocol state is checkpointed with the adapter. The block backend owns
// its data and participates independently in Starlark checkpoints.
func (m *Machine) AttachCitrineStorage(optical, disk block.Device) error {
	cd, err := scsi.NewOptical(optical)
	if err != nil {
		return err
	}
	var hd scsi.Disk
	if disk != nil {
		hd, err = scsi.NewDisk(citrineDiskImage{disk}, scsi.DiskIdentity{Vendor: "IBMAS400", Product: "XCPR073", Revision: "1AE4", Serial: "00000002"})
		if err != nil {
			return err
		}
	}
	m.citrine.optical, m.citrine.disk = cd, hd
	m.citrine.hasOptical, m.citrine.hasDisk = true, disk != nil
	return nil
}

// ChangeCitrineOpticalMedia loads a disc into the installed drive, including
// one attached with an empty tray. Its command state and the disk are retained.
func (m *Machine) ChangeCitrineOpticalMedia(media block.Device) error {
	if !m.citrine.hasOptical {
		return fmt.Errorf("Citrine optical drive is absent")
	}
	return m.citrine.optical.ChangeMedia(media)
}

// OpenCitrineOpticalTray removes the disc as an operator would, before a
// replacement is loaded with ChangeCitrineOpticalMedia.
func (m *Machine) OpenCitrineOpticalTray() error {
	if !m.citrine.hasOptical {
		return fmt.Errorf("Citrine optical drive is absent")
	}
	return m.citrine.optical.OpenTray()
}

// ConfigureCitrine updates PCI memory decoding after a BAR or command
// register write. A slot reset also restores the chip's interrupt state.
func (m *Machine) ConfigureCitrine(base uint64, table uint64, enabled, reset bool) error {
	if enabled && (base&4095 != 0 || base < uint64(len(m.Mem)) || base >= 1<<60) {
		return fmt.Errorf("power: invalid Citrine register page %x", base)
	}
	if reset {
		d := m.citrine
		m.citrine = citrineController{firmwareLevel: d.firmwareLevel, firmwareComponents: d.firmwareComponents, status: 0x80000000, mask: 0xffffffff, optical: d.optical, disk: d.disk, hasOptical: d.hasOptical, hasDisk: d.hasDisk, recent: d.recent, completed: d.completed}
	}
	m.citrine.base, m.citrine.table, m.citrine.enabled = base, table, enabled
	return nil
}

func (c *CPU) citrineAccess(real uint64, size int, write bool, value uint64) (uint64, bool) {
	d := &c.m.citrine
	off := real - d.base
	word := bits.ReverseBytes32(uint32(value))
	if size == 4 && write {
		switch off {
		case 0x404:
			if err := c.m.citrineRequest(word); err != nil {
				c.Stop("device", err.Error())
				c.fault = true
				return 0, false
			}
		case 0x22c:
			d.mask |= word
		case 0x230:
			d.mask &^= word
		case 0x228:
			d.status &^= word
		case 0x214:
			d.uproc |= word
		case 0x218:
			d.uproc &^= word
		default:
			goto unsupported
		}
		return 0, true
	}
	if size == 4 && !write {
		switch off {
		case 0x22c:
			word = d.mask
		case 0x224:
			word = d.status
		case 0x214:
			word = d.uproc
		default:
			goto unsupported
		}
		return uint64(bits.ReverseBytes32(word)), true
	}
unsupported:
	c.Stop("device", fmt.Sprintf("Citrine BAR0 offset %#x width %d write %t value %#x", off, size, write, word))
	c.fault = true
	return 0, false
}

// pciDMAReal translates one contiguous portion of a PCI DMA access. PCI
// TCE bits 0 and 1 grant device reads and writes respectively.
func (m *Machine) pciDMAReal(table uint64, address uint32, size uint32, write bool) (uint64, error) {
	if size == 0 || (address&4095)+size > 4096 {
		return 0, fmt.Errorf("power: PCI DMA crosses page at %x+%x", address, size)
	}
	tce, err := m.ReadTCE(table, uint64(address>>12))
	if err != nil {
		return 0, err
	}
	perm := uint64(1)
	if write {
		perm = 2
	}
	real := (tce & tceRPN) + uint64(address&4095)
	if tce&perm == 0 || real >= uint64(len(m.Mem)) || uint64(size) > uint64(len(m.Mem))-real {
		return 0, fmt.Errorf("power: PCI DMA permission or address error at %x TCE %x", address, tce)
	}
	return real, nil
}

func (m *Machine) citrineRequest(address uint32) error {
	d := &m.citrine
	if address&127 != 0 {
		return fmt.Errorf("Citrine unaligned IOARCB %#x", address)
	}
	real, err := m.pciDMAReal(d.table, address, 128, false)
	if err != nil {
		return err
	}
	packet := [128]byte(m.Mem[real : real+128])
	request := packet[:]
	if binary.BigEndian.Uint32(request) != address {
		return fmt.Errorf("Citrine IOARCB address mismatch at %#x", address)
	}
	resource := binary.BigEndian.Uint32(request[8:])
	kind, cdb := request[62], request[66:82]
	base, length, pos, toggle := d.responseBase, d.responseBytes, d.responseOffset, d.toggle
	var data []byte
	var result scsi.Result
	var diskCmd *scsi.DiskCommand
	var supportedDevices []byte
	var diskTimeouts map[byte]uint16
	optical := d.optical
	var ioasc uint32
	normalShutdown := resource == 0xffffffff && kind == 1 && cdb[0] == 0xf7
	switch {
	case d.shutdown:
		ioasc = 0x02048000 // Not ready, IOA reset required
	case normalShutdown:
		if !bytes.Equal(cdb[1:], make([]byte, 15)) || binary.BigEndian.Uint32(request[28:]) != 0 || binary.BigEndian.Uint32(request[32:]) != 0 {
			return fmt.Errorf("Citrine unsupported shutdown CDB %x or transfer", cdb)
		}
		if d.hasDisk {
			diskCmd, err = d.disk.Prepare(0, []byte{0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil)
			if err != nil {
				return err
			}
		}
	case resource == 0xffffffff && kind == 2 && cdb[0] == 0xcf && (cdb[1] == 1 || cdb[1] == 2):
		// HCAM change and error notifications stay outstanding until a
		// resource changes or an adapter error occurs. A slot reset cancels
		// outstanding requests without posting stale completions.
		if length == 0 || d.hcams[address] != 0 || len(d.hcams) >= 16 {
			return fmt.Errorf("Citrine invalid outstanding HCAM at %#x", address)
		}
		n := int(binary.BigEndian.Uint16(cdb[7:]))
		if n == 0 || uint32(n) != binary.BigEndian.Uint32(request[32:]) {
			return fmt.Errorf("Citrine invalid HCAM transfer length %d", n)
		}
		if _, err := m.citrineDataList(request[44:52], n, true); err != nil {
			return err
		}
		pending := maps.Clone(d.hcams)
		if pending == nil {
			pending = make(map[uint32]byte)
		}
		pending[address] = cdb[1]
		d.hcams = pending
		return nil
	case resource == 0xffffffff && kind == 1 && cdb[0] == 0xc4:
		// Identify Host Response Queue supplies its address and length in the CDB.
		base = binary.BigEndian.Uint32(cdb[2:])
		length = uint32(binary.BigEndian.Uint16(cdb[7:]))
		if base&3 != 0 || length < 4 || length&3 != 0 || uint64(base)+uint64(length) > 1<<32 {
			return fmt.Errorf("Citrine invalid response queue %#x+%d", base, length)
		}
		pos, toggle = 0, 1
	case resource == 0xffffffff && kind == 0 && cdb[0] == 0x12:
		data = d.inquiry(cdb)
		if data == nil {
			return fmt.Errorf("Citrine unimplemented adapter inquiry page %#x", cdb[2])
		}
	case resource == 0xffffffff && kind == 0 && cdb[0] == 0x1a:
		result = citrineModeSense(cdb)
		data = result.Data
	case resource == 0xffffffff && kind == 0 && cdb[0] == 0xa3:
		// Maintenance In (service action 1 queries multi-adapter status)
		// belongs to dual-IOA storage controllers. The single-initiator
		// 571A does not implement the command.
		result = scsi.CheckCondition(5, 0x20, 0)
	case resource == 0xffffffff && kind == 1 && cdb[0] == 0xc5:
		data, err = d.configuration()
		if err != nil {
			return err
		}
		data = data[:min(len(data), int(binary.BigEndian.Uint16(cdb[7:])))]
	case resource == 0xffffffff && kind == 1 && cdb[0] == 0xfb:
		n := int(binary.BigEndian.Uint16(cdb[7:]))
		out, err := m.citrineDataOut(request, n)
		if err != nil {
			return err
		}
		if n < 4 || int(binary.BigEndian.Uint16(out)) != n || n != 4+int(out[3])*40 {
			return fmt.Errorf("Citrine invalid supported device table length %d", n)
		}
		supportedDevices = out[4:]
	case resource == 2 && d.hasDisk && kind == 1 && cdb[0] == 0xec:
		out, err := m.citrineDataOut(request, int(binary.BigEndian.Uint16(cdb[7:])))
		if err != nil {
			return err
		}
		if len(out) < 4 || binary.BigEndian.Uint32(out) != uint32(len(out)) || (len(out)-4)%4 != 0 {
			return fmt.Errorf("Citrine invalid DASD command timeout table")
		}
		diskTimeouts = make(map[byte]uint16)
		for off := 4; off < len(out); off += 4 {
			diskTimeouts[out[off]] = binary.BigEndian.Uint16(out[off+2:])
		}
	case kind == 1 && cdb[0] == 0xc2 && ((resource == 1 && d.hasOptical) || (resource == 2 && d.hasDisk)):
		// Query Resource State. Both targets use generic parallel SCSI.
		// A clear status byte describes an operational, ready resource.
		data = make([]byte, 28)
		binary.BigEndian.PutUint32(data[4:], 16)
		binary.BigEndian.PutUint32(data[8:], 3200) // 100 kB/s
		data = data[:min(len(data), int(binary.BigEndian.Uint16(cdb[7:])))]
	case kind == 0 && resource == 1 && d.hasOptical:
		var out []byte
		if n := binary.BigEndian.Uint32(request[28:]); n != 0 {
			out, err = m.citrineDataOut(request, int(n))
			if err != nil {
				return err
			}
		}
		result, err = optical.ExecuteDataFrom(0, cdb, out)
		if err != nil {
			return err
		}
		data = result.Data
	case kind == 0 && resource == 2 && d.hasDisk && cdb[0] == 0x12 && cdb[1] == 1 && (cdb[2] == 3 || cdb[2] == 0):
		if cdb[2] == 0 {
			data = []byte{0, 0, 0, 4, 0, 3, 0x80, 0x83}
		} else {
			// Parallel IBM DASD firmware VPD. The emulated drive has no
			// downloadable LID, PTF or patch. The release is ASCII.
			data = make([]byte, 24)
			data[1], data[3] = 3, 20
			copy(data[12:], "1AE4")
		}
		data = data[:min(len(data), int(binary.BigEndian.Uint16(cdb[3:])))]
	case kind == 0 && resource == 2 && d.hasDisk:
		// The IOA supplies the linked skip mask as additional command
		// parameters, independent of the sector-header and payload IOADLs.
		var skipCDB, skipMask []byte
		if cdb[0] == 0xe8 || cdb[0] == 0xea {
			skipCDB = cdb
			start := uint32(binary.BigEndian.Uint16(request[84:]))
			n := uint32(binary.BigEndian.Uint16(request[86:]))
			if start != 0 || n == 0 || n > 256 || uint64(address)+88+uint64(n) > 1<<32 {
				return fmt.Errorf("Citrine invalid skip mask offset %d length %d", start, n)
			}
			for off := uint32(0); off < n; {
				addr := address + 88 + off
				size := min(n-off, 4096-(addr&4095))
				at, err := m.pciDMAReal(d.table, addr, size, false)
				if err != nil {
					return err
				}
				skipMask = append(skipMask, m.Mem[at:at+uint64(size)]...)
				off += size
			}
			cdb = bytes.Clone(cdb)
			cdb[0] &= 0x3f
		}
		n, err := d.disk.DataOutSize(cdb)
		if err != nil {
			return err
		}
		var out []byte
		if cdb[0] == 0x41 && binary.BigEndian.Uint32(request[28:]) == 0 && binary.BigEndian.Uint32(request[40:]) == 0 {
			// The AF DASD initialization command has no write IOADL.
			// Its implicit zero sector includes the eight header bytes.
			out = make([]byte, n)
		} else if n != 0 {
			out, err = m.citrineDataOutMode(request, int(n), cdb[0] == 0x2a || cdb[0] == 0x2e || cdb[0] == 0x41)
			if err != nil {
				return err
			}
		}
		if skipCDB != nil {
			diskCmd, err = d.disk.PrepareSkip(0, skipCDB, skipMask, out)
		} else {
			diskCmd, err = d.disk.Prepare(0, cdb, out)
		}
		if err != nil {
			return err
		}
		result = diskCmd.Result()
		data = result.Data
		if cdb[0] == 0x12 && cdb[1] == 0 && result.Status == 0 {
			data = citrineDiskStandardInquiry(data)
			data = data[:min(len(data), int(binary.BigEndian.Uint16(cdb[3:])))]
		}
	default:
		return fmt.Errorf("Citrine IOARCB %#x resource %#x type %#x CDB %x", address, resource, kind, cdb)
	}
	if length == 0 {
		return fmt.Errorf("Citrine request before response queue registration")
	}
	queue, err := m.pciDMAReal(d.table, base+pos, 4, true)
	if err != nil {
		return err
	}
	statusLen := uint32(binary.BigEndian.Uint16(request[56:]))
	if statusLen < 12 {
		return fmt.Errorf("Citrine short IOASA length %d", statusLen)
	}
	statusAddress := binary.BigEndian.Uint32(request[52:])
	status, err := m.pciDMAReal(d.table, statusAddress, 12, true)
	if err != nil {
		return err
	}
	transfer := binary.BigEndian.Uint32(request[32:])
	data = data[:min(len(data), int(transfer))]
	transferred := len(data)
	if len(data) > 0 {
		parts, err := m.citrineTransferList(request[44:52], len(data), true, resource == 2 && cdb[0] == 0x28)
		if err != nil {
			return err
		}
		tagged, err := citrineSeparateDMA(parts, len(data))
		if err != nil {
			return err
		}
		if tagged {
			data = citrineDiskWire(data, parts, true)
		}
		for _, part := range parts {
			if err := m.WriteReal(part.real, data[:part.size]); err != nil {
				return err
			}
			data = data[part.size:]
		}
	}
	if diskCmd != nil {
		if err := diskCmd.Complete(); err != nil {
			return err
		}
		result = diskCmd.Result()
	}
	if resource == 1 && kind == 0 && d.hasOptical && !d.shutdown {
		d.optical = optical
	}
	ioasa := make([]byte, 12)
	binary.BigEndian.PutUint32(ioasa, ioasc)
	var sense uint32
	if result.Status != 0 {
		if len(result.Sense) >= 14 {
			sense = uint32(result.Sense[2]&15)<<16 | uint32(result.Sense[12])<<8 | uint32(result.Sense[13])
		}
		if resource == 1 {
			// The optical drive is a generic SCSI device. The IOA reports
			// its non-good status as device bus status and returns the
			// sense data in the IOASA's auto-sense area.
			binary.BigEndian.PutUint32(ioasa, citrineDeviceBusStatus|uint32(result.Status))
			if result.Status == 2 && len(result.Sense) > 0 {
				ioasa = citrineAutoSense(ioasa, result.Sense)
			}
		} else {
			binary.BigEndian.PutUint32(ioasa, uint32(result.Status)|sense<<8)
		}
	}
	returned := min(len(ioasa), int(statusLen&^3))
	binary.BigEndian.PutUint16(ioasa[4:], uint16(returned))
	binary.BigEndian.PutUint16(ioasa[6:], uint16(len(ioasa)))
	binary.BigEndian.PutUint32(ioasa[8:], transfer-uint32(transferred))
	var response [4]byte
	binary.BigEndian.PutUint32(response[:], binary.BigEndian.Uint32(request[12:])&^3|toggle)
	if err = m.WriteReal(status, ioasa[:12]); err != nil {
		return err
	}
	for off := 12; off < returned; {
		addr := statusAddress + uint32(off)
		n := min(returned-off, int(4096-addr&4095))
		at, err := m.pciDMAReal(d.table, addr, uint32(n), true)
		if err != nil {
			return err
		}
		if err := m.WriteReal(at, ioasa[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	if err = m.WriteReal(queue, response[:]); err != nil {
		return err
	}
	pos += 4
	if pos == length {
		pos = 0
		toggle ^= 1
	}
	d.responseBase, d.responseBytes, d.responseOffset, d.toggle = base, length, pos, toggle
	if diskTimeouts != nil {
		d.diskTimeouts = diskTimeouts
	}
	if supportedDevices != nil {
		d.supportedDevices = supportedDevices
	}
	if normalShutdown && ioasc == 0 && result.Status == 0 {
		d.shutdown = true
	}
	d.recent[d.completed%citrineRecent] = citrineCompletion{resource: resource, kind: kind, cdb: [16]byte(cdb), ioasc: binary.BigEndian.Uint32(ioasa), sense: sense}
	d.completed++
	d.status |= 2
	return nil
}

// CitrineCompletions returns the most recent completed requests, oldest
// first, and the total number completed since the machine was created.
func (m *Machine) CitrineCompletions() ([]citrineCompletion, uint64) {
	d := &m.citrine
	n := min(d.completed, citrineRecent)
	out := make([]citrineCompletion, 0, n)
	for i := d.completed - n; i < d.completed; i++ {
		out = append(out, d.recent[i%citrineRecent])
	}
	return out, d.completed
}

func (m *Machine) citrineDataOut(request []byte, n int) ([]byte, error) {
	return m.citrineDataOutMode(request, n, false)
}

func (m *Machine) citrineDataOutMode(request []byte, n int, disk bool) ([]byte, error) {
	if n <= 0 || n > 1<<20 || uint32(n) != binary.BigEndian.Uint32(request[28:]) {
		return nil, fmt.Errorf("Citrine invalid write transfer length %d", n)
	}
	parts, err := m.citrineTransferList(request[36:44], n, false, disk)
	if err != nil {
		return nil, err
	}
	data := make([]byte, 0, n)
	for _, part := range parts {
		data = append(data, m.Mem[part.real:part.real+uint64(part.size)]...)
	}
	tagged, err := citrineSeparateDMA(parts, n)
	if err != nil {
		return nil, err
	}
	if tagged {
		data = citrineDiskWire(data, parts, false)
	}
	return data, nil
}

type citrineDMAPart struct {
	real   uint64
	size   int
	header bool
}

// Validate the complete transfer before writing any guest or disk bytes.
func (m *Machine) citrineDataList(desc []byte, remain int, intoGuest bool) ([]citrineDMAPart, error) {
	return m.citrineTransferList(desc, remain, intoGuest, false)
}

func (m *Machine) citrineTransferList(desc []byte, remain int, intoGuest, disk bool) ([]citrineDMAPart, error) {
	list, size := binary.BigEndian.Uint32(desc), binary.BigEndian.Uint32(desc[4:])
	if list&7 != 0 || size == 0 || size&7 != 0 || size > 65536 || uint64(list)+uint64(size) > 1<<32 {
		return nil, fmt.Errorf("Citrine invalid IOADL %#x+%d", list, size)
	}
	var parts []citrineDMAPart
	direction := uint32(0x68)
	if intoGuest {
		direction = 0x48
	}
	payloadEnded := false
	for pos := uint32(0); pos < size && remain > 0; pos += 8 {
		at, err := m.pciDMAReal(m.citrine.table, list+pos, 8, false)
		if err != nil {
			return nil, err
		}
		flags := binary.BigEndian.Uint32(m.Mem[at:])
		address := binary.BigEndian.Uint32(m.Mem[at+4:])
		header := disk && flags>>24&2 != 0
		typeBits := (flags >> 24) &^ 1
		if header {
			typeBits &^= 2
		}
		if typeBits != direction || (payloadEnded && !header) {
			return nil, fmt.Errorf("Citrine invalid IOADL flags %#x", flags)
		}
		amount := min(remain, int(flags&0xffffff))
		if uint64(address)+uint64(amount) > 1<<32 {
			return nil, fmt.Errorf("Citrine data descriptor wraps")
		}
		for amount > 0 {
			n := min(amount, 4096-int(address&4095))
			real, err := m.pciDMAReal(m.citrine.table, address, uint32(n), intoGuest)
			if err != nil {
				return nil, err
			}
			parts = append(parts, citrineDMAPart{real: real, size: n, header: header})
			remain -= n
			address += uint32(n)
			amount -= n
		}
		if flags>>24&1 != 0 && !header {
			payloadEnded = true
			if !disk {
				break
			}
		}
	}
	if remain != 0 {
		return nil, fmt.Errorf("Citrine short IOADL")
	}
	return parts, nil
}

func (d *citrineController) configuration() ([]byte, error) {
	var entries []byte
	add := func(address, handle uint32, flags, subtype byte, inq []byte) {
		var entry [64]byte
		entry[2], entry[3] = flags, subtype
		binary.BigEndian.PutUint32(entry[4:], address)
		binary.BigEndian.PutUint32(entry[8:], handle)
		copy(entry[20:], inq)
		entries = append(entries, entry[:]...)
	}
	inquiry := []byte{0x12, 0, 0, 0, 44, 0}
	add(0x00ffffff, 0xffffffff, 0x80, 0, d.inquiry(inquiry))
	if d.hasOptical {
		cd := d.optical
		r, err := cd.Execute(inquiry)
		if err != nil {
			return nil, err
		}
		add(0x00000100, 1, 0, 1, r.Data)
	}
	if d.hasDisk {
		hd := d.disk
		r, err := hd.Execute(inquiry, nil)
		if err != nil {
			return nil, err
		}
		// SCSI target 6 is IBM controller address 1 (target XOR 7).
		// RS540 accepts controller addresses 1 through 4 for its load source.
		add(0x00000600, 2, 0, 0, citrineDiskStandardInquiry(r.Data))
	}
	return append([]byte{byte(len(entries) / 64), 0, 0, 0}, entries...), nil
}

// LoadCitrineFirmwareDirectory sets the VPD of the installed ROM from the
// 571A component directory. Each 16-byte record is a LID number and its
// twelve-byte build identifier. The directory may have optical sector padding.
func (m *Machine) LoadCitrineFirmwareDirectory(data []byte) error {
	const entries = 52
	if len(data) < entries || string(data[32:45]) != "IBMAS400 571A" || binary.BigEndian.Uint32(data[4:]) != 48 {
		return fmt.Errorf("Citrine invalid 571A firmware directory")
	}
	count := binary.BigEndian.Uint32(data[48:])
	size := binary.BigEndian.Uint32(data)
	if count == 0 || count > 60 || size != entries+16*count || uint64(size) > uint64(len(data)) {
		return fmt.Errorf("Citrine invalid firmware component list")
	}
	m.citrine.firmwareLevel = binary.BigEndian.Uint32(data[8:])
	m.citrine.firmwareComponents = bytes.Clone(data[entries:size])
	return nil
}

// Version and identification fields describe the emulated controller.
func (d *citrineController) inquiry(cdb []byte) []byte {
	var data []byte
	if cdb[1]&1 == 0 {
		if cdb[2] != 0 {
			return nil
		}
		// RS540 buildIoaVpd reads the eight-digit adapter serial, the
		// 12-byte part number and the four-digit manufacturer identifier
		// from the vendor-specific extension to standard INQUIRY.
		data = make([]byte, 100)
		data[0], data[2], data[3], data[4] = 0x0c, 3, 2, 95
		copy(data[8:], "IBMAS400571A001         000100000001")
		copy(data[44:], "39J1643     ")
		copy(data[96:], "0009")
	} else {
		switch cdb[2] {
		case 0:
			// Firmware pages C0..C3 each carry up to 15 component records.
			data = []byte{0x0c, 0, 0, 0}
			for off := 0; off < len(d.firmwareComponents); off += 240 {
				data = append(data, 0xc0+byte(off/240))
			}
			data = append(data, 3, 0)
			data[3] = byte(len(data) - 4)
		case 0xc0, 0xc1, 0xc2, 0xc3:
			start := int(cdb[2]-0xc0) * 240
			if start >= len(d.firmwareComponents) {
				return nil
			}
			n := min(240, len(d.firmwareComponents)-start)
			data = make([]byte, 8+n)
			data[0], data[1], data[3] = 0x0c, cdb[2], byte(4+n)
			copy(data[8:], d.firmwareComponents[start:start+n])
		case 3:
			data = make([]byte, 24)
			data[0], data[1], data[3] = 0x0c, 3, 20
			// The AS/400 571A firmware directory on RS540-G names the
			// adapter and its ROM level at LID A1D0038D.
			binary.BigEndian.PutUint32(data[8:], 0xa1d0038d)
			binary.BigEndian.PutUint32(data[12:], d.firmwareLevel)
		default:
			return nil
		}
	}
	return data[:min(len(data), int(cdb[4]))]
}

// Physical IBM DASD reports its eight-byte serial inline after the
// standard SCSI identity. The IOA also copies this VPD into the C5 table.
func citrineDiskStandardInquiry(base []byte) []byte {
	if len(base) < 36 {
		if len(base) > 4 {
			base[4] = 39
		}
		return base
	}
	data := make([]byte, 44)
	copy(data, base)
	data[4] = 39
	copy(data[36:], "00000002")
	return data
}

// Page 28 describes the two physical Ultra320 buses. A single IOA has no
// dual-adapter functions enabled (page 24). Both bus configurations are fixed.
func citrineModeSense(cdb []byte) scsi.Result {
	pc, page := cdb[2]>>6, cdb[2]&63
	if pc == 3 {
		return scsi.CheckCondition(5, 0x39, 0)
	}
	if cdb[1]&^8 != 0 || cdb[3] != 0 || (page != 0x24 && page != 0x28 && page != 0x3f) {
		return scsi.CheckCondition(5, 0x24, 0)
	}
	data := make([]byte, 4)
	if page == 0x24 || page == 0x3f {
		data = append(data, 0x24, 1, 0)
	}
	if page == 0x28 || page == 0x3f {
		data = append(data, 0x28, 34, 2, 16)
		for bus := byte(0); bus < 2; bus++ {
			var entry [16]byte
			entry[1] = bus
			if pc != 1 {
				entry[5], entry[6] = 7, 16
				binary.BigEndian.PutUint32(entry[8:], 1600)
			}
			data = append(data, entry[:]...)
		}
	}
	data[0] = byte(len(data) - 1)
	return scsi.Result{Data: data[:min(len(data), int(cdb[4]))]}
}
