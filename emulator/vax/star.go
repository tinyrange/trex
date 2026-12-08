package vax

import (
	"bytes"
	"fmt"
	"image/png"
	"net"

	"github.com/tinyrange/trex/block"
	blockstar "github.com/tinyrange/trex/block/star"
	channelstar "github.com/tinyrange/trex/channel/star"
	"github.com/tinyrange/trex/lifecycle"
	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"github.com/tinyrange/trex/vmm/ethernet"
	"go.starlark.net/starlark"
)

// Builtin opens the disc bootstrap directly from a portable media view.
func Builtin(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var disc starlark.Value
	var vmb starlark.Value
	var lan starlark.Value
	var mac string
	var writable bool
	var bootFlags uint32
	todr := uint32(0x10000000)
	memory := 16 << 20
	if err := starlark.UnpackArgs("vax", args, kwargs, "disc", &disc, "memory?", &memory, "writable?", &writable, "boot_flags?", &bootFlags, "switch?", &lan, "mac?", &mac, "vmb?", &vmb, "todr?", &todr); err != nil {
		return nil, err
	}
	reader, ok := disc.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("vax: disc must be a random-access file")
	}
	var m *Machine
	var err error
	if vmb != nil && vmb != starlark.None {
		bootstrap, ok := vmb.(storage.Reader)
		if !ok {
			return nil, fmt.Errorf("vax: vmb must be a random-access file")
		}
		m, err = BootVMB(reader, bootstrap, memory, bootFlags)
	} else {
		m, err = Boot(reader, memory)
	}
	if err != nil {
		return nil, err
	}
	m.R[5] = bootFlags
	m.todBase = todr
	disk := disc
	if writable {
		base, err := block.NewFileDevice(reader, block.FileDeviceOptions{})
		if err != nil {
			return nil, err
		}
		overlay, err := blockstar.NewOverlayDevice(base, reader.Size(), 4096)
		if err != nil {
			return nil, err
		}
		m.mba.media = &diskOverlay{overlay}
		m.mba.writer = overlay
		disk = blockstar.View(overlay)
	}
	if lan != nil && lan != starlark.None {
		l, ok := lan.(interface{ ConnectEthernet() ethernet.Endpoint })
		if !ok {
			return nil, fmt.Errorf("expected an Ethernet switch")
		}
		address, err := net.ParseMAC(mac)
		if err != nil || len(address) != 6 || address[0]&1 != 0 {
			return nil, fmt.Errorf("expected unicast Ethernet address")
		}
		resources, err := lifecycle.ForThread(thread)
		if err != nil {
			return nil, err
		}
		ep := l.ConnectEthernet()
		if _, err := resources.Add(ep); err != nil {
			ep.Close()
			return nil, err
		}
		m.uba = &unibus{ram: m.RAM, endpoint: ep, factory: [6]byte(address)}
		m.uba.reset()
	}
	run := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var budget int
		var until int64 = -1
		if err := starlark.UnpackArgs("run", args, kwargs, "instructions", &budget, "until_pc?", &until); err != nil {
			return nil, err
		}
		if until < -1 || until > 0xffffffff {
			return nil, fmt.Errorf("invalid PC breakpoint")
		}
		if budget < 1 {
			return nil, fmt.Errorf("vax.run: positive instruction budget required")
		}
		reason := "budget"
		for i := 0; i < budget; i++ {
			if int64(m.R[pc]) == until {
				reason = "breakpoint"
				break
			}
			if err := m.Step(); err != nil {
				reason = err.Error()
				break
			}
		}
		if reason == "budget" && int64(m.R[pc]) == until {
			reason = "breakpoint"
		}
		regs := make(starlark.Tuple, len(m.R))
		for i, v := range m.R {
			regs[i] = starlark.MakeUint(uint(v))
		}
		var nic starlark.Value = starlark.None
		if u := m.uba; u != nil {
			nic = starfile.NewRecord(starlark.StringDict{"csr": starlark.MakeUint(uint(u.csr[0])), "state": starlark.MakeUint(uint(u.csr[1])), "pcb": starlark.MakeUint(uint(u.pcb)), "tx": starlark.MakeUint64(u.sent), "rx": starlark.MakeUint64(u.received), "uba_control": starlark.MakeUint(uint(u.control)), "last_function": starlark.MakeUint(uint(u.lastFunction))})
		}
		return starfile.NewRecord(starlark.StringDict{
			"ethernet": nic,
			"ipl":      starlark.MakeUint(uint(m.ipl)), "scbb": starlark.MakeUint(uint(m.SCBB)),
			"disk_reads": starlark.MakeUint(uint(m.mba.reads)), "last_lbn": starlark.MakeUint(uint(m.mba.lastLBN)),
			"reason": starlark.String(reason), "instructions": starlark.MakeUint64(m.Instructions),
			"pc": regs[pc], "registers": regs,
		}), nil
	}
	read := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		var addr, size uint32
		var virtual bool
		if err := starlark.UnpackArgs("read", args, kwargs, "address", &addr, "size", &size, "virtual?", &virtual); err != nil {
			return nil, err
		}
		data, err := m.readRAM(addr, size, virtual)
		if err != nil {
			return nil, err
		}
		return starlark.Bytes(data), nil
	}
	screenshot := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		if err := starlark.UnpackArgs("screenshot", args, kwargs); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, capture(m.screen)); err != nil {
			return nil, err
		}
		return &starfile.Bytes{Name: "vax-console.png", Data: buf.Bytes()}, nil
	}
	return starfile.NewRecord(starlark.StringDict{
		"disk":       disk,
		"screenshot": starlark.NewBuiltin("screenshot", screenshot),
		"read":       starlark.NewBuiltin("read", read),
		"console":    channelstar.New("VAX console", m.Console),
		"run":        starlark.NewBuiltin("run", run),
	}), nil
}

type diskOverlay struct{ *blockstar.OverlayDevice }

func (d *diskOverlay) Size() int64 { return d.Geometry().Size }
