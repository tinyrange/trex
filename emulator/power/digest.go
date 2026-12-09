package power

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
)

// StateDigest hashes real memory, pointer tags, the instruction count, the
// time base and each CPU's architected registers and SLB. Equal digests from
// two runs of the same guest show that they reached the same state, which
// makes it a check for execution-engine changes that must not alter
// behaviour. Host caches and retained observations are excluded.
func (m *Machine) StateDigest() string {
	h := sha256.New()
	var buf []byte
	word := func(v uint64) { buf = binary.BigEndian.AppendUint64(buf, v) }
	word(m.instructions)
	word(m.TB())
	for _, c := range m.CPUs {
		for _, r := range c.GPR {
			word(r)
		}
		for _, r := range c.FPR {
			word(r)
		}
		for _, r := range c.VSR {
			word(r[0])
			word(r[1])
		}
		for _, r := range []uint64{uint64(c.CR), c.LR, c.CTR, c.XER, c.PC, c.MSR, c.FPSCR, uint64(c.VSCR),
			c.SRR0, c.SRR1, c.DAR, uint64(c.DSISR), uint64(c.decAt), c.Instructions, c.resAddr, uint64(c.resSize),
			c.ctrl, c.icOffset, c.vtbOffset, c.purrOffset, c.spurrOffset} {
			word(r)
		}
		buf = append(buf, b2u8(c.resValid), b2u8(c.Parked), b2u8(c.Waiting), b2u8(c.external))
		for _, r := range c.SPRG {
			word(r)
		}
		keys := make([]int, 0, len(c.SPR))
		for k := range c.SPR {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			word(uint64(k))
			word(c.SPR[k])
		}
		if c.legacySegments() {
			word(uint64(c.rtcOffsetNS))
			word(uint64(c.legacyDECZero))
			for _, sr := range c.segmentRegisters {
				word(uint64(sr))
			}
		}
		if m.usesIMacClock() {
			word(c.timeBaseOffset)
		}
		if m.cfg.PVR>>16 == 8 {
			t := &c.thermal
			word(uint64(t.control))
			buf = append(buf, t.pending)
			for i, value := range t.threshold {
				word(uint64(value))
				word(uint64(t.deadline[i]))
			}
		}
		if m.isMPC8xx() {
			word(uint64(c.legacyDECZero))
		}
		if c.mpc8xx.active {
			for _, entries := range []*[32]mpc8xxTLBEntry{&c.mpc8xx.itlb, &c.mpc8xx.dtlb} {
				for _, entry := range entries {
					word(uint64(entry.epn))
					word(uint64(entry.twc))
					word(uint64(entry.rpn))
				}
			}
		}
		for _, e := range c.SLB {
			word(e.ESID)
			word(e.VSID)
			word(e.Flags)
			buf = append(buf, b2u8(e.Valid), e.B)
		}
	}
	if m.prep != nil {
		word(uint64(m.prep.address))
		word(uint64(m.prep.epoch))
		word(uint64(m.prep.held))
		buf = append(buf, m.prep.index, m.prep.systemControl)
		buf = append(buf, m.prep.cmos[:]...)
		buf = append(buf, m.prep.data...)
		buf = append(buf, m.prep.pciSCSI.config[:]...)
		buf = append(buf, m.prep.pciISA.config[:]...)
		buf = append(buf, m.prep.serial.StateBytes()...)
	}
	if g := m.grackle; g != nil {
		word(uint64(g.address))
		buf = append(buf, g.config[:]...)
		if v := g.video; v != nil {
			buf = append(buf, v.pci[:]...)
			buf = append(buf, v.registers[:]...)
			buf = append(buf, v.pll[:]...)
			buf = append(buf, v.dacMask)
			word(uint64(v.dacRead))
			word(uint64(v.dacWrite))
			word(v.scan.period)
			word(v.scan.active)
			word(v.scanStart)
			word(v.lastBlank)
			for _, rgb := range v.palette {
				buf = append(buf, rgb[:]...)
			}
			d := &v.ddc
			buf = append(buf, b2u8(d.present), b2u8(d.clock), b2u8(d.hostData), b2u8(d.dataLow),
				byte(d.phase), byte(d.next), d.shift, d.bits, d.index, b2u8(d.ack))
			buf = append(buf, d.edid[:]...)
			buf = append(buf, v.memory...)
		}
		if p := g.paddington; p != nil {
			buf = append(buf, p.pci[:]...)
			buf = append(buf, p.nvram[:]...)
			buf = append(buf, p.cuda.workRAM[:]...)
			buf = append(buf, p.cuda.pram[:]...)
			word(uint64(len(p.cuda.firmware)))
			buf = append(buf, p.cuda.firmware...)
			word(uint64(p.cuda.memoryAddress))
			word(uint64(p.cuda.adbMask))
			word(p.cuda.lastSecond)
			word(p.cuda.lastRTI)
			buf = append(buf, b2u8(p.cuda.memoryRead), b2u8(p.cuda.announceResponse), p.cuda.secondMode, b2u8(p.cuda.fullSecond))
			word(uint64(p.mbcr))
			word(uint64(p.fcr))
			word(uint64(p.aux))
			for _, timing := range p.ataTiming {
				buf = append(buf, timing[:]...)
			}
			buf = append(buf, p.mesh.register[:]...)
			buf = append(buf, p.mesh.fifo[:p.mesh.count]...)
			word(p.mesh.selectionAt)
			f := &p.floppy
			buf = append(buf, f.param, f.phases, f.setup, f.mode, f.status, f.mask, f.sector, f.transfer, f.steps)
			word(f.timerAt)
			word(f.stepAt)
			for _, bank := range p.irq {
				word(uint64(bank.events))
				word(uint64(bank.mask))
				word(uint64(bank.levels))
			}
		}
	}
	h.Write(buf)
	for _, t := range m.tags {
		buf = binary.BigEndian.AppendUint64(buf[:0], t)
		h.Write(buf)
	}
	h.Write(m.Mem)
	return hex.EncodeToString(h.Sum(nil))
}

func b2u8(b bool) byte {
	if b {
		return 1
	}
	return 0
}
