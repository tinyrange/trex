package power

const (
	swimInterruptEnable = 1 << 0
	swimStep            = 1 << 7
	swimTimerDone       = 1 << 0
	swimStepDone        = 1 << 1
	swimStepInterval    = 80 // Microseconds between step strobes.
)

// swim3 is the Paddington floppy controller with its drive connector empty.
// Control, timer and sense registers remain available without media or a drive.
type swim3 struct {
	param, phases, setup, mode byte
	status, mask               byte
	sector, transfer           byte
	steps                      byte
	timerAt, stepAt            uint64
}

func newSWIM3() swim3 {
	return swim3{param: 0x77, sector: 0xff}
}

func (s *swim3) advance(now uint64) {
	if s.timerAt != 0 && now >= s.timerAt {
		s.timerAt = 0
		s.status |= swimTimerDone
	}
	if s.stepAt != 0 && now >= s.stepAt {
		count := min(uint64(s.steps), 1+(now-s.stepAt)/swimStepInterval)
		s.steps -= byte(count)
		s.stepAt += count * swimStepInterval
		if s.steps == 0 {
			s.stepAt = 0
			s.mode &^= swimStep
			s.status |= swimStepDone
		}
	}
}

func (s *swim3) interrupt() bool {
	return s.mode&swimInterruptEnable != 0 && s.mask&s.status != 0
}

func (s *swim3) access(register byte, write bool, value byte, now uint64) byte {
	s.advance(now)
	if write {
		switch register {
		case 1:
			s.timerAt = now + uint64(value)
			if value == 0 {
				s.timerAt = 0
				s.status |= swimTimerDone
			}
		case 3:
			s.param = value
		case 4:
			s.phases = value & 15
		case 5:
			s.setup = value
		case 6:
			s.mode &^= value
			if s.mode&swimStep == 0 {
				s.stepAt = 0
			}
		case 7:
			if s.mode&swimStep == 0 && value&swimStep != 0 {
				s.stepAt = now + swimStepInterval
			}
			s.mode |= value
		case 9:
			s.steps = value
		case 13:
			s.sector = value
		case 14:
			s.transfer = value
		case 15:
			s.mask = value
		}
		return 0
	}
	switch register {
	case 0, 10: // Empty data FIFO and no track ID.
		return 0xff
	case 1:
		if s.timerAt > now {
			return byte(s.timerAt - now)
		}
	case 3:
		return s.param
	case 4:
		return s.phases
	case 5:
		return s.setup
	case 6:
		return s.mode
	case 7:
		const idle = 0x0c // Both drive input lines are pulled high.
		if s.status == 0 {
			return idle | 2
		}
		return idle
	case 8:
		status := s.status
		s.status = 0
		return status
	case 9:
		return s.steps
	case 11: // Sector ID is invalid until the controller sees an address mark.
		return 0x7f
	case 13:
		return s.sector
	case 14:
		return s.transfer
	case 15:
		return s.mask
	}
	return 0
}
