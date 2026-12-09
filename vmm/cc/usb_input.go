package cc

func (p *pc) keyEvent(name string, down bool) error {
	if p.uhci != nil && p.uhci.devices[0].Configured() {
		return p.uhci.devices[0].Key(name, down)
	}
	return p.keyboard.key(name, down)
}
