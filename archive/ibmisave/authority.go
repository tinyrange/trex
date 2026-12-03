package ibmisave

import (
	"bytes"
	"encoding/binary"
	"fmt"

	starfile "github.com/tinyrange/trex/storage/star"
)

// AuthorityChange is one ordered grant or revocation in the RS540 QSYAUTH space.
type AuthorityChange struct {
	Library, Object, Profile string
	Type, Authority          uint16
	Grant                    bool
}

// AuthorityChanges decodes the list shipped in Q16. Some profiles and targets
// refer to optional products. Resolving them belongs to the restore plan.
func (o Object) AuthorityChanges() ([]AuthorityChange, error) {
	if o.Release != 0x4100 || o.Type != 0x19d5 || o.Name != "QSYAUTH" || len(o.Sections) != 1 {
		return nil, fmt.Errorf("ibmi save: expected the RS540 QSYAUTH authority list")
	}
	s := o.Sections[0]
	if s.Data == nil || s.LogicalSize <= pageSize || s.LogicalSize > 1<<24 || int64(s.LogicalSize) != s.Data.Size() {
		return nil, fmt.Errorf("ibmi save: invalid authority space length")
	}
	var header [0x48]byte
	if _, err := starfile.ReadFullAt(s.Data, header[:], 0); err != nil {
		return nil, err
	}
	be := binary.BigEndian
	length := be.Uint32(header[0x44:])
	if length < 10 || be.Uint16(header[34:]) != o.Type || be.Uint64(header[24:]) != s.Address+pageSize || length > s.LogicalSize-pageSize {
		return nil, fmt.Errorf("ibmi save: invalid authority space header")
	}
	body := make([]byte, length)
	if _, err := starfile.ReadFullAt(s.Data, body, pageSize); err != nil {
		return nil, err
	}
	var changes []AuthorityChange
	for {
		if len(body) >= 10 && bytes.Equal(body[:10], bytes.Repeat([]byte{0x40}, 10)) {
			if len(bytes.Trim(body[10:], "\x00")) != 0 {
				return nil, fmt.Errorf("ibmi save: data after authority list terminator")
			}
			return changes, nil
		}
		if len(body) < 24 {
			return nil, fmt.Errorf("ibmi save: truncated authority object")
		}
		name, typ, lib := textIdentifier(body[:10]), be.Uint16(body[10:]), textIdentifier(body[12:22])
		count := int(be.Uint16(body[22:]))
		body = body[24:]
		if name == "" || lib == "" || typ == 0 || count == 0 || count > len(body)/13 {
			return nil, fmt.Errorf("ibmi save: invalid authority object %q in %q", name, lib)
		}
		for range count {
			profile := textIdentifier(body[:10])
			if profile == "" || body[12] != 0xc7 && body[12] != 0xd9 {
				return nil, fmt.Errorf("ibmi save: invalid authority operation for %s/%s", lib, name)
			}
			changes = append(changes, AuthorityChange{Library: lib, Object: name, Type: typ, Profile: profile, Authority: be.Uint16(body[10:]), Grant: body[12] == 0xc7})
			body = body[13:]
		}
	}
}
