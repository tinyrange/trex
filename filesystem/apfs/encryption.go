package apfs

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
)

// Software encryption (Apple File System Reference, "Encryption"):
//
//   - The container keybag (nx_keylocker) is AES-XTS encrypted using the
//     container UUID as both halves of the key. It holds each volume's wrapped
//     volume encryption key (VEK) and the location of the volume keybag.
//   - The volume keybag is AES-XTS encrypted using the volume UUID. It holds
//     key encryption keys (KEKs) wrapped with passphrase-derived keys, and the
//     passphrase hint.
//   - A passphrase derives a key with PBKDF2-HMAC-SHA256; RFC 3394 unwraps a
//     KEK with it, and the KEK unwraps the VEK.
//   - The VEK decrypts metadata and file data with AES-XTS-128 over 512-byte
//     units. Metadata tweaks are physical unit numbers. File extents carry
//     their first tweak as crypto_id, in filesystem blocks, so data keeps its
//     tweak when an extent is cloned or moved.

const (
	xtsUnit = 512

	keybagContainer = 0x6b657973 // 'keys'
	keybagVolume    = 0x72656373 // 'recs'

	keybagTagVolumeKey     = 2
	keybagTagUnlockRecords = 3
	keybagTagHint          = 4

	containerCryptoSoftware = 4
	volumeUnencrypted       = 1
	volumeOneKey            = 8
	omapEncrypted           = 4

	maxKeybagBlocks  = 16
	maxKeybagEntries = 256
	maxPBKDF2Rounds  = 10_000_000
)

// xtsKey decrypts AES-XTS-128 data in 512-byte units.
type xtsKey struct{ data, tweak cipher.Block }

func newXTSKey(key []byte) (*xtsKey, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("apfs: AES-XTS-128 key must be 32 bytes")
	}
	data, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	tweak, err := aes.NewCipher(key[16:])
	if err != nil {
		return nil, err
	}
	return &xtsKey{data, tweak}, nil
}

// decrypt decrypts b in place. b must contain whole units; unit is the tweak
// of the first one and increments for each following unit.
func (k *xtsKey) decrypt(b []byte, unit uint64) {
	k.crypt(b, unit, k.data.Decrypt)
}

func (k *xtsKey) encrypt(b []byte, unit uint64) {
	k.crypt(b, unit, k.data.Encrypt)
}

func (k *xtsKey) crypt(b []byte, unit uint64, block func(dst, src []byte)) {
	for start := 0; start < len(b); start += xtsUnit {
		var t [16]byte
		le.PutUint64(t[:], unit)
		k.tweak.Encrypt(t[:], t[:])
		end := min(start+xtsUnit, len(b))
		for i := start; i+16 <= end; i += 16 {
			x := b[i : i+16]
			subtle.XORBytes(x, x, t[:])
			block(x, x)
			subtle.XORBytes(x, x, t[:])
			// Multiply the tweak by alpha in GF(2^128), little-endian.
			var carry byte
			for j := range t {
				next := t[j] >> 7
				t[j] = t[j]<<1 | carry
				carry = next
			}
			if carry != 0 {
				t[0] ^= 0x87
			}
		}
		unit++
	}
}

// unwrapKey implements the RFC 3394 AES key unwrap with the default IV.
func unwrapKey(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, fmt.Errorf("apfs: invalid wrapped key length")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(wrapped)/8 - 1
	var a [8]byte
	copy(a[:], wrapped[:8])
	r := append([]byte(nil), wrapped[8:]...)
	var b [16]byte
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			copy(b[:8], a[:])
			t := uint64(n*j + i)
			for k := 0; k < 8; k++ {
				b[7-k] ^= byte(t >> (8 * k))
			}
			copy(b[8:], r[(i-1)*8:i*8])
			block.Decrypt(b[:], b[:])
			copy(a[:], b[:8])
			copy(r[(i-1)*8:], b[8:])
		}
	}
	if subtle.ConstantTimeCompare(a[:], []byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}) != 1 {
		return nil, errWrongKey
	}
	return r, nil
}

var errWrongKey = fmt.Errorf("apfs: key unwrap integrity check failed")

type keybagEntry struct {
	uuid [16]byte
	tag  uint16
	data []byte
}

// readKeybag decrypts and validates a keybag object of count blocks.
func (c *Container) readKeybag(address, count uint64, uuid [16]byte, kind uint32) ([]keybagEntry, error) {
	if count == 0 || count > maxKeybagBlocks || address >= c.Blocks || count > c.Blocks-address {
		return nil, fmt.Errorf("apfs: invalid keybag location")
	}
	b := make([]byte, count*uint64(c.BlockSize))
	if _, err := c.Source.ReadAt(b, int64(address*uint64(c.BlockSize))); err != nil {
		return nil, err
	}
	key, err := newXTSKey(append(uuid[:], uuid[:]...))
	if err != nil {
		return nil, err
	}
	key.decrypt(b, address*uint64(c.BlockSize/xtsUnit))
	if err := verify(b); err != nil {
		return nil, fmt.Errorf("apfs: keybag at %d: %w", address, err)
	}
	if le.Uint32(b[24:]) != kind {
		return nil, fmt.Errorf("apfs: keybag at %d has type %#x, want %#x", address, le.Uint32(b[24:]), kind)
	}
	locker := b[32:]
	version, entries, size := le.Uint16(locker), int(le.Uint16(locker[2:])), int(le.Uint32(locker[4:]))
	if version != 2 || entries > maxKeybagEntries || size > len(locker)-16 {
		return nil, fmt.Errorf("apfs: unsupported keybag version %d", version)
	}
	body := locker[16 : 16+size]
	result := make([]keybagEntry, 0, entries)
	for i := 0; i < entries; i++ {
		if len(body) < 24 {
			return nil, fmt.Errorf("apfs: truncated keybag entry")
		}
		var e keybagEntry
		copy(e.uuid[:], body)
		e.tag = le.Uint16(body[16:])
		length := int(le.Uint16(body[18:]))
		if length > len(body)-24 {
			return nil, fmt.Errorf("apfs: truncated keybag entry data")
		}
		e.data = append([]byte(nil), body[24:24+length]...)
		result = append(result, e)
		body = body[min(len(body), (24+length+15)&^15):]
	}
	return result, nil
}

// derField is one primitive or constructed DER-encoded value.
type derField struct {
	tag     byte
	encoded []byte
	value   []byte
}

func derFields(b []byte) ([]derField, error) {
	var fields []derField
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, fmt.Errorf("apfs: truncated key blob")
		}
		tag, length, header := b[0], int(b[1]), 2
		if length&0x80 != 0 {
			n := length & 0x7f
			if n == 0 || n > 2 || len(b) < 2+n {
				return nil, fmt.Errorf("apfs: invalid key blob length")
			}
			length = 0
			for _, x := range b[2 : 2+n] {
				length = length<<8 | int(x)
			}
			header += n
		}
		if length > len(b)-header {
			return nil, fmt.Errorf("apfs: truncated key blob value")
		}
		fields = append(fields, derField{tag, b[:header+length], b[header : header+length]})
		b = b[header+length:]
	}
	return fields, nil
}

func derMap(b []byte) (map[byte]derField, error) {
	fields, err := derFields(b)
	if err != nil {
		return nil, err
	}
	result := map[byte]derField{}
	for _, f := range fields {
		if _, ok := result[f.tag]; ok {
			return nil, fmt.Errorf("apfs: duplicate key blob field %#x", f.tag)
		}
		result[f.tag] = f
	}
	return result, nil
}

// wrappedKey is an authenticated KEK or VEK blob.
type wrappedKey struct {
	uuid       [16]byte
	wrapped    []byte
	iterations int
	salt       []byte
}

// parseWrappedKey validates a key blob's HMAC, which needs no passphrase.
func parseWrappedKey(b []byte) (*wrappedKey, error) {
	outer, err := derFields(b)
	if err != nil {
		return nil, err
	}
	if len(outer) != 1 || outer[0].tag != 0x30 {
		return nil, fmt.Errorf("apfs: key blob is not a sequence")
	}
	fields, err := derMap(outer[0].value)
	if err != nil {
		return nil, err
	}
	mac, salt, body := fields[0x81], fields[0x82], fields[0xa3]
	if len(mac.value) != sha256.Size || body.encoded == nil {
		return nil, fmt.Errorf("apfs: key blob lacks HMAC or body")
	}
	key := sha256.Sum256(append([]byte{0x01, 0x16, 0x20, 0x17, 0x15, 0x05}, salt.value...))
	h := hmac.New(sha256.New, key[:])
	h.Write(body.encoded)
	if !hmac.Equal(h.Sum(nil), mac.value) {
		return nil, fmt.Errorf("apfs: key blob HMAC mismatch")
	}
	inner, err := derMap(body.value)
	if err != nil {
		return nil, err
	}
	result := &wrappedKey{wrapped: inner[0x83].value, salt: inner[0x85].value}
	if len(inner[0x81].value) != 16 {
		return nil, fmt.Errorf("apfs: invalid wrapped key UUID")
	}
	if len(result.wrapped) != 40 {
		return nil, fmt.Errorf("apfs: unsupported %d-byte wrapped key", len(result.wrapped))
	}
	copy(result.uuid[:], inner[0x81].value)
	if iterations := inner[0x84].value; len(iterations) > 0 {
		if len(iterations) > 4 {
			return nil, fmt.Errorf("apfs: invalid PBKDF2 iteration count")
		}
		for _, x := range iterations {
			result.iterations = result.iterations<<8 | int(x)
		}
	}
	return result, nil
}

// keybags returns the volume's wrapped VEK and volume keybag entries.
func (v *Volume) keybags() (*wrappedKey, []keybagEntry, error) {
	c := v.container
	if c.Flags&containerCryptoSoftware == 0 || c.KeybagBlocks == 0 {
		return nil, nil, fmt.Errorf("apfs: container has no software encryption keybag")
	}
	entries, err := c.readKeybag(c.KeybagAddress, c.KeybagBlocks, c.UUID, keybagContainer)
	if err != nil {
		return nil, nil, err
	}
	var vek *wrappedKey
	var recordsAt []byte
	for _, e := range entries {
		if e.uuid != v.UUID {
			continue
		}
		switch e.tag {
		case keybagTagVolumeKey:
			if vek, err = parseWrappedKey(e.data); err != nil {
				return nil, nil, err
			}
		case keybagTagUnlockRecords:
			recordsAt = e.data
		}
	}
	if vek == nil || len(recordsAt) != 16 {
		return nil, nil, fmt.Errorf("apfs: container keybag has no key for volume %q", v.Name)
	}
	records, err := c.readKeybag(le.Uint64(recordsAt), le.Uint64(recordsAt[8:]), v.UUID, keybagVolume)
	return vek, records, err
}

// Encrypted reports whether the volume uses software encryption.
func (v *Volume) Encrypted() bool { return v.Flags&volumeUnencrypted == 0 }

// Unlocked reports whether the volume's contents are readable.
func (v *Volume) Unlocked() bool { return !v.Encrypted() || v.key != nil }

// Hint returns the passphrase hint stored with an encrypted volume.
func (v *Volume) Hint() (string, error) {
	_, records, err := v.keybags()
	if err != nil {
		return "", err
	}
	for _, e := range records {
		if e.tag == keybagTagHint {
			return string(bytes.TrimRight(e.data, "\x00")), nil
		}
	}
	return "", nil
}

// Unlock returns a readable copy of an encrypted volume. The passphrase is
// tried against each unlock record, such as the user and recovery keys.
func (v *Volume) Unlock(passphrase []byte) (*Volume, error) {
	if !v.Encrypted() {
		return v, nil
	}
	if v.Flags&volumeOneKey == 0 {
		return nil, fmt.Errorf("apfs: per-file encryption keys are unsupported")
	}
	vek, records, err := v.keybags()
	if err != nil {
		return nil, err
	}
	tried := 0
	for _, e := range records {
		if e.tag != keybagTagUnlockRecords {
			continue
		}
		kek, err := parseWrappedKey(e.data)
		if err != nil {
			return nil, err
		}
		if kek.iterations <= 0 || kek.iterations > maxPBKDF2Rounds || len(kek.salt) == 0 {
			return nil, fmt.Errorf("apfs: invalid passphrase derivation parameters")
		}
		tried++
		derived, err := pbkdf2.Key(sha256.New, string(passphrase), kek.salt, kek.iterations, 32)
		if err != nil {
			return nil, err
		}
		key, err := unwrapKey(derived, kek.wrapped)
		if err == errWrongKey {
			continue
		}
		if err != nil {
			return nil, err
		}
		volumeKey, err := unwrapKey(key, vek.wrapped)
		if err != nil {
			return nil, fmt.Errorf("apfs: KEK does not unwrap the volume key: %w", err)
		}
		xts, err := newXTSKey(volumeKey)
		if err != nil {
			return nil, err
		}
		unlocked := *v
		unlocked.key = xts
		return &unlocked, nil
	}
	if tried == 0 {
		return nil, fmt.Errorf("apfs: volume %q has no passphrase unlock records", v.Name)
	}
	return nil, fmt.Errorf("apfs: incorrect passphrase for volume %q", v.Name)
}

// block reads one volume object, decrypting it when the object map marks it
// encrypted. Physical objects and plaintext volumes are read unchanged.
func (v *Volume) block(address uint64) ([]byte, error) {
	b, err := v.container.raw(address)
	if err != nil || !v.encrypted[address] {
		return b, err
	}
	if v.key == nil {
		return nil, fmt.Errorf("apfs: volume %q is encrypted; unlock it first", v.Name)
	}
	v.key.decrypt(b, address*uint64(v.container.BlockSize/xtsUnit))
	return b, nil
}
