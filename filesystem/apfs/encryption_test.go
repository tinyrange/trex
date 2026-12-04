package apfs

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// IEEE 1619-2007 XTS-AES-128 vector 1.
func TestXTSVector(t *testing.T) {
	key, err := newXTSKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 32)
	key.encrypt(b, 0)
	if want := unhex(t, "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"); !bytes.Equal(b, want) {
		t.Fatalf("ciphertext %x", b)
	}
	key.decrypt(b, 0)
	if !bytes.Equal(b, make([]byte, 32)) {
		t.Fatalf("plaintext %x", b)
	}
}

// RFC 3394 sections 4.1 and 4.6.
func TestKeyUnwrapVectors(t *testing.T) {
	for _, v := range []struct{ kek, wrapped, key string }{
		{"000102030405060708090A0B0C0D0E0F", "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5", "00112233445566778899AABBCCDDEEFF"},
		{"000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21", "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F"},
	} {
		wrapped := unhex(t, v.wrapped)
		key, err := unwrapKey(unhex(t, v.kek), wrapped)
		if err != nil || !bytes.Equal(key, unhex(t, v.key)) {
			t.Fatalf("unwrap %x %v", key, err)
		}
		if !bytes.Equal(wrapKey(t, unhex(t, v.kek), key), wrapped) {
			t.Fatal("test wrap does not match vector")
		}
		wrapped[len(wrapped)-1] ^= 1
		if _, err := unwrapKey(unhex(t, v.kek), wrapped); err != errWrongKey {
			t.Fatalf("tampered unwrap: %v", err)
		}
	}
}

// wrapKey implements the RFC 3394 AES key wrap for fixtures.
func wrapKey(t *testing.T, kek, key []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(kek)
	if err != nil {
		t.Fatal(err)
	}
	n := len(key) / 8
	a := []byte{0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6}
	r := append([]byte(nil), key...)
	var b [16]byte
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			copy(b[:8], a)
			copy(b[8:], r[(i-1)*8:i*8])
			block.Encrypt(b[:], b[:])
			tag := uint64(n*j + i)
			for k := 0; k < 8; k++ {
				b[7-k] ^= byte(tag >> (8 * k))
			}
			copy(a, b[:8])
			copy(r[(i-1)*8:], b[8:])
		}
	}
	return append(a, r...)
}

func der(tag byte, value []byte) []byte {
	switch {
	case len(value) < 128:
		return append([]byte{tag, byte(len(value))}, value...)
	case len(value) < 256:
		return append([]byte{tag, 0x81, byte(len(value))}, value...)
	}
	return append([]byte{tag, 0x82, byte(len(value) >> 8), byte(len(value))}, value...)
}

// keyBlob builds an authenticated wrapped-key blob; iterations and salt are
// present for passphrase-protected KEKs.
func keyBlob(uuid [16]byte, wrapped []byte, iterations int, salt []byte) []byte {
	body := der(0x80, []byte{0})
	body = append(body, der(0x81, uuid[:])...)
	body = append(body, der(0x82, make([]byte, 8))...)
	body = append(body, der(0x83, wrapped)...)
	if iterations != 0 {
		body = append(body, der(0x84, []byte{byte(iterations >> 16), byte(iterations >> 8), byte(iterations)})...)
		body = append(body, der(0x85, salt)...)
	}
	signed := der(0xa3, body)
	macSalt := []byte("macsalt!")
	key := sha256.Sum256(append([]byte{0x01, 0x16, 0x20, 0x17, 0x15, 0x05}, macSalt...))
	h := hmac.New(sha256.New, key[:])
	h.Write(signed)
	outer := der(0x80, []byte{0})
	outer = append(outer, der(0x81, h.Sum(nil))...)
	outer = append(outer, der(0x82, macSalt)...)
	return der(0x30, append(outer, signed...))
}

// keybagBlock builds a checksummed keybag object and encrypts it in place.
func keybagBlock(t *testing.T, kind uint32, address uint64, uuid [16]byte, entries []keybagEntry) []byte {
	b := block(kind, address)
	var body []byte
	for _, e := range entries {
		h := make([]byte, 24)
		copy(h, e.uuid[:])
		le.PutUint16(h[16:], e.tag)
		le.PutUint16(h[18:], uint16(len(e.data)))
		body = append(body, h...)
		body = append(body, e.data...)
		for len(body)%16 != 0 {
			body = append(body, 0)
		}
	}
	le.PutUint16(b[32:], 2)
	le.PutUint16(b[34:], uint16(len(entries)))
	le.PutUint32(b[36:], uint32(len(body)))
	copy(b[48:], body)
	seal(b)
	key, err := newXTSKey(append(uuid[:], uuid[:]...))
	if err != nil {
		t.Fatal(err)
	}
	key.encrypt(b, address*8)
	return b
}

const fixturePassphrase = "correct horse"

// encryptedFixture encrypts fixture() with one volume key, protected by
// fixturePassphrase.
func encryptedFixture(t *testing.T) []byte {
	small := fixture()
	disk := make([]byte, 18*4096)
	copy(disk, small)
	at := func(address int) []byte { return disk[address*4096 : (address+1)*4096] }
	containerUUID := [16]byte{0xa0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	volumeUUID := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	nx := at(0)
	le.PutUint64(nx[40:], 18)
	copy(nx[72:], containerUUID[:])
	le.PutUint64(nx[1264:], containerCryptoSoftware)
	le.PutUint64(nx[1296:], 16)
	le.PutUint64(nx[1304:], 1)
	seal(nx)
	vol := at(6)
	le.PutUint64(vol[264:], volumeOneKey)
	seal(vol)
	mapping := mapPair(1028, 9)
	le.PutUint32(mapping.v, omapEncrypted)
	copy(at(8), tree([]pair{mapping}, true))
	// Mark both data extents with crypto IDs that differ from their
	// addresses, as after a clone, and encrypt them with those tweaks.
	data := extentPair(0, 4, 12)
	le.PutUint64(data.v, 4|1<<56)
	le.PutUint64(data.v[16:], 100)
	tail := extentPair(8, 1, 13)
	le.PutUint64(tail.v, 1|1<<56)
	le.PutUint64(tail.v[16:], 200)
	hello, again := drec("hello", 10), drec("again", 10)
	le.PutUint16(hello.v[16:], 8) // DT_REG
	le.PutUint16(again.v[16:], 8)
	copy(at(9), tree([]pair{inodePair(2, 2, 0, 0x41ed), inodePair(10, 11, 9, 0x81a4), hello, again, data, tail}, false))

	vek, kek := bytes.Repeat([]byte{0x5e}, 32), bytes.Repeat([]byte{0x4b}, 32)
	vekKey, err := newXTSKey(vek)
	if err != nil {
		t.Fatal(err)
	}
	vekKey.encrypt(at(9), 9*8)
	vekKey.encrypt(at(12), 100*8)
	vekKey.encrypt(at(13), 200*8)

	salt := []byte("0123456789abcdef")
	derived, err := pbkdf2.Key(sha256.New, fixturePassphrase, salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	records := make([]byte, 16)
	le.PutUint64(records, 17)
	le.PutUint64(records[8:], 1)
	copy(at(16), keybagBlock(t, keybagContainer, 16, containerUUID, []keybagEntry{
		{volumeUUID, keybagTagUnlockRecords, records},
		{volumeUUID, keybagTagVolumeKey, keyBlob(volumeUUID, wrapKey(t, kek, vek), 0, nil)},
	}))
	copy(at(17), keybagBlock(t, keybagVolume, 17, volumeUUID, []keybagEntry{
		{volumeUUID, keybagTagUnlockRecords, keyBlob(volumeUUID, wrapKey(t, derived, kek), 1000, salt)},
		{volumeUUID, keybagTagHint, []byte("horse")},
	}))
	return disk
}

func TestEncryptedVolumeUnlock(t *testing.T) {
	c, err := Open(bytes.NewReader(encryptedFixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	locked := c.Volumes[0]
	if !locked.Encrypted() || locked.Unlocked() {
		t.Fatal("volume should be encrypted and locked")
	}
	if hint, err := locked.Hint(); err != nil || hint != "horse" {
		t.Fatalf("hint %q %v", hint, err)
	}
	if _, err := locked.Entries(false); err == nil || !strings.Contains(err.Error(), "unlock") {
		t.Fatalf("locked entries: %v", err)
	}
	if _, err := locked.Unlock([]byte("wrong")); err == nil || !strings.Contains(err.Error(), "incorrect passphrase") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	v, err := locked.Unlock([]byte(fixturePassphrase))
	if err != nil {
		t.Fatal(err)
	}
	if locked.Unlocked() || !v.Unlocked() {
		t.Fatal("Unlock must return a new unlocked view")
	}
	entries, err := v.Entries(false)
	if err != nil || len(entries) != 3 || entries[2].Path != "/hello" {
		t.Fatalf("entries %+v %v", entries, err)
	}
	got, err := io.ReadAll(io.NewSectionReader(entries[2].Data, 0, 9))
	if err != nil || !bytes.Equal(got, []byte("data\x00\x00\x00\x00!")) {
		t.Fatalf("data %q %v", got, err)
	}
	// Unaligned reads start inside an XTS unit.
	p := make([]byte, 3)
	if n, err := entries[2].Data.ReadAt(p, 1); n != 3 || err != nil || string(p) != "ata" {
		t.Fatalf("unaligned read %q %d %v", p, n, err)
	}
	children, err := v.List("/")
	if err != nil || len(children) != 2 || children[0].Name != "again" || children[1].Path != "/hello" || children[1].Kind != "file" {
		t.Fatalf("list %+v %v", children, err)
	}
	e, err := v.Lookup("/hello", false)
	if err != nil || e == nil || e.Size != 9 {
		t.Fatalf("lookup %+v %v", e, err)
	}
	got, err = io.ReadAll(io.NewSectionReader(e.Data, 0, 9))
	if err != nil || !bytes.Equal(got, []byte("data\x00\x00\x00\x00!")) {
		t.Fatalf("lookup data %q %v", got, err)
	}
	if e, err := v.Lookup("/missing", false); e != nil || err != nil {
		t.Fatalf("missing lookup %+v %v", e, err)
	}
}

func TestEncryptedKeybagTampering(t *testing.T) {
	disk := encryptedFixture(t)
	disk[17*4096+200] ^= 1
	c, err := Open(bytes.NewReader(disk))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Volumes[0].Unlock([]byte(fixturePassphrase)); err == nil {
		t.Fatal("accepted tampered volume keybag")
	}
}

func TestLazyLookupPlaintext(t *testing.T) {
	c, err := Open(bytes.NewReader(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	v := c.Volumes[0]
	e, err := v.Lookup("hello", false)
	if err != nil || e == nil || e.Path != "/hello" || e.Size != 9 {
		t.Fatalf("lookup %+v %v", e, err)
	}
	if _, err := v.Lookup("/../hello", false); err == nil {
		t.Fatal("accepted .. component")
	}
	if rows, err := v.List("/hello/x"); rows != nil || err != nil {
		t.Fatalf("list below file %+v %v", rows, err)
	}
}
