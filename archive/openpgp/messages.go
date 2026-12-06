package openpgparchive

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

// MessageBuiltins operates on explicitly supplied keys and in-memory content.
func MessageBuiltins() starlark.StringDict {
	return starlark.StringDict{
		"generate_rsa":      starlark.NewBuiltin("generate_rsa", generateRSA),
		"read_key":          starlark.NewBuiltin("read_key", readKey),
		"encrypt_symmetric": starlark.NewBuiltin("encrypt_symmetric", encryptSymmetric),
	}
}

type messageKey struct {
	entity *pgp.Entity
	public starlark.Bytes
	mu     sync.Mutex // The OpenPGP library caches key validation results.
}

func (*messageKey) String() string        { return "<openpgp.key>" }
func (*messageKey) Type() string          { return "openpgp.key" }
func (*messageKey) Freeze()               {}
func (*messageKey) Truth() starlark.Bool  { return starlark.True }
func (*messageKey) Hash() (uint32, error) { return 0, errors.New("unhashable: openpgp.key") }
func (*messageKey) AttrNames() []string {
	return []string{"can_decrypt", "decrypt", "fingerprint", "public"}
}

func (key *messageKey) Attr(name string) (starlark.Value, error) {
	switch name {
	case "public":
		return key.public, nil
	case "fingerprint":
		return starlark.String(hex.EncodeToString(key.entity.PrimaryKey.Fingerprint)), nil
	case "can_decrypt":
		key.mu.Lock()
		defer key.mu.Unlock()
		k, ok := key.entity.EncryptionKey(time.Now(), nil)
		return starlark.Bool(ok && k.PrivateKey != nil && !k.PrivateKey.Encrypted), nil
	case "decrypt":
		return starlark.NewBuiltin("decrypt", key.decrypt), nil
	}
	return nil, nil
}

func generateRSA(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, email string
	bits := 3072
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "name", &name, "email?", &email, "bits?", &bits); err != nil {
		return nil, err
	}
	if bits != 2048 && bits != 3072 && bits != 4096 {
		return nil, errors.New("supported RSA sizes are 2048, 3072 and 4096 bits")
	}
	key, err := pgp.NewEntity(name, "", email, &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: bits})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := key.SerializePrivateWithoutSigning(&out, nil); err != nil {
		return nil, err
	}
	defer clear(out.Bytes())
	return starlark.Bytes(out.Bytes()), nil
}

func readKey(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "source", &source); err != nil {
		return nil, err
	}
	data, err := starfile.BytesForValue(source, 16<<20)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var keys pgp.EntityList
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP ")) {
		keys, err = pgp.ReadArmoredKeyRing(bytes.NewReader(trimmed))
	} else {
		keys, err = pgp.ReadKeyRing(bytes.NewReader(data))
	}
	if err != nil || len(keys) != 1 {
		return nil, errors.New("expected one valid OpenPGP key")
	}
	var public bytes.Buffer
	if err := keys[0].Serialize(&public); err != nil {
		return nil, err
	}
	return &messageKey{entity: keys[0], public: starlark.Bytes(public.Bytes())}, nil
}

func encryptSymmetric(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var pass starlark.Bytes
	var signer *messageKey
	var armored bool
	var comment string
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "data", &source, "passphrase", &pass, "signer?", &signer, "armor?", &armored, "comment?", &comment); err != nil {
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errors.New("empty encryption passphrase")
	}
	if comment != "" && (!armored || strings.ContainsAny(comment, "\r\n")) {
		return nil, errors.New("comment requires armor and a single line")
	}
	data, err := starfile.BytesForValue(source, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	var out bytes.Buffer
	var dst io.Writer = &out
	var envelope io.WriteCloser
	if armored {
		headers := map[string]string{}
		if comment != "" {
			headers["Comment"] = comment
		}
		envelope, err = armor.Encode(&out, "PGP MESSAGE", headers)
		if err != nil {
			return nil, err
		}
		dst = envelope
	}
	params := &pgp.EncryptParams{Config: &packet.Config{DefaultCipher: packet.CipherAES256}}
	if signer != nil {
		signer.mu.Lock()
		defer signer.mu.Unlock()
		params.Signers = []*pgp.Entity{signer.entity}
	}
	secret := []byte(pass)
	defer clear(secret)
	w, err := pgp.SymmetricallyEncryptWithParams(secret, dst, params)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(data); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	if envelope != nil {
		if err := envelope.Close(); err != nil {
			return nil, err
		}
	}
	return starlark.Bytes(out.Bytes()), nil
}

func (key *messageKey) decrypt(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var source starlark.Value
	var limit int64
	if err := starlark.UnpackArgs(b.Name(), args, kwargs, "message", &source, "maximum_bytes", &limit); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > math.MaxInt64-(64<<10) {
		return nil, errors.New("invalid plaintext size limit")
	}
	data, err := starfile.BytesForValue(source, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	var reader io.Reader = bytes.NewReader(data)
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("-----BEGIN PGP ")) {
		block, err := armor.Decode(bytes.NewReader(trimmed))
		if err != nil || block.Type != "PGP MESSAGE" {
			return nil, errors.New("invalid OpenPGP message armor")
		}
		reader = block.Body
	}
	key.mu.Lock()
	defer key.mu.Unlock()
	expanded := limit + (64 << 10)
	details, err := pgp.ReadMessage(reader, pgp.EntityList{key.entity}, nil, &packet.Config{MaxDecompressedMessageSize: &expanded})
	if errors.Is(err, pgperrors.ErrKeyIncorrect) {
		return nil, errors.New("message encrypted to a different key")
	}
	if err != nil || !details.IsEncrypted || details.DecryptedWith.PrivateKey == nil {
		return nil, errors.New("unable to decrypt OpenPGP message")
	}
	// Reading through EOF authenticates the encrypted stream before exposing plaintext.
	plain, err := io.ReadAll(io.LimitReader(details.UnverifiedBody, limit+1))
	defer clear(plain)
	if err != nil {
		return nil, errors.New("OpenPGP message integrity check failed")
	}
	if int64(len(plain)) > limit {
		return nil, fmt.Errorf("plaintext exceeds %d bytes", limit)
	}
	return starlark.Bytes(plain), nil
}
