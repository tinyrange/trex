package openpgparchive

import (
	"bytes"
	"io"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"go.starlark.net/starlark"
)

func TestDocumentMessages(t *testing.T) {
	env := MessageBuiltins()
	th := &starlark.Thread{Name: t.Name()}
	globals, err := starlark.ExecFile(th, "documents.star", `
secret = generate_rsa("Document owner", bits=2048)
key = read_key(secret)
public = read_key(key.public)
document = b"Quarterly inventory\x00\xff"
passphrase = b"document fixture"
signed = encrypt_symmetric(document, passphrase, signer=key, armor=True, comment="Inventory")
unsigned = encrypt_symmetric(document, passphrase)
`, env)
	if err != nil {
		t.Fatal(err)
	}
	key := globals["key"].(*messageKey)
	public := globals["public"].(*messageKey)
	if !bytes.Equal(key.entity.PrimaryKey.Fingerprint, public.entity.PrimaryKey.Fingerprint) || public.entity.PrivateKey != nil {
		t.Fatal("public key export changed identity or exposed private material")
	}
	document := []byte(globals["document"].(starlark.Bytes))
	message := func(name string) []byte { return []byte(globals[name].(starlark.Bytes)) }
	block, err := armor.Decode(bytes.NewReader(message("signed")))
	if err != nil || block.Header["Comment"] != "Inventory" {
		t.Fatal("invalid message armor", err)
	}
	for _, tc := range []struct {
		r      io.Reader
		signed bool
	}{{block.Body, true}, {bytes.NewReader(message("unsigned")), false}} {
		details, err := pgp.ReadMessage(tc.r, pgp.EntityList{public.entity}, func([]pgp.Key, bool) ([]byte, error) { return message("passphrase"), nil }, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(details.UnverifiedBody)
		if err != nil || !bytes.Equal(data, document) || !details.IsEncrypted || details.IsSigned != tc.signed || (tc.signed && (details.SignedBy == nil || details.SignatureError != nil)) {
			t.Fatal("message failed independent validation", err)
		}
	}
	var ciphertext bytes.Buffer
	dst, err := pgp.Encrypt(&ciphertext, pgp.EntityList{public.entity}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Write(document); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	decrypt, _ := key.Attr("decrypt")
	run := func(input []byte, limit int) (starlark.Value, error) {
		return starlark.Call(th, decrypt, starlark.Tuple{starlark.Bytes(input), starlark.MakeInt(limit)}, nil)
	}
	result, err := run(ciphertext.Bytes(), len(document))
	if err != nil || result != globals["document"] {
		t.Fatal("decryption failed", err)
	}
	if _, err := run(ciphertext.Bytes(), len(document)-1); err == nil {
		t.Fatal("accepted an oversized message")
	}
	damaged := bytes.Clone(ciphertext.Bytes())
	damaged[len(damaged)-1] ^= 1
	if out, err := run(damaged, len(document)); err == nil || out != nil {
		t.Fatal("released plaintext from damaged ciphertext")
	}
}
