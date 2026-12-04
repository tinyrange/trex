package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

func TestTLSServerIdentity(t *testing.T) {
	const now = 1760000000
	for _, name := range []string{"ent1", "192.0.2.2"} {
		t.Run(name, func(t *testing.T) {
			value, err := cryptoTLSServerIdentityBuiltin(nil, nil, starlark.Tuple{starlark.String(name), starlark.MakeInt(now - 60), starlark.MakeInt(now + 60)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			identity := value.(*starlarkstruct.Struct)
			certificate, _ := identity.Attr("certificate_pem")
			privateKey, _ := identity.Attr("private_key_pem")
			root, _ := identity.Attr("root_pem")
			pair, err := tls.X509KeyPair([]byte(certificate.(starlark.Bytes)), []byte(privateKey.(starlark.Bytes)))
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM([]byte(root.(starlark.Bytes))) {
				t.Fatal("invalid root certificate")
			}
			if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: time.Unix(now, 0)}); err != nil {
				t.Fatal(err)
			}
			if pair.Leaf.IsCA || pair.Leaf.VerifyHostname("other.example") == nil {
				t.Fatal("server identity should be a leaf restricted to its supplied name")
			}
		})
	}
	for _, name := range []string{"", "*.example.test", "https://ent1", "-bad"} {
		if _, err := cryptoTLSServerIdentityBuiltin(nil, nil, starlark.Tuple{starlark.String(name), starlark.MakeInt(now - 60), starlark.MakeInt(now + 60)}, nil); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
}
