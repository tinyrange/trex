package native

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestPrivateRecordConcurrentInitialization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	generate := func() ([]byte, error) { b := make([]byte, 32); _, err := rand.Read(b); return b, err }
	var results [8][]byte
	var group sync.WaitGroup
	for i := range results {
		group.Go(func() {
			value, err := readOrCreate(path, 32, generate)
			if err != nil {
				t.Error(err)
				return
			}
			results[i] = value
		})
	}
	group.Wait()
	for _, value := range results {
		if len(value) != 32 || !bytes.Equal(value, results[0]) {
			t.Fatal("callers observed different or incomplete secrets")
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readOrCreate(path, 32, generate); err == nil {
		t.Fatal("accepted a non-private existing secret")
	}
}
