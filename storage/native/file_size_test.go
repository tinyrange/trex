package native

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"go.starlark.net/starlark"
)

func TestOpenCharacterDeviceKeepsStatSize(t *testing.T) {
	if _, err := os.Stat(os.DevNull); err != nil {
		t.Skip(err)
	}
	value, err := openBuiltin(&starlark.Thread{}, nil, starlark.Tuple{starlark.String(os.DevNull)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer value.(*osFile).Close()
	if size := value.(*osFile).Size(); size != 0 {
		t.Fatalf("size = %d, want 0", size)
	}
}

// TestOpenBlockDeviceSize needs a readable block device, normally only
// available to root: TREX_TEST_BLOCK_DEVICE=/dev/sdX go test ./storage/native
func TestOpenBlockDeviceSize(t *testing.T) {
	name := os.Getenv("TREX_TEST_BLOCK_DEVICE")
	if name == "" {
		t.Skip("TREX_TEST_BLOCK_DEVICE is not set")
	}
	value, err := openBuiltin(&starlark.Thread{}, nil, starlark.Tuple{starlark.String(name)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	file := value.(*osFile)
	defer file.Close()
	if file.Size() <= 0 {
		t.Fatalf("size = %d, want positive", file.Size())
	}
	if sectors, err := os.ReadFile(filepath.Join("/sys/class/block", filepath.Base(name), "size")); err == nil {
		count, err := strconv.ParseInt(strings.TrimSpace(string(sectors)), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if want := count * 512; file.Size() != want {
			t.Fatalf("size = %d, sysfs reports %d", file.Size(), want)
		}
	}
	tail := make([]byte, 512)
	if _, err := file.ReadAt(tail, file.Size()-int64(len(tail))); err != nil {
		t.Fatalf("read final sector: %v", err)
	}
}
