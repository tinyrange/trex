package uefi

import (
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/storage"
)

const simpleFileSystemGUID = "{964E5B22-6459-11D2-8E39-00A0C969723B}"

type fileSystem struct {
	protocol uint64
	entries  map[string]filesystem.ArchiveEntry
	handles  map[uint64]*efiFile
	methods  [10]uint64
}

type efiFile struct {
	name string
	data storage.Reader
	pos  int64
}

// installSimpleFileSystem publishes the read-only file view of the boot
// volume. The reader and all returned file entries are borrowed from the
// boot disk and are valid until the firmware execution ends.
func (f *Firmware) installSimpleFileSystem(handle uint64, entries []filesystem.ArchiveEntry) error {
	m := f.machine
	if f.simpleFS != nil || m.protocols[handle] == nil {
		return fmt.Errorf("uefi: invalid boot volume handle")
	}
	address := m.allocate(0, 4, 1, 0)
	if address == 0 {
		return fmt.Errorf("uefi: no memory for the simple filesystem protocol")
	}
	fs := &fileSystem{
		protocol: address,
		entries:  make(map[string]filesystem.ArchiveEntry, len(entries)),
		handles:  map[uint64]*efiFile{},
	}
	fs.entries["/"] = filesystem.ArchiveEntry{Name: "/", Directory: true}
	for _, entry := range entries {
		if entry.Name != "/$metadata" && !strings.HasPrefix(entry.Name, "/$metadata/") {
			fs.entries[strings.ToLower(entry.Name)] = entry
		}
	}
	m.u64(address, 0x10000)
	m.u64(address+8, m.gate("SimpleFS.OpenVolume"))
	for i, method := range []string{"Open", "Close", "Delete", "Read", "Write", "GetPosition", "SetPosition", "GetInfo", "SetInfo", "Flush"} {
		fs.methods[i] = m.gate("File." + method)
	}
	m.protocols[handle][simpleFileSystemGUID] = address
	f.simpleFS = fs
	return m.err
}

func (f *Firmware) openEFIFile(entry filesystem.ArchiveEntry, output uint64) uint64 {
	m := f.machine
	address := m.allocate(0, 4, 1, 0)
	if address == 0 {
		return outOfResources
	}
	m.u64(address, 0x10000)
	for i, method := range f.simpleFS.methods {
		m.u64(address+8+uint64(i)*8, method)
	}
	h := &efiFile{name: entry.Name}
	if !entry.Directory {
		h.data = entry.File
	}
	f.simpleFS.handles[address] = h
	m.u64(output, address)
	return 0
}

func (f *Firmware) fileCall(method string, a [10]uint64) uint64 {
	m, fs := f.machine, f.simpleFS
	if fs == nil || m.exited {
		return unsupported
	}
	if method == "SimpleFS.OpenVolume" {
		if a[0] != fs.protocol || a[1] == 0 {
			return invalidParameter
		}
		return f.openEFIFile(fs.entries["/"], a[1])
	}
	h := fs.handles[a[0]]
	if h == nil {
		return invalidParameter
	}
	switch method {
	case "File.Open":
		if h.data != nil || a[1] == 0 || a[2] == 0 {
			return invalidParameter
		}
		if a[3] != 1 {
			return efiError | 8 // EFI_WRITE_PROTECTED
		}
		name := strings.ReplaceAll(m.text(a[2]), "\\", "/")
		if !strings.HasPrefix(name, "/") {
			name = path.Join(h.name, name)
		}
		entry, ok := fs.entries[strings.ToLower(path.Clean(name))]
		if !ok {
			return notFound
		}
		return f.openEFIFile(entry, a[1])
	case "File.Close":
		delete(fs.handles, a[0])
		m.free(a[0], 1)
		return 0
	case "File.Read":
		if a[1] == 0 || a[2] == 0 {
			return invalidParameter
		}
		if h.data == nil {
			return unsupported
		}
		length := min(m.read64(a[1]), uint64(max(0, h.data.Size()-h.pos)))
		if a[2]+length < a[2] {
			return invalidParameter
		}
		for done := uint64(0); done < length; {
			buffer := m.bulkBuffer[:min(uint64(len(m.bulkBuffer)), length-done)]
			n, err := h.data.ReadAt(buffer, h.pos)
			if n != len(buffer) || err != nil && err != io.EOF {
				m.u64(a[1], done)
				return efiError | 7 // EFI_DEVICE_ERROR
			}
			m.put(a[2]+done, buffer)
			if m.err != nil {
				return efiError | 7
			}
			h.pos += int64(n)
			done += uint64(n)
		}
		m.u64(a[1], length)
		return 0
	case "File.GetPosition":
		if h.data == nil || a[1] == 0 {
			return unsupported
		}
		m.u64(a[1], uint64(h.pos))
		return 0
	case "File.SetPosition":
		if h.data == nil {
			return unsupported
		}
		if a[1] == ^uint64(0) {
			h.pos = h.data.Size()
		} else if a[1] <= uint64(h.data.Size()) {
			h.pos = int64(a[1])
		} else {
			return invalidParameter
		}
		return 0
	case "File.Flush":
		return 0
	case "File.Write", "File.SetInfo":
		return efiError | 8 // EFI_WRITE_PROTECTED
	default:
		return unsupported
	}
}
