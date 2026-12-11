// Package qnxdemo reads the byte-pair encoded boot image on the QNX 4 demo
// floppy. The disk envelope and dictionary format are documented by the
// qnxdemotools project (https://github.com/audiophyl/qnxdemotools).
package qnxdemo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tinyrange/trex/storage"
	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
)

const (
	diskSize     = 1440 << 10
	dataStart    = 0xc00
	ramdiskStart = 0x2e000
	headerSize   = 128
	sector       = 512
	maxBootSize  = 4 << 20
)

func transform(p []byte) {
	const dedication = " Dan Hildebrand creator of demodisk "
	for i := range p {
		p[i] ^= dedication[(i%sector)%len(dedication)] - 1
	}
}

// The loader sums the header and compressed stream after removing the XOR mask.
func sum8(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return sum
}

type block struct {
	table, tokens, plain []byte

	// ends[i] is the byte position after expanding the first i tokens.
	ends []int
}

func readBlock(src *bytes.Reader, count, remaining int) (block, error) {
	var b block
	var left, right [256]byte
	for i := range left {
		left[i] = byte(i)
	}
	start := src.Len()
	for i := 0; i < 256; {
		n, err := src.ReadByte()
		if err != nil {
			return b, err
		}
		run := int(n) + 1
		if n > 127 {
			i += int(n) - 127
			if i == 256 {
				break
			}
			run = 1
		}
		if i+run > 256 {
			return b, fmt.Errorf("invalid byte-pair dictionary run")
		}
		for end := i + run; i < end; i++ {
			l, err := src.ReadByte()
			if err != nil {
				return b, err
			}
			left[i] = l
			if l != byte(i) {
				right[i], err = src.ReadByte()
				if err != nil {
					return b, err
				}
			}
		}
	}
	b.table = make([]byte, start-src.Len())
	if _, err := src.Seek(-int64(len(b.table)), io.SeekCurrent); err != nil {
		return b, err
	}
	if _, err := io.ReadFull(src, b.table); err != nil {
		return b, err
	}
	b.tokens = make([]byte, count)
	if _, err := io.ReadFull(src, b.tokens); err != nil {
		return b, err
	}
	var visiting [256]bool
	var expand func(byte) error
	expand = func(t byte) error {
		if left[t] == t {
			if len(b.plain) >= remaining {
				return fmt.Errorf("boot data exceeds decoded size")
			}
			b.plain = append(b.plain, t)
			return nil
		}
		if visiting[t] {
			return fmt.Errorf("cyclic byte-pair dictionary")
		}
		visiting[t] = true
		if err := expand(left[t]); err != nil {
			return err
		}
		if err := expand(right[t]); err != nil {
			return err
		}
		visiting[t] = false
		return nil
	}
	b.ends = make([]int, count+1)
	for i, t := range b.tokens {
		if err := expand(t); err != nil {
			return b, err
		}
		b.ends[i+1] = len(b.plain)
	}
	return b, nil
}

type bootImage struct {
	source storage.Reader
	header []byte
	blocks []block
	plain  []byte
}

func openBoot(file storage.Reader) (*bootImage, error) {
	if file.Size() != diskSize {
		return nil, fmt.Errorf("expected a 1.44 MiB QNX demo disk")
	}
	buf := make([]byte, ramdiskStart)
	if _, err := starfile.ReadFullAt(file, buf, dataStart); err != nil {
		return nil, err
	}
	transform(buf)
	le := binary.LittleEndian
	size, end := le.Uint32(buf[108:]), le.Uint32(buf[80:])
	decoded := le.Uint32(buf[72:])
	if string(buf[2:6]) != "DDDD" || le.Uint32(buf[104:]) != headerSize || end > ramdiskStart || end < headerSize || size != end-headerSize || decoded == 0 || decoded > maxBootSize {
		return nil, fmt.Errorf("unsupported QNX demo boot envelope")
	}
	if sum8(buf[:end]) != 0 {
		return nil, fmt.Errorf("QNX boot checksum mismatch")
	}
	r := bytes.NewReader(buf[headerSize:end])
	image := &bootImage{source: file, header: buf[:headerSize:headerSize]}
	for {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		if n == 0 {
			break
		}
		b, err := readBlock(r, int(n), int(decoded)-len(image.plain))
		if err != nil {
			return nil, fmt.Errorf("QNX boot block %d: %w", len(image.blocks), err)
		}
		image.blocks = append(image.blocks, b)
		image.plain = append(image.plain, b.plain...)
	}
	if len(image.plain) != int(decoded) {
		return nil, fmt.Errorf("decoded boot size %d, expected %d", len(image.plain), decoded)
	}
	return image, nil
}

func emit(out *bytes.Buffer, table, data []byte) {
	for len(data) > 0 {
		n := min(65535, len(data))
		out.Write(binary.BigEndian.AppendUint16(nil, uint16(n)))
		out.Write(table)
		out.Write(data[:n])
		data = data[n:]
	}
}

// Preserve existing dictionary tokens around an edit. The short literal block
// between them can represent bytes absent from the original dictionary.
func (b *block) encode(out *bytes.Buffer, data []byte) {
	if bytes.Equal(b.plain, data) {
		emit(out, b.table, b.tokens)
		return
	}
	first, last := 0, len(b.tokens)
	for first < last && bytes.Equal(b.plain[b.ends[first]:b.ends[first+1]], data[b.ends[first]:b.ends[first+1]]) {
		first++
	}
	for last > first && bytes.Equal(b.plain[b.ends[last-1]:b.ends[last]], data[b.ends[last-1]:b.ends[last]]) {
		last--
	}
	emit(out, b.table, b.tokens[:first])
	emit(out, []byte{255, 128, 254}, data[b.ends[first]:b.ends[last]])
	emit(out, b.table, b.tokens[last:])
}

func (image *bootImage) withBoot(data []byte) (storage.Reader, error) {
	if len(data) != len(image.plain) {
		return nil, fmt.Errorf("edited boot image must preserve its loaded size")
	}
	if bytes.Equal(data, image.plain) {
		return image.source, nil
	}
	var payload bytes.Buffer
	for _, b := range image.blocks {
		b.encode(&payload, data[:len(b.plain)])
		data = data[len(b.plain):]
	}
	payload.Write([]byte{0, 0})
	end := headerSize + payload.Len()
	if end > ramdiskStart {
		return nil, fmt.Errorf("encoded boot image exceeds its reserved area")
	}
	area := make([]byte, end)
	copy(area, image.header)
	binary.LittleEndian.PutUint32(area[80:], uint32(end))
	binary.LittleEndian.PutUint32(area[108:], uint32(payload.Len()))
	copy(area[headerSize:], payload.Bytes())
	area[22] -= sum8(area)
	transform(area)
	suffix := int64(dataStart + end)
	return storage.Compose(
		storage.Range{Source: image.source, Length: dataStart},
		storage.Range{Source: bytes.NewReader(area), Length: int64(end)},
		storage.Range{Source: image.source, Offset: suffix, Length: image.source.Size() - suffix},
	)
}

func Builtin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var v starlark.Value
	if err := starlark.UnpackArgs("qnx_demo_boot", args, kwargs, "file", &v); err != nil {
		return nil, err
	}
	f, ok := v.(storage.Reader)
	if !ok {
		return nil, fmt.Errorf("qnx_demo_boot: expected floppy file")
	}
	img, err := openBoot(f)
	if err != nil {
		return nil, err
	}
	edit := func(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
		var replacement starlark.Value
		if err := starlark.UnpackArgs("with_boot", args, kw, "data", &replacement); err != nil {
			return nil, err
		}
		b, err := starfile.BytesForValue(replacement, maxBootSize)
		if err != nil {
			return nil, err
		}
		r, err := img.withBoot(b)
		if err != nil {
			return nil, err
		}
		return starfile.NewReader("QNX demo floppy", r), nil
	}
	return starfile.NewRecord(starlark.StringDict{"boot": starfile.NewReader("QNX boot program", bytes.NewReader(img.plain)), "with_boot": starlark.NewBuiltin("with_boot", edit)}), nil
}
