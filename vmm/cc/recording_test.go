package cc

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/tinyrange/trex/vmm"
	"github.com/tinyrange/trex/vmm/ramfb"
)

func TestRecordingStreamsWholeRGBFrames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const width, height = 64, 32
	mem := make([]byte, ramfb.Pixels+width*height*4)
	for i, word := range []uint32{ramfb.Magic, 1, width, height, width * 4, 1} {
		binary.LittleEndian.PutUint32(mem[i*4:], word)
	}
	paint := func(b, g, r byte) {
		for i := ramfb.Pixels; i < len(mem); i += 4 {
			mem[i], mem[i+1], mem[i+2] = b, g, r
		}
	}
	paint(0, 0, 255)
	d := newDriver(ctx, &pc{cpu: &usbCoordinatorCPU{}, now: time.Now, framebuffer: mem}, true)
	defer d.Close(context.Background())
	reader, writer := io.Pipe()
	defer reader.Close()
	type result struct {
		data []byte
		err  error
	}
	read := make(chan result, 1)
	go func() { data, err := io.ReadAll(reader); read <- result{data, err} }()
	options := vmm.RecordingOptions{Width: width, Height: height, FPS: 30, Duration: 3 * time.Second, Maximum: 1 << 20}
	rec, err := d.RecordFrames(ctx, options, writer)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.call(ctx, func() error { paint(255, 0, 0); return nil }); err != nil {
		t.Fatal(err)
	}
	first := rec.Stats().Frames
	for rec.Stats().Frames < first+3 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if _, err = rec.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	stream := <-read
	const size = width * height * 3
	if stream.err != nil || int64(len(stream.data)) != size*rec.Stats().Frames {
		t.Fatalf("incomplete RGB24 stream: %d bytes, %+v, %v", len(stream.data), rec.Stats(), stream.err)
	}
	if !bytes.Equal(stream.data[:size], bytes.Repeat([]byte{255, 0, 0}, width*height)) ||
		!bytes.Equal(stream.data[len(stream.data)-size:], bytes.Repeat([]byte{0, 0, 255}, width*height)) {
		t.Fatal("RGB order or final image differs from framebuffer")
	}
}
