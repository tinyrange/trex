package filesystem

import (
	"fmt"
	starfile "github.com/tinyrange/trex/storage/star"
)

// ArchiveEntry is a flattened filesystem entry suitable for indexing and web
// frontends. File is nil for directories, symbolic links and special entries.
// Empty Kind retains the historical Directory/file interpretation.
type ArchiveEntry struct {
	Name       string
	Size       int64
	Directory  bool
	File       starfile.File
	Kind       string
	Link       string
	Attributes map[string]any
}

// ExtentSpec describes an allocated range in a generated sparse image. An
// extent may be backed by Data, by File at Offset, or by implicit zeroes.
type ExtentSpec struct {
	Start, Size, Offset int64
	Data                []byte
	File                starfile.File
}

// NewGeneratedImage returns a read-only sparse file composed from specs.
func NewGeneratedImage(name string, size int64, specs []ExtentSpec) starfile.File {
	extents := make([]imageExtent, len(specs))
	for index, spec := range specs {
		extents[index] = imageExtent{start: spec.Start, size: spec.Size, off: spec.Offset, data: spec.Data, file: spec.File}
	}
	return &generatedImageFile{name: name, size: size, extents: extents}
}

// BackingExtents reports the source ranges of a generated file. Sparse holes
// are omitted. The returned slice is independent of the file's read index.
func BackingExtents(file starfile.File) ([]ExtentSpec, error) {
	f, ok := file.(*generatedImageFile)
	if !ok {
		return nil, fmt.Errorf("file has no physical extent mapping")
	}
	if err := f.ensureIndexed(); err != nil {
		return nil, err
	}
	result := make([]ExtentSpec, 0, len(f.extents))
	for _, e := range f.extents {
		if e.file == nil {
			return nil, fmt.Errorf("extent has no backing file")
		}
		result = append(result, ExtentSpec{Start: e.start, Size: e.size, Offset: e.off, File: e.file})
	}
	return result, nil
}
