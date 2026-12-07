// Package protobuf compiles proto2 and proto3 source into dynamic message and
// service descriptors and implements their binary wire encoding.
package protobuf

import (
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"

	"github.com/tinyrange/trex/storage"
)

const (
	maxSourceBytes = 16 << 20
	maxDepth       = 100
	maxFieldNumber = 1<<29 - 1
)

// Schema is a linked set of protobuf files. Its descriptors are read-only.
type Schema struct {
	messages map[string]*Message
	enums    map[string]*Enum
	methods  map[string]*Method
}

type Message struct {
	Name string

	file        *sourceFile
	fields      []*field
	byNumber    map[int]*field
	byName      map[string]*field
	reserved    []numberRange
	reservedIDs map[string]bool
	extensions  []numberRange
}

type Enum struct {
	file  *sourceFile
	names map[string]int32
}

type Method struct {
	// Name uses the protobuf service and method names separated by a dot.
	Name                             string
	Input, Output                    *Message
	ClientStreaming, ServerStreaming bool
}

type field struct {
	name, label, oneof string
	number             int
	kind               string
	message            *Message
	enum               *Enum
	mapEntry           bool
	packed             bool
	packedOption       *bool
	group              bool
}

type numberRange struct{ first, last int }

type sourceFile struct {
	path, pkg string
	proto3    bool
	imports   map[string]fileImport
}

type fileImport struct{ public, weak bool }

type compiler struct {
	Schema
	files     map[string]*sourceFile
	pending   []func()
	extenders []func()
	symbols   map[string]bool
}

// Compile reads an import graph supplied as virtual paths to Trex readers.
// All supplied files are compiled, in virtual path order.
func Compile(sources map[string]storage.Reader) (result *Schema, err error) {
	if len(sources) == 0 {
		return nil, fmt.Errorf("protobuf: no sources")
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			if failure, ok := recovered.(parseError); ok {
				err = failure
				return
			}
			panic(recovered)
		}
	}()

	c := compiler{
		Schema: Schema{map[string]*Message{}, map[string]*Enum{}, map[string]*Method{}},
		files:  map[string]*sourceFile{}, symbols: map[string]bool{},
	}
	paths := make([]string, 0, len(sources))
	for name := range sources {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	var total int64
	for _, name := range paths {
		if !fs.ValidPath(name) || name == "." || strings.ContainsRune(name, '\\') {
			return nil, fmt.Errorf("protobuf: invalid virtual path %q", name)
		}
		source := sources[name]
		if source == nil {
			return nil, fmt.Errorf("protobuf: missing reader for %q", name)
		}
		size := source.Size()
		if size < 0 || size > maxSourceBytes-total {
			return nil, fmt.Errorf("protobuf: source size limit exceeded at %q", name)
		}
		content := make([]byte, int(size))
		if _, err := io.ReadFull(io.NewSectionReader(source, 0, size), content); err != nil {
			return nil, fmt.Errorf("protobuf: read %q: %w", name, err)
		}
		total += size
		file := &sourceFile{path: name, imports: map[string]fileImport{}}
		c.files[name] = file
		p := parser{c: &c, file: file, input: string(content), line: 1}
		p.next()
		p.parseFile()
	}

	visiting, done := map[string]bool{}, map[string]bool{}
	var visit func(string, int) error
	visit = func(name string, depth int) error {
		if visiting[name] {
			return fmt.Errorf("protobuf: import cycle at %q", name)
		}
		if done[name] {
			return nil
		}
		if depth >= maxDepth {
			return fmt.Errorf("protobuf: import depth exceeds %d at %q", maxDepth, name)
		}
		visiting[name] = true
		for path, imp := range c.files[name].imports {
			if c.files[path] == nil {
				if imp.weak {
					continue
				}
				return fmt.Errorf("protobuf: %q imports missing file %q", name, path)
			}
			if err := visit(path, depth+1); err != nil {
				return err
			}
		}
		delete(visiting, name)
		done[name] = true
		return nil
	}
	for _, path := range paths {
		if err := visit(path, 0); err != nil {
			return nil, err
		}
	}
	for _, link := range c.extenders {
		link()
	}
	for _, link := range c.pending {
		link()
	}
	for _, msg := range c.messages {
		sort.Slice(msg.fields, func(i, j int) bool {
			return msg.fields[i].number < msg.fields[j].number
		})
	}
	return &c.Schema, nil
}

func (s *Schema) Message(name string) (*Message, bool) {
	msg, ok := s.messages[strings.TrimPrefix(name, ".")]
	return msg, ok
}

func (s *Schema) Method(name string) (*Method, bool) {
	method, ok := s.methods[strings.TrimPrefix(name, ".")]
	return method, ok
}

func (c *compiler) canSee(from, target *sourceFile) bool {
	if from == target {
		return true
	}
	seen := map[string]bool{}
	var public func(string) bool
	public = func(path string) bool {
		if path == target.path {
			return true
		}
		if c.files[path] == nil || seen[path] {
			return false
		}
		seen[path] = true
		for next, imported := range c.files[path].imports {
			if imported.public && public(next) {
				return true
			}
		}
		return false
	}
	for path := range from.imports {
		if public(path) {
			return true
		}
	}
	return false
}

func (c *compiler) resolve(file *sourceFile, scope, name string) (*Message, *Enum) {
	lookup := func(full string) (*Message, *Enum) {
		if msg := c.messages[full]; msg != nil && c.canSee(file, msg.file) {
			return msg, nil
		}
		if enum := c.enums[full]; enum != nil && c.canSee(file, enum.file) {
			return nil, enum
		}
		return nil, nil
	}
	if strings.HasPrefix(name, ".") {
		return lookup(name[1:])
	}
	for scope != "" {
		if msg, enum := lookup(scope + "." + name); msg != nil || enum != nil {
			return msg, enum
		}
		lastDot := strings.LastIndexByte(scope, '.')
		if lastDot < 0 {
			break
		}
		scope = scope[:lastDot]
	}
	return lookup(name)
}
