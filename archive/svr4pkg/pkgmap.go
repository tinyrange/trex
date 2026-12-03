// Package svr4pkg reads the SVR4 package contents manifest described by pkgmap(4).
package svr4pkg

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tinyrange/trex/storage"
)

// Entry retains attribute expressions such as "?" and "$owner". Installation
// policy supplies their values when packages share or modify an existing file.
type Entry struct {
	Part                                                        int
	Type, Class, Path, Target, Mode, Owner, Group, Major, Minor string
	Size, Checksum, Mtime                                       string
}

func parse(fields []string) (Entry, error) {
	e := Entry{Part: 1}
	if part, err := strconv.Atoi(fields[0]); err == nil {
		if part < 1 {
			return e, fmt.Errorf("invalid volume number")
		}
		e.Part, fields = part, fields[1:]
	}
	if len(fields) < 2 {
		return e, fmt.Errorf("missing object type or name")
	}
	e.Type, fields = fields[0], fields[1:]
	if e.Type != "i" {
		if len(fields) < 2 {
			return e, fmt.Errorf("missing class or pathname")
		}
		e.Class, fields = fields[0], fields[1:]
	}
	e.Path, fields = fields[0], fields[1:]
	switch e.Type {
	case "s", "l":
		var found bool
		e.Path, e.Target, found = strings.Cut(e.Path, "=")
		if !found || e.Path == "" || e.Target == "" {
			return e, fmt.Errorf("link requires path=target")
		}
	case "b", "c", "d", "x", "p", "f", "e", "v":
		if e.Type == "b" || e.Type == "c" {
			if len(fields) < 2 {
				return e, fmt.Errorf("missing device numbers")
			}
			e.Major, e.Minor, fields = fields[0], fields[1], fields[2:]
		}
		if len(fields) < 3 {
			return e, fmt.Errorf("missing permissions or ownership")
		}
		e.Mode, e.Owner, e.Group, fields = fields[0], fields[1], fields[2], fields[3:]
		if e.Mode != "?" && !strings.HasPrefix(e.Mode, "$") {
			if _, err := strconv.ParseUint(e.Mode, 8, 12); err != nil {
				return e, fmt.Errorf("invalid octal permissions %q", e.Mode)
			}
		}
	case "i":
		// The information record may additionally name the script owner.
		if len(fields) == 1 || len(fields) == 4 {
			e.Owner, fields = fields[0], fields[1:]
		}
	default:
		return e, fmt.Errorf("unknown object type %q", e.Type)
	}
	if len(fields) == 3 && (e.Type == "i" || e.Type == "f" || e.Type == "e" || e.Type == "v") {
		e.Size, e.Checksum, e.Mtime = fields[0], fields[1], fields[2]
		for _, field := range fields {
			if field != "?" {
				if _, err := strconv.ParseUint(field, 10, 64); err != nil {
					return e, fmt.Errorf("invalid content attribute %q", field)
				}
			}
		}
		fields = nil
	}
	if len(fields) != 0 {
		return e, fmt.Errorf("unexpected fields after %q", e.Path)
	}
	return e, nil
}

func Read(r storage.Reader) ([]Entry, error) {
	scan := bufio.NewScanner(io.NewSectionReader(r, 0, r.Size()))
	var entries []Entry
	for line := 1; scan.Scan(); line++ {
		text := strings.TrimSpace(scan.Text())
		if text == "" || text[0] == '#' || text[0] == ':' {
			continue
		}
		e, err := parse(strings.Fields(text))
		if err != nil {
			return nil, fmt.Errorf("pkgmap line %d: %w", line, err)
		}
		entries = append(entries, e)
	}
	return entries, scan.Err()
}
