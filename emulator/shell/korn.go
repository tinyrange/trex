package shell

import (
	"fmt"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// dialect maps Config.Dialect to the parser's language.
func dialect(name string) (syntax.LangVariant, error) {
	switch name {
	case "", "posix":
		return syntax.LangPOSIX, nil
	case "mksh":
		return syntax.LangMirBSDKorn, nil
	}
	return 0, fmt.Errorf("shell: unknown dialect %q", name)
}

// assignArray applies name[index]=value or name=(values...).
func (s *shell) assignArray(a *syntax.Assign) error {
	name := a.Name.Value
	if a.Array != nil {
		values := []string{}
		for _, element := range a.Array.Elems {
			if element.Index != nil {
				return unsupported("indexed array literal element")
			}
			fields, err := s.fields(element.Value)
			if err != nil {
				return err
			}
			values = append(values, fields...)
		}
		return s.Set(name, expand.Variable{Set: true, Kind: expand.Indexed, List: values})
	}
	index, err := s.arithmetic(a.Index)
	if err != nil {
		return err
	}
	if index < 0 || index > 1<<20 {
		return fmt.Errorf("shell: array index %d out of range", index)
	}
	value, err := s.literal(a.Value)
	if err != nil {
		return err
	}
	old := s.vars[name]
	list := []string{}
	switch old.Kind {
	case expand.Indexed:
		list = append(list, old.List...)
	case expand.String:
		if old.Set {
			list = append(list, old.Str)
		}
	}
	for int64(len(list)) <= index {
		list = append(list, "")
	}
	list[index] = value
	return s.Set(name, expand.Variable{Set: true, Kind: expand.Indexed, List: list})
}

// declare runs local and typeset: within a function the previous values are
// restored when it returns.
func (s *shell) declare(c *syntax.DeclClause) error {
	switch c.Variant.Value {
	case "local", "typeset":
	default:
		return unsupported("declaration " + c.Variant.Value)
	}
	for _, a := range c.Args {
		if a.Naked && a.Name == nil {
			return unsupported("declaration option")
		}
		name := a.Name.Value
		if len(s.locals) > 0 {
			frame := s.locals[len(s.locals)-1]
			if frame == nil {
				frame = map[string]expand.Variable{}
				s.locals[len(s.locals)-1] = frame
			}
			if _, saved := frame[name]; !saved {
				frame[name] = s.vars[name]
			}
		}
		if a.Naked {
			continue
		}
		if a.Array != nil || a.Index != nil {
			if err := s.assignArray(a); err != nil {
				return err
			}
			continue
		}
		value, err := s.literal(a.Value)
		if err != nil {
			return err
		}
		if err := s.set(name, value); err != nil {
			return err
		}
	}
	s.status = 0
	return nil
}

func (s *shell) popLocals() {
	frame := s.locals[len(s.locals)-1]
	s.locals = s.locals[:len(s.locals)-1]
	for name, v := range frame {
		if v.Declared() {
			s.vars[name] = v
		} else {
			delete(s.vars, name)
		}
	}
}

// let evaluates each argument as arithmetic; its status is 1 when the last
// value is zero.
func (s *shell) let(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("let: expression required")
	}
	var last int64
	for _, text := range argv {
		value, err := s.arithmeticString(text, 0)
		if err != nil {
			return err
		}
		last = value
	}
	s.status = 0
	if last == 0 {
		s.status = 1
	}
	return nil
}
