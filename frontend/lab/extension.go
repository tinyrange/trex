package labfrontend

import (
	"context"
	"fmt"
	"io/fs"
	"log"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	"github.com/tinyrange/trex/lab"
	labtools "github.com/tinyrange/trex/lab/tools"
	starvalue "github.com/tinyrange/trex/script/value"
	"go.starlark.net/starlark"
)

// ScriptedExtension evaluates a trusted startup program against a closed FS.
// Its lab namespace registers catalog data, private image inputs and form modules.
func ScriptedExtension(ctx context.Context, files fs.FS, entry string, capabilities starlark.StringDict) (Extension, error) {
	var ext Extension
	var recipes map[string]*lab.Recipe
	api := starlark.StringDict{}
	api["catalog"] = starlark.NewBuiltin("catalog", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var data string
		if err := starlark.UnpackArgs(b.Name(), a, k, "declaration", &data); err != nil {
			return nil, err
		}
		if recipes != nil {
			return nil, fmt.Errorf("catalog already registered")
		}
		decl, err := lab.DecodeCatalog(files, data)
		if err != nil {
			return nil, err
		}
		ext.Recipes, ext.Templates, ext.Verified = decl.Recipes, decl.Templates, decl.Verified
		ext.SoftwareAliases, ext.SoftwareReferences = decl.SoftwareAliases, decl.SoftwareReferences
		recipes = make(map[string]*lab.Recipe, len(decl.Recipes))
		for i := range ext.Recipes {
			r := &ext.Recipes[i]
			recipes[r.ID] = r
		}
		return starlark.None, nil
	})
	api["image_input"] = starlark.NewBuiltin("image_input", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var id, field string
		var value starlark.Value
		if err := starlark.UnpackArgs(b.Name(), a, k, "recipe", &id, "field", &field, "value", &value); err != nil {
			return nil, err
		}
		r := recipes[id]
		if r == nil {
			return nil, fmt.Errorf("unknown recipe %q", id)
		}
		var data []byte
		switch v := value.(type) {
		case starlark.Bytes:
			data = []byte(v)
		case starlark.String:
			data = []byte(v)
		default:
			return nil, fmt.Errorf("image input %q requires bytes or text", field)
		}
		if r.BuildData == nil {
			r.BuildData = make(map[string][]byte)
		}
		r.BuildData[field] = data
		return starlark.None, nil
	})
	api["image_inputs"] = starlark.NewBuiltin("image_inputs", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var id string
		var fn starlark.Callable
		if err := starlark.UnpackArgs(b.Name(), a, k, "recipe", &id, "provider", &fn); err != nil {
			return nil, err
		}
		r := recipes[id]
		if r == nil {
			return nil, fmt.Errorf("unknown recipe %q", id)
		}
		if r.ImageInputs != nil {
			return nil, fmt.Errorf("image inputs already registered for %q", id)
		}
		fn.Freeze()
		r.ImageInputs = func(ctx context.Context) (map[string][]byte, error) {
			program := starfrontend.Program{Files: files, Builtins: capabilities}
			value, err := program.Call(ctx, fn, nil, 0)
			if err != nil {
				return nil, err
			}
			fields, ok := value.(*starlark.Dict)
			if !ok {
				return nil, fmt.Errorf("image inputs for %q must be a dictionary", id)
			}
			inputs := make(map[string][]byte, fields.Len())
			for _, item := range fields.Items() {
				name, ok := starlark.AsString(item[0])
				if !ok {
					return nil, fmt.Errorf("image input names must be strings")
				}
				switch v := item[1].(type) {
				case starlark.Bytes:
					inputs[name] = []byte(v)
				case starlark.String:
					inputs[name] = []byte(v)
				default:
					return nil, fmt.Errorf("image input %q requires bytes or text", name)
				}
			}
			return inputs, nil
		}
		return starlark.None, nil
	})
	api["form_module"] = starlark.NewBuiltin("form_module", func(_ *starlark.Thread, b *starlark.Builtin, a starlark.Tuple, k []starlark.Tuple) (starlark.Value, error) {
		var m labtools.Module
		var optional bool
		if err := starlark.UnpackArgs(b.Name(), a, k, "recipe", &m.Recipe, "name", &m.Name, "context?", &m.Context, "steps?", &m.RunSteps, "optional?", &optional); err != nil {
			return nil, err
		}
		if recipes[m.Recipe] == nil {
			return nil, fmt.Errorf("unknown recipe %q", m.Recipe)
		}
		if optional {
			name := m.Name
			m.OnLoadError = func(err error) { log.Printf("Skipping form module %s: %v", name, err) }
		}
		src, err := fs.ReadFile(files, m.Name)
		if err != nil {
			if m.OnLoadError == nil {
				return nil, err
			}
			m.OnLoadError(err)
			return starlark.None, nil
		}
		m.Source = string(src)
		m.Files = files
		ext.Tools.Modules = append(ext.Tools.Modules, m)
		return starlark.None, nil
	})
	bindings := starlark.StringDict{"lab": starvalue.NewRecord(api)}
	for name, v := range capabilities {
		if name == "lab" {
			return Extension{}, fmt.Errorf("lab namespace is already bound")
		}
		bindings[name] = v
	}
	if err := starfrontend.RunProgram(ctx, starfrontend.Program{Files: files, Entry: entry, Builtins: bindings}); err != nil {
		return Extension{}, err
	}
	return ext, nil
}
