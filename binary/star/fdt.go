package star

import (
	"fmt"
	"strings"

	starfile "github.com/tinyrange/trex/storage/star"
	"go.starlark.net/starlark"
	"j5.nz/cc/fdt"
)

const fdtLimit = 1 << 20

func encodeFDTBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var tree *starlark.Dict
	if err := starlark.UnpackArgs("encode_fdt", args, kwargs, "tree", &tree); err != nil {
		return nil, err
	}
	remaining := fdtLimit - 64
	root, err := fdtNode(tree, 0, &remaining)
	if err != nil {
		return nil, err
	}
	data, err := fdt.Build(root)
	if err != nil {
		return nil, err
	}
	return &starfile.Bytes{Data: data}, nil
}

func fdtNode(tree *starlark.Dict, depth int, remaining *int) (fdt.Node, error) {
	var (
		name       string
		properties = starlark.NewDict(0)
		children   = starlark.NewList(nil)
	)
	node := fdt.Node{}
	if depth > 32 {
		return node, fmt.Errorf("encode_fdt: node depth exceeds 32")
	}
	if err := starlark.UnpackArgs("FDT node", nil, tree.Items(), "name", &name, "properties?", &properties, "children?", &children); err != nil {
		return node, err
	}
	if len(name) > 255 || strings.ContainsAny(name, "/\x00") || (depth == 0) != (name == "") {
		return node, fmt.Errorf("encode_fdt: invalid node name %q", name)
	}
	*remaining -= 16 + len(name)
	if *remaining < 0 {
		return node, fmt.Errorf("encode_fdt: tree exceeds 1 MiB")
	}
	node.Name = name
	node.Properties = make(map[string]fdt.Property, properties.Len())
	for _, item := range properties.Items() {
		key, keyOK := starlark.AsString(item[0])
		value, valueOK := item[1].(starlark.Bytes)
		if !keyOK || !valueOK || key == "" || strings.ContainsAny(key, "/\x00") {
			return node, fmt.Errorf("encode_fdt: expected a property name and bytes")
		}
		*remaining -= 20 + len(key) + len(value)
		if *remaining < 0 {
			return node, fmt.Errorf("encode_fdt: tree exceeds 1 MiB")
		}
		node.Properties[key] = fdt.Property{Bytes: []byte(value), Flag: value == ""}
	}
	names := make(map[string]bool)
	for value := range children.Elements() {
		child, ok := value.(*starlark.Dict)
		if !ok {
			return node, fmt.Errorf("encode_fdt: expected a child dictionary")
		}
		decoded, err := fdtNode(child, depth+1, remaining)
		if err != nil {
			return node, err
		}
		if names[decoded.Name] {
			return node, fmt.Errorf("encode_fdt: duplicate child %q", decoded.Name)
		}
		names[decoded.Name] = true
		node.Children = append(node.Children, decoded)
	}
	return node, nil
}
