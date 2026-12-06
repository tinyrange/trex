package lab

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"

	starfrontend "github.com/tinyrange/trex/frontend/starlark"
	"go.starlark.net/starlark"
)

type CatalogDeclarations struct {
	Recipes []Recipe
	// Verified gives evidence for recipes by ID, including built-in ones
	// that the declaration does not redefine.
	Verified           map[string]string
	Templates          []Template
	SoftwareAliases    []SoftwareAlias
	SoftwareReferences []SoftwareTitle
}

// LoadCatalog evaluates the recipe declarations once at launcher startup.
func LoadCatalog(ctx context.Context, workspace fs.FS, entry string) (CatalogDeclarations, error) {
	var catalog CatalogDeclarations
	err := starfrontend.RunProgram(ctx, starfrontend.Program{Files: recipeFiles{workspace}, Entry: entry, Result: func(v starlark.Value) error {
		data, ok := starlark.AsString(v)
		if !ok {
			return errors.New("catalog must return JSON")
		}
		var err error
		catalog, err = DecodeCatalog(workspace, data)
		return err
	}})
	return catalog, err
}

// DecodeCatalog projects a declaration into recipe records and binds its encoders.
func DecodeCatalog(workspace fs.FS, data string) (CatalogDeclarations, error) {
	// Recipe execution metadata is private to the launcher and omitted from
	// the browser's JSON representation.
	var wire struct {
		Recipes []struct {
			Recipe
			Fields []struct {
				Field
				Encoder string
			} `json:"fields"`
			PrepareFlag                                                       string
			PrepareConfig                                                     map[string]any
			Module, Function, Backend                                         string
			ProvidesDomain, FixedComputerName, AbsolutePointer, ClusterMember bool
		}
		Verified           map[string]string
		Templates          []Template
		SoftwareAliases    []SoftwareAlias
		SoftwareReferences []SoftwareTitle
	}
	if err := json.Unmarshal([]byte(data), &wire); err != nil {
		return CatalogDeclarations{}, err
	}
	c := CatalogDeclarations{Verified: wire.Verified, Templates: wire.Templates, SoftwareAliases: wire.SoftwareAliases, SoftwareReferences: wire.SoftwareReferences}
	for _, decl := range wire.Recipes {
		r := decl.Recipe
		r.ClusterMember = decl.ClusterMember
		r.PrepareFlag, r.PrepareConfig = decl.PrepareFlag, decl.PrepareConfig
		r.Module, r.Function, r.Backend = decl.Module, decl.Function, decl.Backend
		r.ProvidesDomain, r.FixedComputerName, r.AbsolutePointer = decl.ProvidesDomain, decl.FixedComputerName, decl.AbsolutePointer
		r.Fields = make([]Field, 0, len(decl.Fields))
		for _, f := range decl.Fields {
			if f.Encoder != "" {
				entry := f.Encoder
				f.Field.EncodePassword = func(password string) ([]byte, error) {
					var record []byte
					err := starfrontend.RunProgram(context.Background(), starfrontend.Program{Files: recipeFiles{workspace}, Entry: entry, Args: []string{password}, Result: func(v starlark.Value) error {
						b, ok := v.(starlark.Bytes)
						if !ok {
							return errors.New("credential encoder must return bytes")
						}
						record = []byte(b)
						return nil
					}})
					return record, err
				}
			}
			r.Fields = append(r.Fields, f.Field)
		}
		c.Recipes = append(c.Recipes, r)
	}
	return c, nil
}
