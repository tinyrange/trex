package lab

import "context"

// Catalog returns a fresh copy of the built-in machine declarations.
func Catalog() []Recipe {
	catalog, err := LoadCatalog(context.Background(), nil, "_trex_lab/catalog.star")
	if err != nil {
		panic(err) // The catalog module is part of the binary.
	}
	return catalog.Recipes
}
