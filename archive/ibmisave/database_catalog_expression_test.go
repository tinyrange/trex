package ibmisave

import (
	"slices"
	"testing"
)

func TestCatalogCheckPrecedence(t *testing.T) {
	expr := "A IS NULL OR (LENGTH(B) >= 2 AND C <> ' ') AND D IS NOT NULL"
	got, ok := catalogPostfix(expr)
	want := []catalogTerm{
		{field: "A", operator: "IS NULL"},
		{field: "B", operator: ">=", literal: "2", numeric: true, length: true},
		{field: "C", operator: "<>", literal: " "},
		{operator: "AND"},
		{field: "D", operator: "IS NOT NULL"},
		{operator: "AND"},
		{operator: "OR"},
	}
	if !ok || !slices.Equal(got, want) {
		t.Fatalf("catalogPostfix(%q) = %+v, %t", expr, got, ok)
	}
	for _, invalid := range []string{"A IS NOT", "A IS NULL OR", "(C <> ' '", "LENGTH(B >= 1"} {
		if _, ok := catalogPostfix(invalid); ok {
			t.Errorf("accepted incomplete expression %q", invalid)
		}
	}
}
