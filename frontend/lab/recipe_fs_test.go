package labfrontend

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRecipeFSFallsBackToTrexSubmodule(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("scripts/images/shared.star", "workspace")
	write("trex/scripts/images/shared.star", "trex")
	write("trex/scripts/images/only_trex.star", "trex only")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := recipeFS(root)
	for name, want := range map[string]string{
		"scripts/images/shared.star":    "workspace",
		"scripts/images/only_trex.star": "trex only",
	} {
		got, err := fs.ReadFile(files, name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := fs.ReadFile(files, "scripts/missing.star"); !os.IsNotExist(err) {
		t.Errorf("missing module error = %v", err)
	}
}
