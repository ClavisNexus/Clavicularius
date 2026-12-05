package catalog

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"clavicularius/internal/durable"
)

func TestWriteSyncsTheCatalogAndItsDirectory(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	var synced []string
	durable.Synced = func(name string) { synced = append(synced, name) }
	t.Cleanup(func() { durable.Synced = nil })
	cat := Catalog{Keys: []Entry{es("root", false)}}
	if code := Write(Path(home), cat); code != "" {
		t.Fatal(code)
	}
	// home is new: its parent first, then the new catalog under its temporary name, then home after the rename.
	if len(synced) != 3 || synced[0] != filepath.Dir(home) || synced[2] != home {
		t.Fatalf("synced %q", synced)
	}
	if filepath.Dir(synced[1]) != home || !strings.HasPrefix(filepath.Base(synced[1]), ".catalog-") {
		t.Fatalf("new catalog synced as %q", synced[1])
	}
	got, exists, code := Read(Path(home))
	if code != "" || !exists || !slices.Equal(got.Keys, cat.Keys) {
		t.Fatalf("read %v %v %s", got, exists, code)
	}
}
