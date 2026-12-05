package durable

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var errDisk = errors.New("disk")

// watch stands in for fsync for one test. look, when it is not nil, runs first with the name about to be
// synced, and an error from it fails that sync. Then the real sync runs. watch returns the names synced, in
// order.
func watch(t *testing.T, look func(name string) error) *[]string {
	t.Helper()
	var names []string
	real := fsync
	fsync = func(f *os.File) error {
		if look != nil {
			if err := look(f.Name()); err != nil {
				return err
			}
		}
		if err := real(f); err != nil {
			return err
		}
		names = append(names, f.Name())
		return nil
	}
	t.Cleanup(func() { fsync = real })
	return &names
}

func TestWriteNewSyncsTheFileThenItsDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root.json")
	body := []byte(`{"kty":"EC"}`)
	synced := watch(t, func(name string) error {
		if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, body) {
			t.Errorf("%s synced before the body was written: %q %v", name, b, err)
		}
		return nil
	})
	if err := WriteNew(path, body); err != nil {
		t.Fatal(err)
	}
	if want := []string{path, dir}; !slices.Equal(*synced, want) {
		t.Fatalf("synced %q, want %q", *synced, want)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
}

func TestWriteNewLeavesAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "root.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	synced := watch(t, nil)
	if err := WriteNew(path, []byte("new")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("err %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "old" {
		t.Fatalf("file %q %v", b, err)
	}
	if len(*synced) != 0 {
		t.Fatalf("synced %q", *synced)
	}
}

// A file that may not be on the disk is not reported as written: when either sync fails, WriteNew fails and
// removes the file.
func TestWriteNewRemovesTheFileWhenASyncFails(t *testing.T) {
	for _, failing := range []string{"file", "directory"} {
		t.Run(failing, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "root.json")
			bad := path
			if failing == "directory" {
				bad = dir
			}
			watch(t, func(name string) error {
				if name == bad {
					return errDisk
				}
				return nil
			})
			if err := WriteNew(path, []byte("key")); !errors.Is(err, errDisk) {
				t.Fatalf("err %v", err)
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("file left behind: %v", err)
			}
		})
	}
}

func TestReplaceSyncsTheNewFileBeforeTheRenameAndTheDirectoryAfter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	var held []string
	synced := watch(t, func(string) error {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		held = append(held, string(b))
		return nil
	})
	if err := Replace(path, []byte("new"), ".catalog-*.tmp"); err != nil {
		t.Fatal(err)
	}
	if len(*synced) != 2 || (*synced)[1] != dir {
		t.Fatalf("synced %q", *synced)
	}
	if tmp := (*synced)[0]; filepath.Dir(tmp) != dir || !strings.HasPrefix(filepath.Base(tmp), ".catalog-") || !strings.HasSuffix(tmp, ".tmp") {
		t.Fatalf("new file synced as %q", tmp)
	}
	// path held the old body while the new file was synced, and the new body when the directory was.
	if want := []string{"old", "new"}; !slices.Equal(held, want) {
		t.Fatalf("path held %q, want %q", held, want)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}
	onlyFile(t, dir, "catalog.json")
}

func TestReplaceKeepsTheOldFileWhenTheNewOneIsNotSynced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	watch(t, func(name string) error {
		if name != dir {
			return errDisk
		}
		return nil
	})
	if err := Replace(path, []byte("new"), ".catalog-*.tmp"); !errors.Is(err, errDisk) {
		t.Fatalf("err %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "old" {
		t.Fatalf("path %q %v", b, err)
	}
	onlyFile(t, dir, "catalog.json")
}

// After the rename only the directory sync is left. When it fails, Replace fails and path already holds the
// new body.
func TestReplaceFailsWhenTheDirectoryIsNotSynced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	watch(t, func(name string) error {
		if name == dir {
			return errDisk
		}
		return nil
	})
	if err := Replace(path, []byte("new"), ".catalog-*.tmp"); !errors.Is(err, errDisk) {
		t.Fatalf("err %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new" {
		t.Fatalf("path %q %v", b, err)
	}
	onlyFile(t, dir, "catalog.json")
}

func TestRemoveSyncsTheDirectoryAfterTheRemoval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab.crt")
	if err := os.WriteFile(path, []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	synced := watch(t, func(name string) error {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s synced before the removal: %v", name, err)
		}
		return nil
	})
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if want := []string{dir}; !slices.Equal(*synced, want) {
		t.Fatalf("synced %q, want %q", *synced, want)
	}
	if err := Remove(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second remove %v", err)
	}
	if len(*synced) != 1 {
		t.Fatalf("synced %q", *synced)
	}
}

func TestMkdirAllSyncsTheParentOfEachNewDirectory(t *testing.T) {
	base := t.TempDir()
	a := filepath.Join(base, "a")
	b := filepath.Join(a, "b")
	c := filepath.Join(b, "c")
	synced := watch(t, nil)
	if err := MkdirAll(c, 0o700); err != nil {
		t.Fatal(err)
	}
	if want := []string{base, a, b}; !slices.Equal(*synced, want) {
		t.Fatalf("synced %q, want %q", *synced, want)
	}
	if info, err := os.Stat(c); err != nil || !info.IsDir() {
		t.Fatalf("dir %v %v", info, err)
	}
	if err := MkdirAll(c, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(*synced) != 3 {
		t.Fatalf("an existing directory synced again: %q", *synced)
	}
}

func TestMkdirAllFailsWhenTheParentIsNotSynced(t *testing.T) {
	base := t.TempDir()
	watch(t, func(string) error { return errDisk })
	if err := MkdirAll(filepath.Join(base, "keys"), 0o700); !errors.Is(err, errDisk) {
		t.Fatalf("err %v", err)
	}
}

func TestSyncedIsToldEachSync(t *testing.T) {
	dir := t.TempDir()
	synced := watch(t, nil)
	var told []string
	Synced = func(name string) { told = append(told, name) }
	t.Cleanup(func() { Synced = nil })
	callers := filepath.Join(dir, "callers")
	if err := MkdirAll(callers, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(filepath.Join(callers, "lab.crt"), []byte("cert")); err != nil {
		t.Fatal(err)
	}
	if err := Replace(filepath.Join(dir, "catalog.json"), []byte("{}"), ".catalog-*.tmp"); err != nil {
		t.Fatal(err)
	}
	if err := Remove(filepath.Join(callers, "lab.crt")); err != nil {
		t.Fatal(err)
	}
	if len(*synced) != 6 || !slices.Equal(told, *synced) {
		t.Fatalf("told %q, synced %q", told, *synced)
	}
}

func onlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("%s holds %v", dir, entries)
	}
}
