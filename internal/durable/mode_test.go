//go:build darwin || linux

package durable

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The mode is set before the file is synced, so the synced file has mode 0600 whatever the umask.
func TestModeIsSetBeforeTheSync(t *testing.T) {
	dir := t.TempDir()
	old := syscall.Umask(0o277)
	t.Cleanup(func() { syscall.Umask(old) })
	checked := 0
	watch(t, func(name string) error {
		if name == dir {
			return nil
		}
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s synced with mode %v %v", name, info, err)
		}
		checked++
		return nil
	})
	if err := WriteNew(filepath.Join(dir, "root.json"), []byte("key")); err != nil {
		t.Fatal(err)
	}
	if err := Replace(filepath.Join(dir, "catalog.json"), []byte("{}"), ".catalog-*.tmp"); err != nil {
		t.Fatal(err)
	}
	if checked != 2 {
		t.Fatalf("checked %d files", checked)
	}
}
