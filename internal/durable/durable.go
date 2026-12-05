// Package durable writes files so that they are on the disk before Clavicularius answers. A key reported as
// generated, a catalog reported as stored, and a caller certificate reported as added or removed stay so when
// the machine loses power right after the answer.
//
// A file is synced before it is closed, and its directory after a name in it is created, renamed or removed.
// On macOS os.File.Sync is fcntl F_FULLFSYNC, which also has the drive write out its cache.
package durable

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Synced, when it is set, is called with the name of each file and directory after it is synced. Only tests
// set it, to see that a write reached the disk.
var Synced func(name string)

// fsync reaches the disk. The tests of this package replace it to fail a sync or to look at the files first.
var fsync = (*os.File).Sync

// WriteNew creates path with body and mode 0600, then syncs the file and its directory. An existing path is an
// error and is left unchanged. When a later step fails, path is removed.
func WriteNew(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = writeClose(f, body)
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// Replace puts body at path with mode 0600. It writes and syncs a new file in the same directory, named by
// pattern as os.CreateTemp names files, renames it over path and syncs the directory. Until the rename path is
// unchanged, and the new file is removed when a step fails. After the rename only the directory sync can fail,
// and path already holds body.
func Replace(path string, body []byte, pattern string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = writeClose(f, body)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// Remove removes path and syncs its directory. When only the directory sync fails, path is already gone.
func Remove(path string) error {
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// MkdirAll is os.MkdirAll that also syncs the parent of each directory it creates, outermost first, so that the
// directory a file is then written in is not lost with it.
func MkdirAll(dir string, perm os.FileMode) error {
	var made []string
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			break
		}
		made = append(made, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	for i := len(made) - 1; i >= 0; i-- {
		if err := syncDir(filepath.Dir(made[i])); err != nil {
			return err
		}
	}
	return nil
}

// writeClose writes body to f, sets mode 0600, syncs f and closes it. The mode is set before the sync so that
// the sync covers it too.
func writeClose(f *os.File, body []byte) error {
	_, err := f.Write(body)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = fsync(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && Synced != nil {
		Synced(f.Name())
	}
	return err
}

// syncDir syncs the directory dir. Windows cannot sync a directory opened for reading (FlushFileBuffers needs
// write access), so there a name is not synced; the file itself still is.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = fsync(d)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err == nil && Synced != nil {
		Synced(dir)
	}
	return err
}
