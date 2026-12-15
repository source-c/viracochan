//go:build unix

package viracochan

import (
	"context"
	"os"
	"syscall"
	"testing"
)

const directorySyncSupported = true

// A filesystem that cannot sync directories must not make appends fail.
func TestFileStorageAppendToleratesUnsupportedDirectorySync(t *testing.T) {
	storage := mustFileStorage(t, WithSync(true))

	original := fsync
	t.Cleanup(func() { fsync = original })

	for _, unsupported := range []error{syscall.EINVAL, syscall.ENOTSUP} {
		fsync = func(f *os.File) error {
			if info, err := f.Stat(); err == nil && info.IsDir() {
				return &os.PathError{Op: "sync", Path: f.Name(), Err: unsupported}
			}
			return original(f)
		}
		if err := storage.Append(context.Background(), unsupported.Error()+"/journal.jsonl", []byte("x\n")); err != nil {
			t.Fatalf("directory sync reporting %v must be tolerated, got %v", unsupported, err)
		}
	}

	// Any other directory sync failure is real and must surface.
	fsync = func(f *os.File) error {
		if info, err := f.Stat(); err == nil && info.IsDir() {
			return &os.PathError{Op: "sync", Path: f.Name(), Err: syscall.EIO}
		}
		return original(f)
	}
	if err := storage.Append(context.Background(), "eio/journal.jsonl", []byte("x\n")); err == nil {
		t.Fatal("an I/O error syncing the directory must fail the append")
	}
}
