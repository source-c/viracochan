//go:build unix

package viracochan

import (
	"errors"
	"os"
	"syscall"
)

// syncDir flushes a directory, making a newly created file's name durable.
//
// Some filesystems (certain network and FUSE mounts) do not support syncing a
// directory and report EINVAL or ENOTSUP. That is not a failed write: the file
// data itself has already been synced, so those errors are ignored.
func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 - dir derives from a validated path
	if err != nil {
		return err
	}

	syncErr := fsync(d)
	if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOTSUP) {
		syncErr = nil
	}
	if closeErr := d.Close(); syncErr == nil {
		syncErr = closeErr
	}
	return syncErr
}
