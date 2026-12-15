//go:build !unix

package viracochan

import "os"

// syncDir is a no-op on platforms without directory sync. On Windows a
// directory handle cannot be flushed (FlushFileBuffers fails with "access
// denied"), and NTFS journals the directory entry itself. The file's data is
// still synced by Append on every platform.
func syncDir(*os.Root, string) error {
	return nil
}
