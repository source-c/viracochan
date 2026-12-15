//go:build !unix

package viracochan

// syncDir is a no-op on platforms without directory sync. On Windows a
// directory handle cannot be flushed (FlushFileBuffers fails with "access
// denied"), and NTFS journals the directory entry itself. The file's data is
// still synced by Append on every platform.
func syncDir(string) error {
	return nil
}
