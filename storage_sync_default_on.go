//go:build linux || freebsd

package viracochan

// defaultFileSync is the FileStorage sync default for this platform. Linux and
// FreeBSD sync by default: fsync there is cheap enough for a default and these
// are the platforms the library is deployed on. Override with WithSync.
const defaultFileSync = true
