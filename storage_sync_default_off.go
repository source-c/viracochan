//go:build !(linux || freebsd)

package viracochan

// defaultFileSync is the FileStorage sync default for this platform. Outside
// Linux and FreeBSD syncing is off by default: it is far more expensive on
// some systems (on macOS every sync is a full flush to the physical disk), and
// these are mostly development machines. Override with WithSync(true).
const defaultFileSync = false
