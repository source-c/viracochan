package viracochan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	iofs "io/fs"
)

// Storage defines interface for filesystem-like operations
type Storage interface {
	Read(ctx context.Context, path string) ([]byte, error)
	Write(ctx context.Context, path string, data []byte) error
	List(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, path string) error
	Exists(ctx context.Context, path string) (bool, error)
}

// Appender is an optional interface a Storage can implement to add data to the
// end of a file without reading or rewriting what is already there. The file
// is created if it does not exist.
//
// The journal uses it when available, so that recording a change costs the
// size of the new entry rather than the size of the whole journal. Storages
// that cannot append (for example ones that encrypt whole files) simply do not
// implement it, and the journal falls back to read-modify-write.
type Appender interface {
	Append(ctx context.Context, path string, data []byte) error
}

// fsync flushes a file (or directory) to stable storage. It is a variable so
// tests can observe and fail it.
var fsync = func(f *os.File) error { return f.Sync() }

// FileStorage implements Storage using local filesystem
type FileStorage struct {
	root string
	sync bool // flush writes to stable storage; see WithSync
	mu   sync.RWMutex
}

// FileStorageOption configures a FileStorage.
type FileStorageOption func(*FileStorage)

// WithSync sets whether writes are flushed to stable storage (fsync) before
// they are reported as done.
//
// With syncing on, a completed Write or Append survives a crash or power loss,
// at the cost of one or more device flushes per write. With syncing off,
// writes are still atomic (readers never see a partial file) and survive a
// crash of the process, but the most recent ones can be lost if the machine
// itself goes down.
//
// The default depends on the platform: on for Linux and FreeBSD, off
// everywhere else. Pass WithSync explicitly when the choice matters.
func WithSync(enabled bool) FileStorageOption {
	return func(fs *FileStorage) {
		fs.sync = enabled
	}
}

// SyncEnabled reports whether this storage flushes writes to stable storage.
func (fs *FileStorage) SyncEnabled() bool {
	return fs.sync
}

// NewFileStorage creates new filesystem storage
func NewFileStorage(root string, opts ...FileStorageOption) (*FileStorage, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, err
	}
	fs := &FileStorage{
		root: strings.TrimRight(abs, string(os.PathSeparator)),
		sync: defaultFileSync,
	}
	for _, opt := range opts {
		opt(fs)
	}
	return fs, nil
}

// relPath validates path and returns it relative to the storage root ("." for
// the root itself). A path that would leave the root is rejected.
func (fs *FileStorage) relPath(path string) (string, error) {
	fullPath := filepath.Clean(filepath.Join(fs.root, path))
	rootPrefix := fs.root + string(os.PathSeparator)

	if fullPath != fs.root && !strings.HasPrefix(fullPath, rootPrefix) {
		return "", fmt.Errorf("invalid path: potential directory traversal")
	}

	rel, err := filepath.Rel(fs.root, fullPath)
	if err != nil {
		return "", fmt.Errorf("invalid path: %w", err)
	}
	return rel, nil
}

// rootDir returns the directory the storage lives in.
func (fs *FileStorage) rootDir() string {
	if fs.root == "" {
		return string(os.PathSeparator)
	}
	return fs.root
}

// openRoot opens the storage directory as an os.Root. Every file operation
// goes through it, so the operating system itself refuses to resolve a name to
// anything outside the directory. This also covers symbolic links inside the
// storage that point out of it, which checking the path as a string cannot
// catch.
//
// The directory is opened by path for each operation and not held open, so the
// storage keeps working if the directory is removed and created again. With
// create set, a missing directory is created first.
func (fs *FileStorage) openRoot(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(fs.rootDir(), 0o750); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(fs.rootDir())
}

func (fs *FileStorage) Read(ctx context.Context, path string) ([]byte, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	name, err := fs.relPath(path)
	if err != nil {
		return nil, err
	}

	root, err := fs.openRoot(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	return root.ReadFile(name)
}

func (fs *FileStorage) Write(ctx context.Context, path string, data []byte) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	name, err := fs.relPath(path)
	if err != nil {
		return err
	}

	root, err := fs.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()

	if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return err
	}
	return atomicWriteFile(root, name, data, 0o600, fs.sync)
}

// Append adds data to the end of the file at path, creating it if needed. The
// data is written with a single write to a file opened with O_APPEND, so
// concurrent appenders (including other processes) do not overwrite each other.
//
// With syncing enabled (see WithSync) the data is synced to stable storage
// before Append returns, so a reported append survives a crash or power loss.
// When the file is newly created its directory entry is synced too, on
// platforms that support it (see syncDir).
func (fs *FileStorage) Append(ctx context.Context, path string, data []byte) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	name, err := fs.relPath(path)
	if err != nil {
		return err
	}

	root, err := fs.openRoot(true)
	if err != nil {
		return err
	}
	defer root.Close()

	dir := filepath.Dir(name)
	if err := root.MkdirAll(dir, 0o750); err != nil {
		return err
	}

	_, statErr := root.Stat(name)
	created := os.IsNotExist(statErr)

	f, err := root.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	_, writeErr := f.Write(data)
	if writeErr == nil && fs.sync {
		writeErr = fsync(f)
	}
	if closeErr := f.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil || !created || !fs.sync {
		return writeErr
	}

	return syncDir(root, dir)
}

// atomicWriteFile writes data to a temp file in the same directory and renames
// it to name. On POSIX systems a rename is atomic within the same filesystem,
// so readers never see a partially-written file. All names are relative to
// root. If name is a symbolic link, the link itself is replaced; nothing is
// written through it.
//
// With durable set, the temp file is synced before the rename, so the name
// never points at data that is not on stable storage, and the directory is
// synced afterwards (on platforms that support it, see syncDir) so the rename
// itself survives a crash or power loss.
func atomicWriteFile(root *os.Root, name string, data []byte, perm os.FileMode, durable bool) error {
	dir := filepath.Dir(name)

	tmp, tmpName, err := createTempFile(root, dir, perm)
	if err != nil {
		return err
	}

	_, writeErr := tmp.Write(data)
	if writeErr == nil && durable {
		writeErr = fsync(tmp)
	}
	if closeErr := tmp.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return errors.Join(writeErr, root.Remove(tmpName))
	}

	if err := root.Rename(tmpName, name); err != nil {
		return errors.Join(err, root.Remove(tmpName))
	}

	if !durable {
		return nil
	}
	return syncDir(root, dir)
}

// createTempFile creates a new, uniquely named file in dir (relative to root)
// with the given permissions and returns it with its name.
func createTempFile(root *os.Root, dir string, perm os.FileMode) (*os.File, string, error) {
	const attempts = 16

	var lastErr error
	for i := 0; i < attempts; i++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, "", err
		}
		name := filepath.Join(dir, ".viracochan-"+hex.EncodeToString(suffix[:])+".tmp")

		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			return f, name, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func (fs *FileStorage) List(ctx context.Context, prefix string) ([]string, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	name, err := fs.relPath(prefix)
	if err != nil {
		return nil, err
	}

	// A storage directory or prefix that does not exist is not an error —
	// return an empty list. Callers that need to distinguish "never created"
	// from "empty" should check separately.
	root, err := fs.openRoot(false)
	if os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer root.Close()

	if _, err := root.Stat(name); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}

	var paths []string

	// Paths inside an io/fs.FS are slash-separated and relative to the root,
	// which is the form List returns once converted back to OS separators.
	err = iofs.WalkDir(root.FS(), filepath.ToSlash(name), func(path string, entry iofs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !entry.IsDir() {
			paths = append(paths, filepath.FromSlash(path))
		}
		return nil
	})

	return paths, err
}

func (fs *FileStorage) Delete(ctx context.Context, path string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	name, err := fs.relPath(path)
	if err != nil {
		return err
	}

	root, err := fs.openRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()

	return root.Remove(name)
}

func (fs *FileStorage) Exists(ctx context.Context, path string) (bool, error) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	name, err := fs.relPath(path)
	if err != nil {
		return false, err
	}

	root, err := fs.openRoot(false)
	if os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer root.Close()

	_, err = root.Stat(name)
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// MemoryStorage implements Storage in memory
type MemoryStorage struct {
	data map[string][]byte
	mu   sync.RWMutex
}

// NewMemoryStorage creates new in-memory storage
func NewMemoryStorage() *MemoryStorage {
	return &MemoryStorage{
		data: make(map[string][]byte),
	}
}

func (ms *MemoryStorage) Read(ctx context.Context, path string) ([]byte, error) {
	ms.mu.RLock()
	defer ms.mu.RUnlock()

	data, ok := ms.data[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (ms *MemoryStorage) Write(ctx context.Context, path string, data []byte) error {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	ms.data[path] = append([]byte(nil), data...)
	return nil
}

// Append adds data to the end of the entry at path, creating it if needed.
func (ms *MemoryStorage) Append(ctx context.Context, path string, data []byte) error {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	// Build a fresh slice: Read hands out copies, but never alias the caller's data.
	existing := ms.data[path]
	combined := make([]byte, 0, len(existing)+len(data))
	combined = append(combined, existing...)
	combined = append(combined, data...)
	ms.data[path] = combined
	return nil
}

func (ms *MemoryStorage) List(ctx context.Context, prefix string) ([]string, error) {
	ms.mu.RLock()
	defer ms.mu.RUnlock()

	var paths []string
	for path := range ms.data {
		if underPrefix(path, prefix) {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// underPrefix reports whether path is prefix itself or lies beneath it as a
// directory, matching FileStorage semantics: "configs/app" covers
// "configs/app/v1.json" but not "configs/app2/v1.json".
func underPrefix(path, prefix string) bool {
	isSep := func(r rune) bool { return r == '/' || r == os.PathSeparator }

	prefix = strings.TrimRightFunc(prefix, isSep)
	if prefix == "" {
		return true
	}
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	if len(path) == len(prefix) {
		return true
	}
	return isSep(rune(path[len(prefix)]))
}

func (ms *MemoryStorage) Delete(ctx context.Context, path string) error {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	delete(ms.data, path)
	return nil
}

func (ms *MemoryStorage) Exists(ctx context.Context, path string) (bool, error) {
	ms.mu.RLock()
	defer ms.mu.RUnlock()

	_, ok := ms.data[path]
	return ok, nil
}

// ConfigStorage wraps Storage with Config-specific operations
type ConfigStorage struct {
	storage Storage
	prefix  string
}

// NewConfigStorage creates storage wrapper for configs
func NewConfigStorage(storage Storage, prefix string) *ConfigStorage {
	return &ConfigStorage{
		storage: storage,
		prefix:  prefix,
	}
}

func (cs *ConfigStorage) makeKey(id string, version uint64) string {
	return filepath.Join(cs.prefix, id, fmt.Sprintf("v%d.json", version))
}

func (cs *ConfigStorage) Save(ctx context.Context, id string, cfg *Config) error {
	key := cs.makeKey(id, cfg.Meta.Version)
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return cs.storage.Write(ctx, key, data)
}

func (cs *ConfigStorage) Load(ctx context.Context, id string, version uint64) (*Config, error) {
	key := cs.makeKey(id, version)
	data, err := cs.storage.Read(ctx, key)
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	// A valid (even validly signed) config must not stand in for another
	// version: the file name alone is not trusted.
	if cfg.Meta.Version != version {
		return nil, fmt.Errorf("invalid config: stored as version %d but is version %d", version, cfg.Meta.Version)
	}

	// Only validate if checksum is present
	if cfg.Meta.CS != "" {
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("invalid config: %w", err)
		}
	}

	return &cfg, nil
}

func (cs *ConfigStorage) ListVersions(ctx context.Context, id string) ([]uint64, error) {
	prefix := filepath.Join(cs.prefix, id)
	paths, err := cs.storage.List(ctx, prefix)
	if err != nil {
		return nil, err
	}

	var versions []uint64
	for _, path := range paths {
		base := filepath.Base(path)
		if strings.HasPrefix(base, "v") && strings.HasSuffix(base, ".json") {
			var v uint64
			if _, err := fmt.Sscanf(base, "v%d.json", &v); err == nil {
				versions = append(versions, v)
			}
		}
	}
	return versions, nil
}

func (cs *ConfigStorage) LoadLatest(ctx context.Context, id string) (*Config, error) {
	versions, err := cs.ListVersions(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, os.ErrNotExist
	}

	maxVersion := versions[0]
	for _, v := range versions[1:] {
		if v > maxVersion {
			maxVersion = v
		}
	}

	return cs.Load(ctx, id, maxVersion)
}

// StorageWriter wraps Storage as io.Writer for specific path
type StorageWriter struct {
	storage Storage
	path    string
	ctx     context.Context
	buffer  []byte
}

func (sw *StorageWriter) Write(p []byte) (int, error) {
	sw.buffer = append(sw.buffer, p...)
	return len(p), nil
}

func (sw *StorageWriter) Close() error {
	return sw.storage.Write(sw.ctx, sw.path, sw.buffer)
}

// StorageReader wraps Storage as io.Reader for specific path
type StorageReader struct {
	data   []byte
	offset int
}

func (sr *StorageReader) Read(p []byte) (int, error) {
	if sr.offset >= len(sr.data) {
		return 0, io.EOF
	}

	n := copy(p, sr.data[sr.offset:])
	sr.offset += n
	return n, nil
}

func (sr *StorageReader) Close() error {
	return nil
}
