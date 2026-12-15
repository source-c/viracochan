package viracochan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testEntry(id string, version uint64) *JournalEntry {
	return &JournalEntry{
		ID:        id,
		Version:   version,
		CS:        fmt.Sprintf("cs-%s-%d", id, version),
		Time:      time.Date(2026, 1, 1, 0, 0, int(version), 0, time.UTC),
		Operation: "update",
	}
}

// countingStorage records how the journal file is accessed.
type countingStorage struct {
	*MemoryStorage
	reads, writes, appends atomic.Int64
}

func (c *countingStorage) Read(ctx context.Context, path string) ([]byte, error) {
	c.reads.Add(1)
	return c.MemoryStorage.Read(ctx, path)
}

func (c *countingStorage) Write(ctx context.Context, path string, data []byte) error {
	c.writes.Add(1)
	return c.MemoryStorage.Write(ctx, path, data)
}

func (c *countingStorage) Append(ctx context.Context, path string, data []byte) error {
	c.appends.Add(1)
	return c.MemoryStorage.Append(ctx, path, data)
}

// Appending must not read and rewrite the whole journal each time.
func TestJournalAppendDoesNotRewriteJournal(t *testing.T) {
	ctx := context.Background()
	storage := &countingStorage{MemoryStorage: NewMemoryStorage()}
	journal := NewJournal(storage, "journal.jsonl")

	const n = 50
	for i := 1; i <= n; i++ {
		if err := journal.Append(ctx, testEntry("a", uint64(i))); err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}

	if got := storage.writes.Load(); got != 0 {
		t.Errorf("journal was rewritten %d times, want 0", got)
	}
	if got := storage.reads.Load(); got > 1 {
		t.Errorf("journal was read %d times while appending, want at most 1", got)
	}
	if got := storage.appends.Load(); got != n {
		t.Errorf("storage.Append called %d times, want %d", got, n)
	}

	entries, err := journal.ReadAll(ctx)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(entries) != n || entries[0].Version != 1 || entries[n-1].Version != n {
		t.Fatalf("expected %d ordered entries, got %d", n, len(entries))
	}
}

func testStorageAppend(t *testing.T, storage Storage) {
	t.Helper()
	ctx := context.Background()
	appender, ok := storage.(Appender)
	if !ok {
		t.Fatalf("%T must implement Appender", storage)
	}

	if err := appender.Append(ctx, "dir/log.txt", []byte("one\n")); err != nil {
		t.Fatalf("Append to new file failed: %v", err)
	}
	if err := appender.Append(ctx, "dir/log.txt", []byte("two\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	data, err := storage.Read(ctx, "dir/log.txt")
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if string(data) != "one\ntwo\n" {
		t.Fatalf("unexpected content %q", data)
	}
}

func TestMemoryStorageAppend(t *testing.T) {
	testStorageAppend(t, NewMemoryStorage())
}

func TestFileStorageAppend(t *testing.T) {
	storage, err := NewFileStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	testStorageAppend(t, storage)

	if err := storage.Append(context.Background(), "../escape.txt", []byte("x")); err == nil {
		t.Fatal("Append must reject paths outside the storage root")
	}
}

// A Storage that cannot append still works through read-modify-write.
func TestJournalAppendFallsBackWithoutAppender(t *testing.T) {
	ctx := context.Background()
	storage := struct{ Storage }{NewMemoryStorage()}
	if _, ok := Storage(storage).(Appender); ok {
		t.Fatal("test storage must not implement Appender")
	}

	journal := NewJournal(storage, "journal.jsonl")
	for i := 1; i <= 3; i++ {
		if err := journal.Append(ctx, testEntry("a", uint64(i))); err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}
	entries, err := journal.ReadAll(ctx)
	if err != nil || len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d (err %v)", len(entries), err)
	}
}

// A crash in the middle of an append leaves an unterminated fragment at the
// end. It was never a complete entry: readers skip it and the next append
// removes it instead of gluing a new entry onto it.
func TestJournalRecoversFromTornFinalEntry(t *testing.T) {
	ctx := context.Background()

	for name, storage := range map[string]Storage{"memory": NewMemoryStorage(), "file": mustFileStorage(t)} {
		journal := NewJournal(storage, "journal.jsonl")
		if err := journal.Append(ctx, testEntry("a", 1)); err != nil {
			t.Fatalf("%s: Append failed: %v", name, err)
		}
		if err := storage.(Appender).Append(ctx, "journal.jsonl", []byte(`{"id":"a","v":2,"cs":"cs-a`)); err != nil {
			t.Fatalf("%s: simulate torn write: %v", name, err)
		}

		// A fresh instance, as after a restart.
		journal = NewJournal(storage, "journal.jsonl")
		entries, err := journal.ReadAll(ctx)
		if err != nil {
			t.Fatalf("%s: ReadAll must tolerate a torn final entry: %v", name, err)
		}
		if len(entries) != 1 {
			t.Fatalf("%s: expected 1 complete entry, got %d", name, len(entries))
		}

		if err := journal.Append(ctx, testEntry("a", 2)); err != nil {
			t.Fatalf("%s: Append after torn write failed: %v", name, err)
		}
		entries, err = journal.ReadAll(ctx)
		if err != nil {
			t.Fatalf("%s: ReadAll failed: %v", name, err)
		}
		if len(entries) != 2 || entries[1].CS != "cs-a-2" {
			t.Fatalf("%s: expected 2 entries ending in the new one, got %d", name, len(entries))
		}
		data, _ := storage.Read(ctx, "journal.jsonl")
		if strings.Contains(string(data), `"cs":"cs-a{`) || strings.Count(string(data), "\n") != 2 {
			t.Fatalf("%s: torn fragment was not removed: %q", name, data)
		}
	}
}

func mustFileStorage(t *testing.T, opts ...FileStorageOption) *FileStorage {
	t.Helper()
	storage, err := NewFileStorage(t.TempDir(), opts...)
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	return storage
}

// A complete final entry that merely lacks its newline (e.g. a hand-edited
// journal) is kept.
func TestJournalAppendKeepsUnterminatedValidEntry(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()

	seed := NewJournal(storage, "journal.jsonl")
	if err := seed.Append(ctx, testEntry("a", 1)); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	data, _ := storage.Read(ctx, "journal.jsonl")
	if err := storage.Write(ctx, "journal.jsonl", []byte(strings.TrimSuffix(string(data), "\n"))); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	journal := NewJournal(storage, "journal.jsonl")
	if err := journal.Append(ctx, testEntry("a", 2)); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	entries, err := journal.ReadAll(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d (err %v)", len(entries), err)
	}
}

// Corruption anywhere but an unterminated tail is still an error.
func TestJournalReadAllRejectsCorruptCompleteLine(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	journal := NewJournal(storage, "journal.jsonl")

	if err := journal.Append(ctx, testEntry("a", 1)); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if err := storage.Append(ctx, "journal.jsonl", []byte("{not json}\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if _, err := journal.ReadAll(ctx); err == nil {
		t.Fatal("a corrupt newline-terminated entry must be reported")
	}
}

// Entries are not limited to bufio.Scanner's 64 KiB default token size.
func TestJournalHandlesLargeEntries(t *testing.T) {
	ctx := context.Background()
	manager, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	big := map[string]string{"blob": strings.Repeat("x", 200_000)}
	if _, err := manager.Create(ctx, "big", big); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := manager.Update(ctx, "big", big); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if err := manager.ValidateChain(ctx, "big"); err != nil {
		t.Fatalf("ValidateChain failed on large entries: %v", err)
	}
	if err := manager.Compact(ctx); err != nil {
		t.Fatalf("Compact failed on large entries: %v", err)
	}
	ids, err := manager.List(ctx)
	if err != nil || len(ids) != 1 {
		t.Fatalf("List failed: %v %v", ids, err)
	}
}

// Two journal instances on the same files (two managers, or two processes)
// must not lose each other's entries.
func TestJournalConcurrentInstancesDoNotLoseEntries(t *testing.T) {
	ctx := context.Background()
	storage := mustFileStorage(t)

	const writers, perWriter = 4, 40
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			journal := NewJournal(storage, "journal.jsonl")
			for i := 1; i <= perWriter; i++ {
				if err := journal.Append(ctx, testEntry(fmt.Sprintf("w%d", w), uint64(i))); err != nil {
					t.Errorf("Append failed: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	entries, err := NewJournal(storage, "journal.jsonl").ReadAll(ctx)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(entries) != writers*perWriter {
		t.Fatalf("lost entries: got %d, want %d", len(entries), writers*perWriter)
	}
}

func TestFileStorageAppendUsesPrivatePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	root := t.TempDir()
	storage, err := NewFileStorage(root)
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	if err := storage.Append(context.Background(), "journal.jsonl", []byte("x\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, "journal.jsonl"))
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("journal permissions = %o, want 600", perm)
	}
}

func TestJournalReaderStreamsEntries(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	journal := NewJournal(storage, "journal.jsonl")

	big := testEntry("a", 2)
	big.Operation = strings.Repeat("x", 100_000)
	for _, entry := range []*JournalEntry{testEntry("a", 1), big} {
		if err := journal.Append(ctx, entry); err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}
	// An entry still being written.
	if err := storage.Append(ctx, "journal.jsonl", []byte(`{"id":"a","v":3`)); err != nil {
		t.Fatalf("Append failed: %v", err)
	}

	reader := NewJournalReader(storage, "journal.jsonl")
	for want := uint64(1); want <= 2; want++ {
		entry, err := reader.Next(ctx)
		if err != nil {
			t.Fatalf("Next failed: %v", err)
		}
		if entry.Version != want {
			t.Fatalf("got version %d, want %d", entry.Version, want)
		}
	}
	if _, err := reader.Next(ctx); err != io.EOF {
		t.Fatalf("incomplete entry must read as EOF, got %v", err)
	}

	// Once the entry is completed, the same reader picks it up.
	if err := storage.Append(ctx, "journal.jsonl", []byte(`,"cs":"c","t":"2026-01-01T00:00:03Z","op":"update"}`+"\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	entry, err := reader.Next(ctx)
	if err != nil || entry.Version != 3 {
		t.Fatalf("completed entry not returned: %v %v", entry, err)
	}

	reader.Reset()
	if entry, err := reader.Next(ctx); err != nil || entry.Version != 1 {
		t.Fatalf("Reset must restart from the first entry: %v %v", entry, err)
	}
}

// Appends must reach stable storage before they are reported as done, and a
// failed sync must not be reported as success.
func TestFileStorageAppendSyncs(t *testing.T) {
	ctx := context.Background()
	storage := mustFileStorage(t, WithSync(true))

	original := fsync
	t.Cleanup(func() { fsync = original })

	var synced []string
	fsync = func(f *os.File) error {
		synced = append(synced, filepath.Base(f.Name()))
		return original(f)
	}

	if err := storage.Append(ctx, "logs/journal.jsonl", []byte("one\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	// Creating the file also syncs its directory where the platform can
	// (see storage_syncdir_*.go), or the new name could be lost.
	want := []string{"journal.jsonl"}
	if directorySyncSupported {
		want = append(want, "logs")
	}
	if !slices.Equal(synced, want) {
		t.Fatalf("creating append synced %v, want %v", synced, want)
	}

	synced = nil
	if err := storage.Append(ctx, "logs/journal.jsonl", []byte("two\n")); err != nil {
		t.Fatalf("Append failed: %v", err)
	}
	if len(synced) != 1 || synced[0] != "journal.jsonl" {
		t.Fatalf("append to an existing file must sync just the file, synced %v", synced)
	}

	syncErr := errors.New("disk on fire")
	fsync = func(*os.File) error { return syncErr }
	if err := storage.Append(ctx, "logs/journal.jsonl", []byte("three\n")); !errors.Is(err, syncErr) {
		t.Fatalf("a failed sync must fail the append, got %v", err)
	}
}

// Whole-file writes (config versions, journal rewrites) must be synced before
// the rename that publishes them, and the rename itself made durable.
func TestFileStorageWriteSyncs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	storage, err := NewFileStorage(root, WithSync(true))
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}

	original := fsync
	t.Cleanup(func() { fsync = original })

	var synced []string
	fsync = func(f *os.File) error {
		synced = append(synced, filepath.Base(f.Name()))
		return original(f)
	}

	if err := storage.Write(ctx, "configs/app/v1.json", []byte("one")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	wantCount := 1
	if directorySyncSupported {
		wantCount = 2
	}
	if len(synced) != wantCount || !strings.HasPrefix(synced[0], ".viracochan-") {
		t.Fatalf("write must sync the temp file before renaming it, synced %v", synced)
	}
	if directorySyncSupported && synced[1] != "app" {
		t.Fatalf("write must sync the directory after the rename, synced %v", synced)
	}

	// A failed sync must fail the write, keep the previous content, and leave
	// no temp file behind.
	syncErr := errors.New("disk on fire")
	fsync = func(*os.File) error { return syncErr }
	if err := storage.Write(ctx, "configs/app/v1.json", []byte("two")); !errors.Is(err, syncErr) {
		t.Fatalf("a failed sync must fail the write, got %v", err)
	}
	fsync = original

	data, err := storage.Read(ctx, "configs/app/v1.json")
	if err != nil || string(data) != "one" {
		t.Fatalf("unsynced data must not replace the file: %q %v", data, err)
	}
	files, err := os.ReadDir(filepath.Join(root, "configs", "app"))
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("temp file left behind: %v", files)
	}
}

// The manager's writes all go through the synced paths.
func TestManagerWritesAreSynced(t *testing.T) {
	ctx := context.Background()
	storage := mustFileStorage(t, WithSync(true))
	manager, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	original := fsync
	t.Cleanup(func() { fsync = original })

	syncedFiles := map[string]int{}
	fsync = func(f *os.File) error {
		name := filepath.Base(f.Name())
		if strings.HasPrefix(name, ".viracochan-") {
			name = "tempfile"
		}
		syncedFiles[name]++
		return original(f)
	}

	if _, err := manager.Create(ctx, "app", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if syncedFiles["tempfile"] != 1 || syncedFiles["journal.jsonl"] != 1 {
		t.Fatalf("Create must sync the config file and the journal entry, synced %v", syncedFiles)
	}

	clear(syncedFiles)
	if err := manager.Compact(ctx); err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	if syncedFiles["tempfile"] != 1 {
		t.Fatalf("journal rewrite must be synced, synced %v", syncedFiles)
	}
}

// Syncing is on by default only where it is cheap enough to be the default.
func TestFileStorageSyncDefaultFollowsPlatform(t *testing.T) {
	want := runtime.GOOS == "linux" || runtime.GOOS == "freebsd"
	if got := mustFileStorage(t).SyncEnabled(); got != want {
		t.Fatalf("default sync on %s = %v, want %v", runtime.GOOS, got, want)
	}
	if !mustFileStorage(t, WithSync(true)).SyncEnabled() {
		t.Fatal("WithSync(true) must enable syncing on every platform")
	}
	if mustFileStorage(t, WithSync(false)).SyncEnabled() {
		t.Fatal("WithSync(false) must disable syncing on every platform")
	}
}

// With syncing disabled nothing is flushed, and everything still works.
func TestFileStorageWithSyncDisabledNeverSyncs(t *testing.T) {
	ctx := context.Background()
	storage := mustFileStorage(t, WithSync(false))

	original := fsync
	t.Cleanup(func() { fsync = original })

	calls := 0
	fsync = func(f *os.File) error {
		calls++
		return errors.New("sync must not be called")
	}

	manager, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.Create(ctx, "app", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := manager.Update(ctx, "app", 2); err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if err := manager.Compact(ctx); err != nil {
		t.Fatalf("Compact failed: %v", err)
	}
	if err := manager.ValidateChain(ctx, "app"); err != nil {
		t.Fatalf("ValidateChain failed: %v", err)
	}
	if calls != 0 {
		t.Fatalf("sync was called %d times with syncing disabled", calls)
	}
}
