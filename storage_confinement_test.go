package viracochan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// symlinkOrSkip creates a symlink, skipping the test where that is not
// permitted (for example on Windows without the required privilege).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
}

// A symlink inside the storage root that points outside it must not let any
// operation reach the outside. Checking the path as a string is not enough.
func TestFileStorageDoesNotFollowSymlinksOutOfRoot(t *testing.T) {
	ctx := context.Background()

	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside data"), 0o600); err != nil {
		t.Fatalf("setup: %v", err)
	}

	root := t.TempDir()
	storage, err := NewFileStorage(root)
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	symlinkOrSkip(t, outside, filepath.Join(root, "link"))
	symlinkOrSkip(t, secret, filepath.Join(root, "filelink"))

	if data, err := storage.Read(ctx, "link/secret.txt"); err == nil {
		t.Errorf("Read through a directory symlink escaped the root: %q", data)
	}
	if data, err := storage.Read(ctx, "filelink"); err == nil {
		t.Errorf("Read through a file symlink escaped the root: %q", data)
	}

	if err := storage.Write(ctx, "link/written.txt", []byte("x")); err == nil {
		t.Error("Write through a symlink must fail")
	}
	if err := storage.Write(ctx, "filelink", []byte("overwritten")); err != nil {
		// Replacing the link itself is fine; it must not write through it.
		t.Logf("Write over file symlink: %v", err)
	}
	if err := storage.Append(ctx, "link/appended.txt", []byte("x")); err == nil {
		t.Error("Append through a directory symlink must fail")
	}
	if err := storage.Append(ctx, "filelink2", nil); err != nil {
		t.Fatalf("Append to a plain new file failed: %v", err)
	}
	symlinkOrSkip(t, secret, filepath.Join(root, "appendlink"))
	if err := storage.Append(ctx, "appendlink", []byte("appended")); err == nil {
		t.Error("Append through a file symlink must fail")
	}

	if err := storage.Delete(ctx, "link/secret.txt"); err == nil {
		t.Error("Delete through a symlink must fail")
	}
	if exists, _ := storage.Exists(ctx, "link/secret.txt"); exists {
		t.Error("Exists through a symlink must not report an outside file")
	}
	listed, _ := storage.List(ctx, "link")
	for _, p := range listed {
		if strings.Contains(p, "secret") {
			t.Errorf("List through a symlink exposed an outside file: %v", listed)
		}
	}

	// Nothing outside the root was created or changed.
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("outside directory was modified: %v", entries)
	}
	data, err := os.ReadFile(secret)
	if err != nil || string(data) != "outside data" {
		t.Errorf("outside file was modified: %q %v", data, err)
	}
}

// Symlinks that stay inside the root keep working.
func TestFileStorageFollowsSymlinksInsideRoot(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	storage, err := NewFileStorage(root)
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	if err := storage.Write(ctx, "real/a.txt", []byte("a")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	symlinkOrSkip(t, "real", filepath.Join(root, "alias"))

	data, err := storage.Read(ctx, "alias/a.txt")
	if err != nil || string(data) != "a" {
		t.Fatalf("Read through an inside symlink failed: %q %v", data, err)
	}
	if err := storage.Write(ctx, "alias/b.txt", []byte("b")); err != nil {
		t.Fatalf("Write through an inside symlink failed: %v", err)
	}
	if data, err := storage.Read(ctx, "real/b.txt"); err != nil || string(data) != "b" {
		t.Fatalf("file written through the symlink not found: %q %v", data, err)
	}
}

// The storage addresses its root by path: if the directory is removed and
// created again, the storage keeps working on the new one.
func TestFileStorageSurvivesRootRecreation(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "store")
	storage, err := NewFileStorage(root)
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	if err := storage.Write(ctx, "a/one.txt", []byte("1")); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	if err := os.RemoveAll(root); err != nil {
		t.Fatalf("RemoveAll failed: %v", err)
	}

	if _, err := storage.Read(ctx, "a/one.txt"); !os.IsNotExist(err) {
		t.Errorf("Read after root removal: want not-exist, got %v", err)
	}
	if exists, err := storage.Exists(ctx, "a/one.txt"); exists || err != nil {
		t.Errorf("Exists after root removal: got %v, %v", exists, err)
	}
	if listed, err := storage.List(ctx, ""); len(listed) != 0 || err != nil {
		t.Errorf("List after root removal: got %v, %v", listed, err)
	}
	if err := storage.Write(ctx, "b/two.txt", []byte("2")); err != nil {
		t.Fatalf("Write after root removal must recreate the root: %v", err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatalf("RemoveAll failed: %v", err)
	}
	if err := storage.Append(ctx, "journal.jsonl", []byte("x\n")); err != nil {
		t.Fatalf("Append after root removal must recreate the root: %v", err)
	}
	listed, err := storage.List(ctx, "")
	if err != nil || len(listed) != 1 || listed[0] != "journal.jsonl" {
		t.Fatalf("unexpected listing after recreation: %v %v", listed, err)
	}
}

// List returns paths relative to the root, for a directory, a single file and
// the root itself.
func TestFileStorageListShapes(t *testing.T) {
	ctx := context.Background()
	storage, err := NewFileStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStorage failed: %v", err)
	}
	for _, p := range []string{"configs/app/v1.json", "configs/app/v2.json", "configs/app2/v1.json", "journal.jsonl"} {
		if err := storage.Write(ctx, p, []byte("x")); err != nil {
			t.Fatalf("Write failed: %v", err)
		}
	}

	check := func(prefix string, want ...string) {
		t.Helper()
		got, err := storage.List(ctx, prefix)
		if err != nil {
			t.Fatalf("List(%q) failed: %v", prefix, err)
		}
		for i := range want {
			want[i] = filepath.FromSlash(want[i])
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("List(%q) = %v, want %v", prefix, got, want)
		}
	}
	check("configs/app", "configs/app/v1.json", "configs/app/v2.json")
	check("configs/app/", "configs/app/v1.json", "configs/app/v2.json")
	check("configs/app/v2.json", "configs/app/v2.json")
	check("", "configs/app/v1.json", "configs/app/v2.json", "configs/app2/v1.json", "journal.jsonl")
	check(".", "configs/app/v1.json", "configs/app/v2.json", "configs/app2/v1.json", "journal.jsonl")
	check("missing")
}
