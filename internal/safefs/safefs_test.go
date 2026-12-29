package safefs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fmind/uai/internal/safefs"
)

func TestWriteFileAtomicAndSymlinkGuards(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	if err := safefs.WriteFileAtomic(root, "sub/file.txt", []byte("v1"), 0o644, false, "exists"); err != nil {
		t.Fatalf("initial write failed: %v", err)
	}
	if err := safefs.WriteFileAtomic(root, "sub/file.txt", []byte("v2"), 0o644, false, "exists"); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("expected conflict on overwrite=false, got %v", err)
	}
	if err := safefs.WriteFileAtomic(root, "sub/file.txt", []byte("v2"), 0o644, true, "exists"); err != nil {
		t.Fatalf("atomic overwrite failed: %v", err)
	}
	got, err := safefs.ReadBoundedRootFile(dir, "sub/file.txt", 64)
	if err != nil || string(got) != "v2" {
		t.Fatalf("ReadBoundedRootFile = %q, %v", got, err)
	}
	if _, err := safefs.ReadBoundedRootFile(dir, "sub/file.txt", 1); err == nil {
		t.Fatal("expected maxBytes overflow error")
	}

	// Reject traversal segments and intra-root symlinks.
	if err := os.Symlink("sub", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../escape.txt", "linkdir/pwn.txt", "linkdir/../sub/file.txt", "."} {
		if err := safefs.WriteFileAtomic(root, bad, []byte("x"), 0o644, true, "exists"); err == nil {
			t.Fatalf("expected path %q to be rejected", bad)
		}
	}
	if _, err := safefs.ReadBoundedRootFile(dir, "linkdir/file.txt", 64); err == nil {
		t.Fatal("expected symlink read to be rejected")
	}
}
