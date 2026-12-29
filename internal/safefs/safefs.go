// Package safefs provides shared os.Root-confined, symlink-safe atomic file
// writes and bounded reads used across UAI core, skill export, CLI manifests,
// and cmd/uai scaffolding/verification.
package safefs

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fmind/uai"
)

// RejectIntraRootSymlinks verifies that relPath is a clean relative path
// (no ".", "..", leading/trailing/empty segments) and that no existing path
// component inside root is a symlink.
func RejectIntraRootSymlinks(root *os.Root, relPath string) error {
	slash := filepath.ToSlash(relPath)
	if !fs.ValidPath(slash) || slash == "." {
		return uai.UsageError("destination path must be a clean relative path")
	}
	cur := ""
	for seg := range strings.SplitSeq(slash, "/") {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return uai.IOError("inspect destination path", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return uai.UsageError("destination path traverses or targets a symlink")
		}
	}
	return nil
}

// WriteFileAtomic writes data into relPath inside root with mode permissions.
// It rejects traversal and intra-root symlinks, uses O_CREATE|O_EXCL when
// overwrite is false (returning conflictMsg on collision), and uses atomic
// temp-file Write -> Sync -> Close -> Rename when overwrite is true.
func WriteFileAtomic(root *os.Root, relPath string, data []byte, mode os.FileMode, overwrite bool, conflictMsg string) error {
	if err := RejectIntraRootSymlinks(root, relPath); err != nil {
		return err
	}
	osRel := filepath.FromSlash(filepath.ToSlash(relPath))
	if parent := filepath.Dir(osRel); parent != "." && parent != "" {
		if err := root.MkdirAll(parent, 0o750); err != nil {
			return uai.IOError("create destination subdirectory", err)
		}
		if err := RejectIntraRootSymlinks(root, parent); err != nil {
			return err
		}
	}
	if !overwrite {
		f, err := root.OpenFile(osRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			if os.IsExist(err) {
				return uai.ConflictError(conflictMsg)
			}
			return uai.IOError("create file "+relPath, err)
		}
		if err := writeSyncClose(f, data); err != nil {
			_ = root.Remove(osRel)
			return uai.IOError("write file "+relPath, err)
		}
		return nil
	}

	parent := filepath.Dir(osRel)
	tmpName := ".uai-tmp-" + rand.Text()
	tmpRel := tmpName
	if parent != "." && parent != "" {
		tmpRel = filepath.Join(parent, tmpName)
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return uai.IOError("create temporary file", err)
	}
	if err := writeSyncClose(f, data); err != nil {
		_ = root.Remove(tmpRel)
		return uai.IOError("write file "+relPath, err)
	}
	if err := RejectIntraRootSymlinks(root, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, osRel); err != nil {
		_ = root.Remove(tmpRel)
		return uai.IOError("commit file "+relPath, err)
	}
	return nil
}

// ReadBoundedRootFile reads relPath inside dir via os.Root, rejecting symlinks,
// non-regular files, and files exceeding maxBytes.
func ReadBoundedRootFile(dir, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, uai.UsageError("maxBytes must be positive")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if err := RejectIntraRootSymlinks(root, relPath); err != nil {
		return nil, err
	}
	f, err := root.Open(filepath.FromSlash(filepath.ToSlash(relPath)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, uai.UsageError("file must be a regular file: " + relPath)
	}
	limited := &io.LimitedReader{R: f, N: maxBytes + 1}
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if limited.N == 0 {
		return nil, uai.UsageError("file exceeds maximum byte limit: " + relPath)
	}
	return raw, nil
}

func writeSyncClose(f *os.File, data []byte) error {
	_, wErr := f.Write(data)
	var sErr error
	if wErr == nil {
		sErr = f.Sync()
	}
	cErr := f.Close()
	return errors.Join(wErr, sErr, cErr)
}
