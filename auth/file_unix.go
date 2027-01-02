//go:build unix

package auth

import (
	"io/fs"
	"os"
	"syscall"

	"github.com/fmind/uai"
)

func openSessionNoFollow(root *os.Root, relName string) (*os.File, error) {
	return root.OpenFile(relName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func checkSessionFileOwnershipAndPerm(info fs.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return uai.AuthError("session file permissions are too open", "run chmod 0600 on the session file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return uai.AuthError("session file is not owned by the current user", "fix session file ownership")
		}
	}
	return nil
}

func lockSessionFile(root *os.Root, lockName string) (func(), error) {
	f, err := root.OpenFile(lockName, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, uai.IOError("open session lock file (symlinks are forbidden)", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, uai.IOError("stat session lock file", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, uai.AuthError("session lock path must be a regular file", "remove non-regular lock file in session directory")
	}
	if err := checkSessionFileOwnershipAndPerm(info); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, uai.IOError("acquire session file lock", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
