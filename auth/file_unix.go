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
