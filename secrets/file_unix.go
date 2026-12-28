//go:build unix

package secrets

import (
	"os"
	"syscall"

	"github.com/fmind/uai"
)

func openNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func checkSecretFileOwnershipAndPerm(info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return uai.AuthError("secret file permissions are too broad", "run chmod 0600 on the secret file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return uai.AuthError("secret file is not owned by the current user", "ensure secret file ownership matches current UID")
		}
	}
	return nil
}
