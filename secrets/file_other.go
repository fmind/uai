//go:build !unix

package secrets

import (
	"os"

	"github.com/fmind/uai"
)

func openNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}

func checkSecretFileOwnershipAndPerm(info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return uai.AuthError("secret file permissions are too broad", "restrict secret file permissions to owner-only")
	}
	return nil
}
