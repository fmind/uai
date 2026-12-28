//go:build !unix

package secrets

import (
	"os"

	"github.com/fmind/uai"
)

func openNoFollow(root *os.Root, name string) (*os.File, error) {
	info, err := root.Lstat(name)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, uai.AuthError("secret file must not be a symlink", "store secret as a regular file")
	}
	return root.Open(name)
}

func checkSecretFileOwnershipAndPerm(_ os.FileInfo) error {
	// Non-Unix filesystems (e.g. Windows NTFS) report synthetic 0666/0444 bits
	// rather than POSIX owner/group/other modes; ACLs govern access there.
	return nil
}
