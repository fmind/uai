//go:build !unix

package auth

import (
	"io/fs"
	"os"

	"github.com/fmind/uai"
)

func openSessionNoFollow(root *os.Root, relName string) (*os.File, error) {
	info, err := root.Lstat(relName)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, uai.IOError("open session file (symlinks are forbidden)", nil)
	}
	return root.Open(relName)
}

func checkSessionFileOwnershipAndPerm(_ fs.FileInfo) error {
	return nil
}
