//go:build !unix

package scan

import (
	"errors"
	"os"
)

func checkCachePermissions(_ os.FileInfo) error {
	return errors.New("repeat cache requires Unix private-file permission checks")
}
