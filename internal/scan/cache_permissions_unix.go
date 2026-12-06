//go:build unix

package scan

import (
	"errors"
	"os"
	"syscall"
)

func checkCachePermissions(info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
		return errors.New("repeat cache must be owned by the current user with no group or other permissions (0700 directory, 0600 files)")
	}
	return nil
}
