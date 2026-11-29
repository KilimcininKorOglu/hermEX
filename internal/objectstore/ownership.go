package objectstore

import (
	"os"
	"path/filepath"
	"syscall"
)

// FixStoreOwnership ensures a store directory and its files inherit the UID
// and GID of its parent directory or the store itself when touched by root,
// allowing unprivileged service daemons to access the mailbox.
func FixStoreOwnership(dir string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, ok := resolveDirOwner(dir)
	if !ok {
		return
	}
	applyDirOwnership(dir, uid, gid)
}

func resolveDirOwner(dir string) (int, int, bool) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	uid, gid := int(stat.Uid), int(stat.Gid)
	if uid != 0 || gid != 0 {
		return uid, gid, true
	}
	return resolveParentOwner(dir)
}

func resolveParentOwner(dir string) (int, int, bool) {
	parent := filepath.Dir(filepath.Clean(dir))
	pfi, err := os.Stat(parent)
	if err != nil {
		return 0, 0, false
	}
	pstat, ok := pfi.Sys().(*syscall.Stat_t)
	if !ok || (pstat.Uid == 0 && pstat.Gid == 0) {
		return 0, 0, false
	}
	return int(pstat.Uid), int(pstat.Gid), true
}

func applyDirOwnership(dir string, uid, gid int) {
	walkErr := filepath.Walk(dir, func(p string, info os.FileInfo, itemErr error) error {
		if itemErr != nil || info == nil {
			return nil
		}
		return os.Chown(p, uid, gid)
	})
	if walkErr != nil {
		return
	}
}
