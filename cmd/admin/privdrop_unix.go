//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"sync/atomic"
	"syscall"
)

const serviceUserName = "hermex"

var invokedAsRoot atomic.Bool

type privDropOps struct {
	geteuid      func() int
	lookupUser   func(name string) (*user.User, error)
	groupIDs     func(u *user.User) ([]string, error)
	setgroups    func(gids []int) error
	setgid       func(gid int) error
	setuid       func(uid int) error
	isUnknownErr func(err error) bool
}

func defaultPrivDropOps() privDropOps {
	return privDropOps{
		geteuid:    os.Geteuid,
		lookupUser: user.Lookup,
		groupIDs:   func(u *user.User) ([]string, error) { return u.GroupIds() },
		setgroups:  syscall.Setgroups,
		setgid:     syscall.Setgid,
		setuid:     syscall.Setuid,
		isUnknownErr: func(err error) bool {
			var unknown user.UnknownUserError
			return errors.As(err, &unknown)
		},
	}
}

// dropPrivilegesIfRoot drops UID, GID, and supplementary groups to the hermex
// service user when invoked as root and the service user exists on this host.
func dropPrivilegesIfRoot() error {
	dropped, err := dropPrivilegesWithOps(defaultPrivDropOps())
	if err != nil {
		return err
	}
	if dropped {
		invokedAsRoot.Store(true)
	}
	return nil
}

func wasInvokedAsRoot() bool {
	return invokedAsRoot.Load()
}

func dropPrivilegesWithOps(ops privDropOps) (bool, error) {
	if ops.geteuid() != 0 {
		return false, nil
	}
	u, err := ops.lookupUser(serviceUserName)
	if err != nil {
		if ops.isUnknownErr != nil && ops.isUnknownErr(err) {
			return false, nil
		}
		return false, fmt.Errorf("lookup service user %q: %w", serviceUserName, err)
	}
	uid, gid, gids, err := parseServiceUserIDs(u, ops.groupIDs)
	if err != nil {
		return false, err
	}
	if err := applyServiceUserIDs(ops, uid, gid, gids); err != nil {
		return false, err
	}
	return true, nil
}

func parseServiceUserIDs(u *user.User, groupIDsFn func(*user.User) ([]string, error)) (int, int, []int, error) {
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("parse uid %q for %s: %w", u.Uid, serviceUserName, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("parse gid %q for %s: %w", u.Gid, serviceUserName, err)
	}
	gids := []int{gid}
	if groupIDsFn == nil {
		return uid, gid, gids, nil
	}
	rawGroups, gErr := groupIDsFn(u)
	if gErr != nil {
		return 0, 0, nil, fmt.Errorf("read groups for %s: %w", serviceUserName, gErr)
	}
	for idx := range rawGroups {
		parsed, pErr := strconv.Atoi(rawGroups[idx])
		if pErr != nil {
			return 0, 0, nil, fmt.Errorf("parse group id %q for %s: %w", rawGroups[idx], serviceUserName, pErr)
		}
		if !slices.Contains(gids, parsed) {
			gids = append(gids, parsed)
		}
	}
	return uid, gid, gids, nil
}

func applyServiceUserIDs(ops privDropOps, uid, gid int, gids []int) error {
	if err := ops.setgroups(gids); err != nil {
		return fmt.Errorf("setgroups(%v) for %s: %w", gids, serviceUserName, err)
	}
	if err := ops.setgid(gid); err != nil {
		return fmt.Errorf("setgid(%d) for %s: %w", gid, serviceUserName, err)
	}
	if err := ops.setuid(uid); err != nil {
		return fmt.Errorf("setuid(%d) for %s: %w", uid, serviceUserName, err)
	}
	return nil
}
