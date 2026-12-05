//go:build unix

package main

import (
	"errors"
	"os/user"
	"slices"
	"testing"
)

func TestDropPrivilegesNonRootNoOp(t *testing.T) {
	called := false
	ops := privDropOps{
		geteuid: func() int { return 1000 },
		lookupUser: func(string) (*user.User, error) {
			called = true
			return nil, nil
		},
	}
	dropped, err := dropPrivilegesWithOps(ops)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dropped || called {
		t.Fatalf("expected non-root no-op (dropped=%v, called=%v)", dropped, called)
	}
}

func TestDropPrivilegesUnknownUserNoOp(t *testing.T) {
	ops := privDropOps{
		geteuid: func() int { return 0 },
		lookupUser: func(name string) (*user.User, error) {
			return nil, user.UnknownUserError(name)
		},
		isUnknownErr: func(err error) bool {
			var u user.UnknownUserError
			return errors.As(err, &u)
		},
	}
	dropped, err := dropPrivilegesWithOps(ops)
	if err != nil {
		t.Fatalf("unexpected error for unknown user: %v", err)
	}
	if dropped {
		t.Fatal("expected dropped=false when service user does not exist")
	}
}

func TestDropPrivilegesOrderAndGroups(t *testing.T) {
	var order []string
	var gotGroups []int
	var gotGID, gotUID int

	ops := privDropOps{
		geteuid: func() int { return 0 },
		lookupUser: func(name string) (*user.User, error) {
			if name != serviceUserName {
				t.Fatalf("lookupUser(%q) want %q", name, serviceUserName)
			}
			return &user.User{Uid: "984", Gid: "983", Username: name}, nil
		},
		groupIDs: func(*user.User) ([]string, error) {
			return []string{"983", "987"}, nil
		},
		setgroups: func(gids []int) error {
			order = append(order, "setgroups")
			gotGroups = append([]int(nil), gids...)
			return nil
		},
		setgid: func(gid int) error {
			order = append(order, "setgid")
			gotGID = gid
			return nil
		},
		setuid: func(uid int) error {
			order = append(order, "setuid")
			gotUID = uid
			return nil
		},
	}
	dropped, err := dropPrivilegesWithOps(ops)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !dropped {
		t.Fatal("expected dropped=true")
	}
	wantOrder := []string{"setgroups", "setgid", "setuid"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("call order = %v, want %v", order, wantOrder)
	}
	if gotUID != 984 || gotGID != 983 || !slices.Equal(gotGroups, []int{983, 987}) {
		t.Fatalf("got uid=%d gid=%d groups=%v", gotUID, gotGID, gotGroups)
	}
}

func TestDropPrivilegesFailClosedErrors(t *testing.T) {
	sentinel := errors.New("boom")
	baseOps := func() privDropOps {
		return privDropOps{
			geteuid:      func() int { return 0 },
			lookupUser:   func(name string) (*user.User, error) { return &user.User{Uid: "984", Gid: "983"}, nil },
			groupIDs:     func(*user.User) ([]string, error) { return []string{"983"}, nil },
			setgroups:    func([]int) error { return nil },
			setgid:       func(int) error { return nil },
			setuid:       func(int) error { return nil },
			isUnknownErr: func(error) bool { return false },
		}
	}
	cases := []struct {
		name  string
		patch func(*privDropOps)
	}{
		{"lookup_error", func(o *privDropOps) { o.lookupUser = func(string) (*user.User, error) { return nil, sentinel } }},
		{"bad_uid", func(o *privDropOps) {
			o.lookupUser = func(string) (*user.User, error) { return &user.User{Uid: "abc", Gid: "983"}, nil }
		}},
		{"setgroups_fail", func(o *privDropOps) { o.setgroups = func([]int) error { return sentinel } }},
		{"setgid_fail", func(o *privDropOps) { o.setgid = func(int) error { return sentinel } }},
		{"setuid_fail", func(o *privDropOps) { o.setuid = func(int) error { return sentinel } }},
	}
	for idx := range cases {
		c := cases[idx]
		t.Run(c.name, func(t *testing.T) {
			ops := baseOps()
			c.patch(&ops)
			dropped, err := dropPrivilegesWithOps(ops)
			if err == nil || dropped {
				t.Fatalf("expected error and dropped=false, got dropped=%v err=%v", dropped, err)
			}
		})
	}
}
