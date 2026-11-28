package main

import (
	"errors"
	"testing"

	"hermex/internal/directory"
)

// TestApplyFetchSizeLimit proves that stored inbound message size limits are applied
// on a clean read, and that a read error or missing row leaves the cap untouched.
func TestApplyFetchSizeLimit(t *testing.T) {
	const sentinel int64 = -1

	// Clean read applies stored cap
	got := sentinel
	applyFetchSizeLimit(func() (directory.MessageSizeSettings, bool, error) {
		return directory.MessageSizeSettings{MaxInboundBytes: 20971520}, true, nil
	}, func(n int64) { got = n }, nil)
	if got != 20971520 {
		t.Fatalf("applied cap = %d, want 20971520", got)
	}

	// Read error must not call setter
	got = sentinel
	applyFetchSizeLimit(func() (directory.MessageSizeSettings, bool, error) {
		return directory.MessageSizeSettings{MaxInboundBytes: 20971520}, true, errors.New("database down")
	}, func(n int64) { got = n }, nil)
	if got != sentinel {
		t.Fatalf("applied cap on error = %d, want untouched sentinel", got)
	}

	// Missing row must not call setter
	got = sentinel
	applyFetchSizeLimit(func() (directory.MessageSizeSettings, bool, error) {
		return directory.MessageSizeSettings{}, false, nil
	}, func(n int64) { got = n }, nil)
	if got != sentinel {
		t.Fatalf("applied cap on missing = %d, want untouched sentinel", got)
	}
}

// TestApplyFetchPolicy proves that source policy is applied on a clean read, and that
// a read error or missing row leaves the policy untouched.
func TestApplyFetchPolicy(t *testing.T) {
	sentinel := -1 // -1 untouched, 0 false, 1 true

	// Clean read applies stored policy
	got := sentinel
	applyFetchPolicy(func() (directory.FetchSettings, bool, error) {
		return directory.FetchSettings{AllowInternalSources: true}, true, nil
	}, func(allow bool) {
		if allow {
			got = 1
		} else {
			got = 0
		}
	}, nil)
	if got != 1 {
		t.Fatalf("applied policy = %d, want 1 (true)", got)
	}

	// Read error must not call setter
	got = sentinel
	applyFetchPolicy(func() (directory.FetchSettings, bool, error) {
		return directory.FetchSettings{AllowInternalSources: true}, true, errors.New("read failed")
	}, func(allow bool) {
		if allow {
			got = 1
		} else {
			got = 0
		}
	}, nil)
	if got != sentinel {
		t.Fatalf("applied policy on error = %d, want untouched sentinel", got)
	}

	// Missing row must not call setter
	got = sentinel
	applyFetchPolicy(func() (directory.FetchSettings, bool, error) {
		return directory.FetchSettings{}, false, nil
	}, func(allow bool) {
		if allow {
			got = 1
		} else {
			got = 0
		}
	}, nil)
	if got != sentinel {
		t.Fatalf("applied policy on missing = %d, want untouched sentinel", got)
	}
}
