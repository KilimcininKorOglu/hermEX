package main

import (
	"errors"
	"testing"

	"hermex/internal/directory"
)

type webmailLimits struct {
	requestBody, freeBusyTargets, previewBytes int64
}

func applyWith(read func() (directory.SizeLimits, bool, error)) webmailLimits {
	got := webmailLimits{requestBody: -1, freeBusyTargets: -1, previewBytes: -1}
	applyWebmailSizeLimit(nil, read,
		func(n int64) { got.requestBody = n },
		func(n int64) { got.freeBusyTargets = n },
		func(n int64) { got.previewBytes = n })
	return got
}

// TestApplyWebmailSizeLimits proves that stored webmail request body, free/busy target,
// and preview byte limits are applied on a clean read, and that a read error or missing
// row leaves all three caps untouched.
func TestApplyWebmailSizeLimits(t *testing.T) {
	stored := directory.SizeLimits{
		WebmailRequestBytes:    1048576,
		FreeBusyMaxTargets:     15,
		WebmailPreviewMaxBytes: 65536,
	}

	// Clean read applies all three caps
	got := applyWith(func() (directory.SizeLimits, bool, error) {
		return stored, true, nil
	})
	if got != (webmailLimits{requestBody: 1048576, freeBusyTargets: 15, previewBytes: 65536}) {
		t.Fatalf("applied = %+v, want stored caps verbatim", got)
	}

	// Read error must not call setters
	gotErr := applyWith(func() (directory.SizeLimits, bool, error) {
		return stored, true, errors.New("database unreachable")
	})
	if gotErr != (webmailLimits{requestBody: -1, freeBusyTargets: -1, previewBytes: -1}) {
		t.Fatalf("applied on error = %+v, want caps unchanged", gotErr)
	}

	// Missing row must not call setters
	gotMissing := applyWith(func() (directory.SizeLimits, bool, error) {
		return directory.SizeLimits{}, false, nil
	})
	if gotMissing != (webmailLimits{requestBody: -1, freeBusyTargets: -1, previewBytes: -1}) {
		t.Fatalf("applied on missing = %+v, want caps unchanged", gotMissing)
	}
}

// TestOrDefault proves orDefault returns fallback when value is empty, and value otherwise.
func TestOrDefault(t *testing.T) {
	if got := orDefault("", ":8080"); got != ":8080" {
		t.Errorf("orDefault empty = %q, want :8080", got)
	}
	if got := orDefault("127.0.0.1:9090", ":8080"); got != "127.0.0.1:9090" {
		t.Errorf("orDefault non-empty = %q, want 127.0.0.1:9090", got)
	}
}
