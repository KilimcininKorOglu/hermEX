package mta

import "testing"

// TestNotifyFailureWanted pins the RFC 3461 suppression decision: a bounce is
// emitted only when the sender did not opt out of failure notices. The cases
// that must return false (NEVER, and any list omitting FAILURE) are the
// backscatter guard; getting them wrong sends an unwanted bounce.
func TestNotifyFailureWanted(t *testing.T) {
	cases := []struct {
		notify string
		want   bool
	}{
		{"", true},                // absent: pre-DSN default is to bounce on failure
		{"NEVER", false},          // explicit opt-out
		{"never", false},          // case-insensitive
		{"FAILURE", true},         // explicitly wants failure
		{"SUCCESS,FAILURE", true}, // failure among others
		{"SUCCESS,DELAY", false},  // wants success/delay but not failure: suppress
		{"DELAY", false},          // delay only
		{"success,failure", true}, // lower case in a list
		{" FAILURE ", true},       // surrounding space tolerated
		{"FAILURE,SUCCESS", true}, // order-independent
		{"BOGUS", false},          // unknown token
		{"NEVER,SUCCESS", false},  // omits FAILURE
		{"FAILUREX", false},       // prefix mismatch
		{" , ", false},            // empty tokens
		{"   ", true},             // whitespace-only behaves as absent
	}
	for _, c := range cases {
		if got := NotifyFailureWanted(c.notify); got != c.want {
			t.Errorf("NotifyFailureWanted(%q) = %v, want %v", c.notify, got, c.want)
		}
	}
}

func TestNotifySuccessAndDelayWanted(t *testing.T) {
	cases := []struct {
		notify  string
		success bool
		delay   bool
	}{
		{"", false, false},
		{"NEVER", false, false},
		{"FAILURE", false, false},
		{"SUCCESS", true, false},
		{"DELAY", false, true},
		{"SUCCESS,DELAY,FAILURE", true, true},
		{"success, never", false, false},
	}
	for _, c := range cases {
		if got := NotifySuccessWanted(c.notify); got != c.success {
			t.Errorf("NotifySuccessWanted(%q) = %v, want %v", c.notify, got, c.success)
		}
		if got := NotifyDelayWanted(c.notify); got != c.delay {
			t.Errorf("NotifyDelayWanted(%q) = %v, want %v", c.notify, got, c.delay)
		}
	}
}
