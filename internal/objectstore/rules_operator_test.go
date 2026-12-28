package objectstore

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestRuleTextMatchOperatorsAndRefusals(t *testing.T) {
	props := mapi.PropertyValues{}
	props.Set(mapi.PrSubject, "INV-2026-42 Monthly Report")

	assertRuleMatchOp(t, props, "contains", "2026-42", true)
	assertRuleMatchOp(t, props, "equals", "inv-2026-42 monthly report", true)
	assertRuleMatchOp(t, props, "equals", "INV-2026", false)
	assertRuleMatchOp(t, props, "startsWith", "inv-2026", true)
	assertRuleMatchOp(t, props, "startsWith", "Monthly", false)
	assertRuleMatchOp(t, props, "endsWith", "report", true)
	assertRuleMatchOp(t, props, "endsWith", "INV-2026", false)
	assertRuleMatchOp(t, props, "matches", `^INV-\d{4}-\d+\s+Monthly`, true)
	assertRuleMatchOp(t, props, "matches", `^OTHER`, false)

	assertRuleMatchRefused(t, "unknownOp", "INV")
	assertRuleMatchRefused(t, "matches", "[unclosed")
	assertRuleMatchRefused(t, "matches", strings.Repeat("a", maxRestrictionRegexLen+1))
	assertRuleMatchRefused(t, "endsWith", strings.Repeat("b", maxRestrictionRegexLen))
}

func assertRuleMatchOp(t *testing.T, props mapi.PropertyValues, op, val string, want bool) {
	t.Helper()
	r, ok := RuleTextMatch(mapi.PrSubject, op, val)
	if !ok {
		t.Fatalf("RuleTextMatch(%q, %q) returned ok=false", op, val)
	}
	if got := EvalRestriction(r, props); got != want {
		t.Fatalf("EvalRestriction(%q, %q) = %v, want %v", op, val, got, want)
	}
}

func assertRuleMatchRefused(t *testing.T, op, val string) {
	t.Helper()
	if r, ok := RuleTextMatch(mapi.PrSubject, op, val); ok {
		t.Fatalf("RuleTextMatch(%q, %q) unexpectedly succeeded: %+v", op, val, r)
	}
}

func TestReadMessageRawReadOnlyDoesNotWriteCache(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("close store: %v", cerr)
		}
	}()
	inbox := int64(mapi.PrivateFIDInbox)
	rawIn := []byte("From: alice@acme.test\r\nSubject: ReadOnly Check\r\n\r\nHello world\r\n")
	info, err := st.AppendMessage(inbox, rawIn, time.Now().UTC(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var mid string
	if err := st.idxdb.QueryRow(`SELECT mid_string FROM messages WHERE folder_id=? AND uid=?`, inbox, int64(info.UID)).Scan(&mid); err != nil {
		t.Fatal(err)
	}
	emlFile := st.emlPath(mid)
	if err := os.Remove(emlFile); err != nil {
		t.Fatal(err)
	}
	got, err := st.ReadMessageRawReadOnly(inbox, info.UID)
	if err != nil {
		t.Fatalf("ReadMessageRawReadOnly: %v", err)
	}
	if !bytes.Contains(got, []byte("ReadOnly Check")) {
		t.Fatalf("unexpected exported bytes: %q", string(got))
	}
	if _, statErr := os.Stat(emlFile); !os.IsNotExist(statErr) {
		t.Fatalf("ReadMessageRawReadOnly must not recreate cache file %s (statErr=%v)", emlFile, statErr)
	}
}
