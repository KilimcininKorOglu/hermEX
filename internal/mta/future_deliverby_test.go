package mta

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/relay"
	"hermex/internal/smtp"
)

func TestFutureReleaseQuotaAndDSNFields(t *testing.T) {
	// Source: RFC 4865 §5.1.2, §6 (552 5.7.16/17), and RFC 2852 §5.
	sp, err := relay.Open(filepath.Join(t.TempDir(), "spool.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := sp.Close(); cErr != nil {
			t.Errorf("close spool: %v", cErr)
		}
	})
	SetFutureReleaseQuotas(1, 2)
	t.Cleanup(func() { SetFutureReleaseQuotas(50, 1000) })

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if err := sp.EnqueueDSNWithOptions("alice@acme.test", "", "", []relay.DSNRecipient{{Addr: "b@ext.test"}}, []byte("x"), now, relay.EnqueueOptions{
		FutureReleaseRequest: "for;3600",
		ReleaseAt:            now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	s := &session{spool: sp, authUser: "alice@acme.test"}
	assertQuotaErr(t, s.checkFutureReleaseQuota("alice@acme.test", now.Add(time.Hour)), 552, "5.7.16 ")
	SetFutureReleaseQuotas(5, 1)
	assertQuotaErr(t, s.checkFutureReleaseQuota("bob@acme.test", now.Add(time.Hour)), 552, "5.7.17 ")
	assertFutureReleaseDSNFields(t, now)
}

func assertQuotaErr(t *testing.T, err error, wantCode int, wantPrefix string) {
	t.Helper()
	pe, ok := err.(*smtp.PermError)
	if !ok || pe.Code != wantCode || !strings.HasPrefix(pe.Message, wantPrefix) {
		t.Fatalf("quota err = %T %+v, want %d %s", err, err, wantCode, wantPrefix)
	}
}

func assertFutureReleaseDSNFields(t *testing.T, now time.Time) {
	t.Helper()
	bounce, err := BounceWithMeta("mail.acme.test", "alice@acme.test", "b@ext.test", "delivery time expired", "5.4.7", "for;3600", now.Add(2*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Status: 5.4.7\r\n",
		"Future-Release-Request: for;3600\r\n",
		"Deliver-by-date: ",
		"Arrival-Date: ",
	} {
		if !bytes.Contains(bounce, []byte(want)) {
			t.Errorf("DSN missing %q:\n%s", want, string(bounce))
		}
	}
	relayed, err := RelayedDSN("mail.acme.test", "alice@acme.test", "b@ext.test", "relayed", "id1", "rfc822;b@ext.test", "", now.Add(2*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(relayed, []byte("Action: relayed\r\n")) || !bytes.Contains(relayed, []byte("Status: 2.0.0\r\n")) {
		t.Fatalf("RelayedDSN missing Action/Status:\n%s", string(relayed))
	}
}
