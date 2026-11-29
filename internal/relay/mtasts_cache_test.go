package relay

import (
	"testing"
	"time"
)

// TestSpoolMTASTSCacheRoundTrip proves an MTA-STS policy can be saved, updated,
// and retrieved from the durable spool database.
func TestSpoolMTASTSCacheRoundTrip(t *testing.T) {
	sp := openSpool(t)
	domain := "example.com"
	body := "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 86400\n"
	now := time.Now().Truncate(time.Second)
	expiry := now.Add(24 * time.Hour)

	// Miss before insertion.
	bodyGot, expGot, found, err := sp.GetMTASTSCache(domain)
	mustNoErr(t, err, "cache miss lookup")
	wantEq(t, found, false, "cache miss found")
	wantEq(t, bodyGot, "", "cache miss body")
	wantTrue(t, expGot.IsZero(), "cache miss expiry is zero")

	// Set policy.
	mustNoErr(t, sp.SetMTASTSCache(domain, body, expiry), "set cache entry")

	// Hit after insertion.
	bodyGot, expGot, found, err = sp.GetMTASTSCache(domain)
	mustNoErr(t, err, "cache hit lookup")
	wantEq(t, found, true, "cache hit found")
	wantEq(t, bodyGot, body, "cache hit body")
	wantTrue(t, expGot.Equal(expiry), "cache hit expiry matches")

	// Update policy.
	newBody := "version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 3600\n"
	newExpiry := now.Add(time.Hour)
	mustNoErr(t, sp.SetMTASTSCache(domain, newBody, newExpiry), "update cache entry")

	bodyGot, expGot, found, err = sp.GetMTASTSCache(domain)
	mustNoErr(t, err, "updated cache hit lookup")
	wantEq(t, found, true, "updated cache hit found")
	wantEq(t, bodyGot, newBody, "updated cache hit body")
	wantTrue(t, expGot.Equal(newExpiry), "updated cache hit expiry matches")
}

// TestSpoolMTASTSCacheDurableAcrossReopen proves that cached policies persist
// across spool reopen, surviving simulated MTA service restarts.
func TestSpoolMTASTSCacheDurableAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/relay.sqlite3"
	domain := "reopen.example"
	body := "version: STSv1\nmode: enforce\nmx: mx.reopen.example\nmax_age: 86400\n"
	expiry := time.Now().Add(24 * time.Hour).Truncate(time.Second)

	sp, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, sp.SetMTASTSCache(domain, body, expiry), "initial save")
	mustNoErr(t, sp.Close(), "close initial spool")

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeT(t, reopened, "reopened spool")

	bodyGot, expGot, found, err := reopened.GetMTASTSCache(domain)
	mustNoErr(t, err, "reopened cache lookup")
	wantEq(t, found, true, "reopened cache found")
	wantEq(t, bodyGot, body, "reopened cache body")
	wantTrue(t, expGot.Equal(expiry), "reopened cache expiry")
}
