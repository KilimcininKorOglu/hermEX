package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

type hkpFakeAccounts struct {
	directory.StaticAccounts
	domains []directory.DomainInfo
	users   map[int64][]directory.UserInfo
}

func (f hkpFakeAccounts) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }
func (f hkpFakeAccounts) ListUsersInDomain(id int64) ([]directory.UserInfo, error) {
	return f.users[id], nil
}

func seedHKPUser(t *testing.T, addr, name string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, rev, info, err := pgplib.GenerateKey(name, addr, pgplib.AlgoCurve25519, "pass-9999", 365)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetOpenPGPIdentity(objectstore.OpenPGPIdentity{Mode: "server", PublicKey: pub, PrivateKey: priv, Revocation: rev}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, info.Fingerprint
}

func TestHKPReadOnlyLookupAndRefusals(t *testing.T) {
	// Source: draft-shaw-openpgp-hkp-00 §3, §4 (403/501), and §5.2 machine-readable index.
	aliceDir, aliceFP := seedHKPUser(t, "alice@hkp.test", "Alice")
	bobDir, bobFP := seedHKPUser(t, "bob@nohkp.test", "Bob")
	accs := hkpFakeAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hkp.test": {MailboxPath: aliceDir},
			"bob@nohkp.test": {MailboxPath: bobDir},
		},
		domains: []directory.DomainInfo{
			{ID: 1, Name: "hkp.test", Status: 0, HKPEnabled: true},
			{ID: 2, Name: "nohkp.test", Status: 0, HKPEnabled: false},
		},
		users: map[int64][]directory.UserInfo{
			1: {{Username: "alice@hkp.test", Status: 0}},
			2: {{Username: "bob@nohkp.test", Status: 0}},
		},
	}
	secret := []byte("hkp-test-secret")
	srv := NewServer(nil, accs, nil, "mail.hkp.test", secret, "", false)
	h := srv.Handler()

	// POST /pks/add MUST refuse with 403 (never 404).
	recAdd := httptest.NewRecorder()
	h.ServeHTTP(recAdd, httptest.NewRequest(http.MethodPost, "/pks/add", strings.NewReader("keytext=bad")))
	if recAdd.Code != http.StatusForbidden {
		t.Fatalf("POST /pks/add = %d, want 403", recAdd.Code)
	}
	// Unknown op MUST return 501.
	recOp := httptest.NewRecorder()
	h.ServeHTTP(recOp, httptest.NewRequest(http.MethodGet, "/pks/lookup?op=bogus&search=alice", nil))
	if recOp.Code != http.StatusNotImplemented {
		t.Fatalf("unknown op = %d, want 501", recOp.Code)
	}
	// op=get with options=mr returns application/pgp-keys armor.
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/pks/lookup?op=get&options=mr&search=alice@hkp.test", nil))
	if recGet.Code != http.StatusOK || recGet.Header().Get("Content-Type") != "application/pgp-keys" || !strings.Contains(recGet.Body.String(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("HKP get failed: %d ct=%q body=%.80s", recGet.Code, recGet.Header().Get("Content-Type"), recGet.Body.String())
	}
	// /.well-known/pks/lookup op=index&options=mr matches fingerprint.
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, httptest.NewRequest(http.MethodGet, "/.well-known/pks/lookup?op=index&options=mr&search=0x"+aliceFP, nil))
	if recIdx.Code != http.StatusOK || !strings.HasPrefix(recIdx.Body.String(), "info:1:1\npub:"+aliceFP+":") {
		t.Fatalf("HKP index failed: %d body=%s", recIdx.Code, recIdx.Body.String())
	}
	// Disabled domain key MUST NOT be served.
	recDis := httptest.NewRecorder()
	h.ServeHTTP(recDis, httptest.NewRequest(http.MethodGet, "/pks/lookup?op=get&options=mr&search=0x"+bobFP, nil))
	if recDis.Code != http.StatusNotFound {
		t.Fatalf("disabled HKP domain returned %d, want 404", recDis.Code)
	}
}

func TestAutocryptAPIAndGossipExcludesBCC(t *testing.T) {
	// Source: Autocrypt Level 1.1 peer precedence and Key Gossip BCC exclusion.
	aliceDir, aliceFP := seedHKPUser(t, "alice@ac.test", "Alice")
	bobDir, bobFP := seedHKPUser(t, "bob@ac.test", "Bob")
	carolDir, carolFP := seedHKPUser(t, "carol@ac.test", "Carol")
	if aliceFP == "" || bobFP == "" || carolFP == "" {
		t.Fatal("expected generated fingerprints for test users")
	}
	accs := directory.StaticAccounts{
		"alice@ac.test": {MailboxPath: aliceDir},
		"bob@ac.test":   {MailboxPath: bobDir},
		"carol@ac.test": {MailboxPath: carolDir},
	}
	secret := []byte("autocrypt-test-secret")
	srv := NewServer(nil, accs, nil, "mail.ac.test", secret, "", false)
	st, err := objectstore.OpenExisting(aliceDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Fatal(cErr)
		}
	}()
	// Gossip header injected inside encrypted payload only for To/Cc (never BCC carol).
	inner := srv.injectAutocryptGossipHeaders(st, []byte("Content-Type: text/plain\r\n\r\nhi\r\n"), []string{"bob@ac.test", "alice@ac.test"})
	if !bytes.Contains(inner, []byte("Autocrypt-Gossip: addr=bob@ac.test")) || bytes.Contains(inner, []byte("carol@ac.test")) {
		t.Fatalf("gossip injection mismatch:\n%s", string(inner))
	}
	// API settings, peers, and recommendation round-trip via authenticated cookie.
	assertAutocryptSettingsAndRecommend(t, srv, secret, aliceDir)
	assertGossipIngest(t, srv, st)
}

func assertAutocryptSettingsAndRecommend(t *testing.T, srv *Server, secret []byte, aliceDir string) {
	t.Helper()
	rec := mustPGPReq(t, srv, secret, http.MethodPut, "/api/v1/openpgp/autocrypt/settings", "alice@ac.test", aliceDir, map[string]any{"autocryptEnabled": true, "preferEncrypt": "mutual"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"preferEncrypt":"mutual"`) {
		t.Fatalf("PUT autocrypt settings = %d %s", rec.Code, rec.Body.String())
	}
	badRec := mustPGPReq(t, srv, secret, http.MethodPut, "/api/v1/openpgp/autocrypt/settings", "alice@ac.test", aliceDir, map[string]any{"preferEncrypt": "always"})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid preferEncrypt = %d, want 400", badRec.Code)
	}
	recResp := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/autocrypt/recommend", "alice@ac.test", aliceDir, map[string]any{"recipients": []string{"bob@ac.test"}})
	var recJSON struct {
		Recommendation string `json:"recommendation"`
	}
	if err := json.Unmarshal(recResp.Body.Bytes(), &recJSON); err != nil || recJSON.Recommendation != "available" {
		t.Fatalf("recommend = %d %s (err=%v), want available", recResp.Code, recResp.Body.String(), err)
	}
}

func assertGossipIngest(t *testing.T, srv *Server, st *objectstore.Store) {
	t.Helper()
	bobPub, ok := srv.publishedOpenPGPKey("bob@ac.test")
	if !ok {
		t.Fatal("missing bob key")
	}
	bobEnt, _, err := pgplib.ParsePublicKey(bobPub)
	if err != nil {
		t.Fatal(err)
	}
	gHdr, err := pgplib.BuildAutocryptGossipHeader("bob@ac.test", bobEnt)
	if err != nil {
		t.Fatal(err)
	}
	outer := []byte("To: bob@ac.test\r\nDate: Thu, 24 Dec 2026 12:00:00 +0000\r\n\r\n")
	srv.ingestDecryptedAutocryptGossip(st, outer, []byte("Autocrypt-Gossip: "+gHdr+"\r\n\r\n"), time.Date(2026, 12, 24, 12, 1, 0, 0, time.UTC))
	peer, found, err := st.GetAutocryptPeer("bob@ac.test")
	if err != nil || !found || peer.GossipKey == "" || peer.PublicKey != "" {
		t.Fatalf("gossip state unexpected: found=%t err=%v peer=%+v", found, err, peer)
	}
}
