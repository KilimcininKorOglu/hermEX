package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

func TestAdminUserOpenPGPStatusAndClear(t *testing.T) {
	pub, _, rev, info, err := pgplib.GenerateKey("Alice", "alice@acme.test", pgplib.AlgoCurve25519, "pass123", 365)
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDir{
		authOK: true, uid: 1, roles: []directory.AdminRole{{Role: directory.AdminSystem}},
		userDetail: directory.UserDetail{ID: 1, Username: "alice@acme.test", DomainID: 1, Maildir: "/mail/alice"},
		domains:    []directory.DomainInfo{{ID: 1, Name: "acme.test", Status: 0, WKDEnabled: true}},
	}
	st := &fakeStore{
		openpgpIdentities: map[string]objectstore.OpenPGPIdentity{
			"/mail/alice": {Mode: "server", PublicKey: pub, PrivateKey: "SECRET-ENCRYPTED-BLOCK", Revocation: rev},
		},
	}
	ts := adminServerStore(t, d, st)
	session, csrf := loginCookies(t, ts)

	resp := authedGET(t, ts, "/admin/users/alice@acme.test/openpgp", session)
	body := wantBody(t, resp, http.StatusOK, "get user openpgp")
	if strings.Contains(body, "SECRET-ENCRYPTED-BLOCK") || strings.Contains(body, "privateKey") {
		t.Fatalf("admin endpoint exposed private key material: %s", body)
	}
	var got UserOpenPGPStatus
	mustNoErr(t, json.Unmarshal([]byte(body), &got), "decode openpgp status")
	if !got.Configured || got.Mode != "server" || got.Fingerprint != info.Fingerprint || got.WKDURL == "" {
		t.Fatalf("unexpected status: %+v", got)
	}

	del := authedReq(t, ts, http.MethodDelete, "/admin/users/alice@acme.test/openpgp", session, csrf, "")
	wantStatus(t, del, http.StatusNoContent, "clear user openpgp")
	if st.clearedOpenPGPDir != "/mail/alice" {
		t.Fatalf("clearedOpenPGPDir = %q, want /mail/alice", st.clearedOpenPGPDir)
	}
}
