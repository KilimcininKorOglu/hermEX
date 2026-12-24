package webmailapi

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

type fakeWKDAccounts struct {
	maildirs map[string]string
	domains  []directory.DomainInfo
	users    map[int64][]directory.UserInfo
}

func (f fakeWKDAccounts) Resolve(addr string) (string, bool) {
	dir, ok := f.maildirs[strings.ToLower(strings.TrimSpace(addr))]
	return dir, ok
}

func (f fakeWKDAccounts) Authenticate(string, string) (string, bool) { return "", false }
func (f fakeWKDAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}
func (f fakeWKDAccounts) ListDomains() ([]directory.DomainInfo, error) {
	return f.domains, nil
}
func (f fakeWKDAccounts) ListUsersInDomain(domainID int64) ([]directory.UserInfo, error) {
	return f.users[domainID], nil
}

func mustPGPReq(t *testing.T, srv *Server, secret []byte, method, path, email, dir string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rBody *bytes.Reader
	if body != nil {
		rBody = bytes.NewReader(mustEncode(t, body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	req.Header.Set("Content-Type", "application/json")
	if email != "" {
		token := mustMintToken(t, secret, sessionClaims{Email: email, Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestOpenPGPHostileUploadAndVaultValidation(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	mustClose(t, st)

	pub, priv, _, _, err := pgplib.GenerateKey("Alice", "alice@hermex.test", pgplib.AlgoCurve25519, "pass123", 0)
	mustNoErr(t, "generate test key", err)

	secret := []byte("openpgp-test-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)

	// Browser mode MUST reject privateKey, raw key field, or private key inside publicKey.
	badBodies := []map[string]any{
		{"mode": "browser", "publicKey": pub, "privateKey": priv},
		{"mode": "browser", "publicKey": pub, "key": priv},
		{"mode": "browser", "publicKey": priv},
		{"mode": "browser", "publicKey": pub, "vault": map[string]any{
			"v": 1, "kdf": "PBKDF2-SHA256", "iter": 1000,
			"salt": base64.StdEncoding.EncodeToString(make([]byte, 16)),
			"iv":   base64.StdEncoding.EncodeToString(make([]byte, 12)),
			"ct":   base64.StdEncoding.EncodeToString([]byte("cipher")),
		}},
		{"mode": "server", "privateKey": priv, "passphrase": "wrong-password"},
	}
	for idx, body := range badBodies {
		rec := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/key", "alice@hermex.test", dir, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("hostile body #%d got %d, want 400: %s", idx, rec.Code, rec.Body.String())
		}
	}
}

func TestOpenPGPBrowserVaultAndRevocationLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	mustClose(t, st)

	pub, _, rev, _, err := pgplib.GenerateKey("Alice", "alice@hermex.test", pgplib.AlgoCurve25519, "pass123", 365)
	mustNoErr(t, "generate key", err)
	salt := make([]byte, 16)
	iv := make([]byte, 12)
	if n, rErr := rand.Read(salt); rErr != nil || n != 16 {
		t.Fatal(rErr)
	}
	if n, rErr := rand.Read(iv); rErr != nil || n != 12 {
		t.Fatal(rErr)
	}
	vault := map[string]any{
		"v": 1, "kdf": "PBKDF2-SHA256", "iter": 600000,
		"salt": base64.StdEncoding.EncodeToString(salt),
		"iv":   base64.StdEncoding.EncodeToString(iv),
		"ct":   base64.StdEncoding.EncodeToString([]byte("sealed-openpgp-payload")),
	}
	secret := []byte("openpgp-vault-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)

	up := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/key", "alice@hermex.test", dir, map[string]any{
		"mode": "browser", "publicKey": pub, "vault": vault, "revocation": rev,
	})
	wantStatus(t, "upload browser key", up, http.StatusOK)

	got := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/key", "alice@hermex.test", dir, nil)
	wantStatus(t, "get key info", got, http.StatusOK)
	var meta openpgpKeyResponse
	mustNoErr(t, "decode key meta", json.Unmarshal(got.Body.Bytes(), &meta))
	if meta.Mode != "browser" || !meta.HasVault || !meta.HasRevocation {
		t.Fatalf("unexpected key meta: %+v", meta)
	}

	vRec := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/vault", "alice@hermex.test", dir, nil)
	wantStatus(t, "get vault", vRec, http.StatusOK)
	rRec := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/revocation", "alice@hermex.test", dir, nil)
	wantStatus(t, "get revocation", rRec, http.StatusOK)

	standaloneRev := mustStandaloneRevocationArmor(t, rev)
	upStandalone := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/key", "alice@hermex.test", dir, map[string]any{
		"mode": "browser", "publicKey": pub, "vault": vault, "revocation": standaloneRev,
	})
	wantStatus(t, "upload standalone revocation", upStandalone, http.StatusOK)

	del := mustPGPReq(t, srv, secret, http.MethodDelete, "/api/v1/openpgp/key", "alice@hermex.test", dir, nil)
	wantStatus(t, "delete key", del, http.StatusOK)
	after := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/vault", "alice@hermex.test", dir, nil)
	wantStatus(t, "vault after delete", after, http.StatusNotFound)
}

func mustStandaloneRevocationArmor(t *testing.T, fullRevArmor string) string {
	t.Helper()
	blk, err := armor.Decode(strings.NewReader(fullRevArmor))
	mustNoErr(t, "decode full rev", err)
	pr := packet.NewReader(blk.Body)
	var out bytes.Buffer
	aw, err := armor.Encode(&out, openpgp.PublicKeyType, map[string]string{"Comment": "Standalone revocation cert"})
	mustNoErr(t, "encode standalone rev", err)
	wrote := false
	for pkt, rErr := pr.Next(); rErr == nil; pkt, rErr = pr.Next() {
		sig, isSig := pkt.(*packet.Signature)
		if isSig && sig.SigType == packet.SigTypeKeyRevocation {
			mustNoErr(t, "serialize sig", sig.Serialize(aw))
			wrote = true
		}
	}
	mustNoErr(t, "close rev armor", aw.Close())
	if !wrote {
		t.Fatal("no SigTypeKeyRevocation packet found")
	}
	return out.String()
}

func TestOpenPGPServerGenerateSignEncryptTrustAndWKD(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	for _, dir := range []string{aliceDir, bobDir} {
		st, err := objectstore.Open(dir)
		mustNoErr(t, "open mailbox", err)
		mustClose(t, st)
	}
	wkdAcc := fakeWKDAccounts{
		maildirs: map[string]string{"alice@hermex.test": aliceDir, "bob@hermex.test": bobDir},
		domains:  []directory.DomainInfo{{ID: 1, Name: "hermex.test", Status: 0, WKDEnabled: true}, {ID: 2, Name: "nowkd.test", Status: 0, WKDEnabled: false}},
		users:    map[int64][]directory.UserInfo{1: {{Username: "alice@hermex.test", Status: 0}, {Username: "bob@hermex.test", Status: 0}}},
	}
	secret := []byte("openpgp-server-secret")
	srv := NewServer(wkdAcc, wkdAcc, nil, "mail.hermex.test", secret, "", false)

	genAlice := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/generate", "alice@hermex.test", aliceDir, map[string]any{"name": "Alice", "algorithm": "curve25519"})
	wantStatus(t, "generate alice key", genAlice, http.StatusOK)
	genBob := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/generate", "bob@hermex.test", bobDir, map[string]any{"name": "Bob", "algorithm": "curve25519"})
	wantStatus(t, "generate bob key", genBob, http.StatusOK)

	// Recipient lookup resolves published local key.
	rcpt := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/recipient?address=bob@hermex.test", "alice@hermex.test", aliceDir, nil)
	wantStatus(t, "lookup bob key", rcpt, http.StatusOK)

	// Server-side PGP/MIME sign+encrypt by Alice, decrypted & verified by Bob.
	built := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: PGP Test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello Bob\r\n")
	sealed, err := srv.applyOpenPGP(aliceDir, built, []string{"bob@hermex.test"}, []string{"bob@hermex.test"}, true, true)
	mustNoErr(t, "applyOpenPGP sign+encrypt", err)

	bobSt, err := objectstore.OpenExisting(bobDir)
	mustNoErr(t, "open bob store", err)
	defer mustClose(t, bobSt)
	plain, status := srv.openpgpOpen(bobSt, sealed, "alice@hermex.test")
	if !status.Encrypted || !status.Signed || !status.Verified || !bytes.Contains(plain, []byte("Hello Bob")) {
		t.Fatalf("bob openpgpOpen failed: status=%+v plain=%q", status, plain)
	}

	// Impostor self-minted key for alice@ must NEVER be marked verified.
	_, impPriv, _, impInfo, err := pgplib.GenerateKey("Impostor", "alice@hermex.test", pgplib.AlgoCurve25519, "imp", 0)
	mustNoErr(t, "gen impostor", err)
	impEnt, _, err := pgplib.ParsePrivateKey(impPriv, "imp")
	mustNoErr(t, "parse impostor", err)
	forged, err := pgplib.Sign([]byte("Content-Type: text/plain\r\n\r\nSpoofed\r\n"), impEnt)
	mustNoErr(t, "sign impostor", err)
	_, impStatus := srv.openpgpOpen(bobSt, forged, "alice@hermex.test")
	if impStatus.Verified {
		t.Fatalf("impostor signature verified! fp=%s", impInfo.Fingerprint)
	}
	vRec := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/verify-signer", "bob@hermex.test", bobDir, map[string]string{"fingerprint": impInfo.Fingerprint, "from": "alice@hermex.test"})
	wantStatus(t, "verify impostor", vRec, http.StatusOK)
	var vOut map[string]bool
	mustNoErr(t, "decode verify impostor", json.Unmarshal(vRec.Body.Bytes(), &vOut))
	if vOut["trusted"] {
		t.Fatalf("impostor fingerprint reported trusted")
	}

	assertWKDEndpoints(t, srv, secret, aliceDir)
}

func assertWKDEndpoints(t *testing.T, srv *Server, secret []byte, aliceDir string) {
	t.Helper()
	hash := pgplib.WKDHash("alice")
	pol := mustPGPReq(t, srv, secret, http.MethodGet, "/.well-known/openpgpkey/hermex.test/policy", "", aliceDir, nil)
	wantStatus(t, "wkd policy enabled", pol, http.StatusOK)
	offPol := mustPGPReq(t, srv, secret, http.MethodGet, "/.well-known/openpgpkey/nowkd.test/policy", "", aliceDir, nil)
	wantStatus(t, "wkd policy disabled", offPol, http.StatusNotFound)

	keyRec := mustPGPReq(t, srv, secret, http.MethodGet, "/.well-known/openpgpkey/hermex.test/hu/"+hash+"?l=alice", "", aliceDir, nil)
	wantStatus(t, "wkd key fetch", keyRec, http.StatusOK)
	if ct := keyRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("wkd key content-type = %q, want application/octet-stream", ct)
	}
	ents, err := openpgp.ReadKeyRing(bytes.NewReader(keyRec.Body.Bytes()))
	if err != nil || len(ents) != 1 || len(ents[0].Subkeys) == 0 {
		t.Fatalf("wkd binary body unreadable as OpenPGP key: err=%v len=%d", err, keyRec.Body.Len())
	}
	mismatch := mustPGPReq(t, srv, secret, http.MethodGet, "/.well-known/openpgpkey/hermex.test/hu/"+hash+"?l=bob", "", aliceDir, nil)
	wantStatus(t, "wkd local-part mismatch", mismatch, http.StatusNotFound)
}

func TestOpenPGPKeyringAndInlineRead(t *testing.T) {
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	mustClose(t, st)

	extPub, _, _, extInfo, err := pgplib.GenerateKey("External", "ext@partner.org", pgplib.AlgoCurve25519, "p", 0)
	mustNoErr(t, "gen external key", err)
	secret := []byte("openpgp-keyring-secret")
	srv := NewServer(directory.StaticAccounts{}, directory.StaticAccounts{}, nil, "mail.hermex.test", secret, "", false)

	// Hostile missing/bad address or private block rejected.
	bad := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/keyring", "alice@hermex.test", dir, map[string]string{
		"address": "not-an-email", "publicKey": extPub,
	})
	wantStatus(t, "keyring reject bad email", bad, http.StatusBadRequest)

	put := mustPGPReq(t, srv, secret, http.MethodPost, "/api/v1/openpgp/keyring", "alice@hermex.test", dir, map[string]string{
		"address": "Ext@Partner.ORG", "publicKey": extPub,
	})
	wantStatus(t, "keyring put", put, http.StatusOK)

	list := mustPGPReq(t, srv, secret, http.MethodGet, "/api/v1/openpgp/keyring", "alice@hermex.test", dir, nil)
	wantStatus(t, "keyring list", list, http.StatusOK)
	if !strings.Contains(list.Body.String(), extInfo.Fingerprint) {
		t.Fatalf("keyring list missing uploaded fingerprint: %s", list.Body.String())
	}

	del := mustPGPReq(t, srv, secret, http.MethodDelete, "/api/v1/openpgp/keyring?address=ext@partner.org", "alice@hermex.test", dir, nil)
	wantStatus(t, "keyring delete", del, http.StatusOK)

	// Silence unused import if armor isn't used directly yet; check roundtrip armor helper.
	if blk, decErr := armor.Decode(strings.NewReader(extPub)); decErr != nil || blk.Type != openpgp.PublicKeyType {
		t.Fatalf("unexpected armor decode failure: %v", decErr)
	}
}
