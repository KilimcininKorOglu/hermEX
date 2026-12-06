package managesieve

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type oauthFakeDir struct {
	fakeDir
	tokens map[string]string
}

func (d *oauthFakeDir) OAuthAvailable() bool { return true }

func (d *oauthFakeDir) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (d *oauthFakeDir) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "sieve" {
		return "", "", false
	}
	email, ok := d.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	u, exists := d.users[strings.ToLower(email)]
	if !exists {
		return "", "", false
	}
	return u.mbox, email, true
}

func setupOAuthManageSieveDir(t *testing.T) *oauthFakeDir {
	t.Helper()
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return &oauthFakeDir{
		fakeDir: fakeDir{
			users: map[string]fakeUser{"alice@oauth.test": {pass: "unused", mbox: mbox, siev: true}},
			settings: directory.SieveSettings{
				MaxScriptBytes: 32768,
				MaxScripts:     10,
				MaxRedirects:   5,
			},
		},
		tokens: map[string]string{"sieve-tok": "alice@oauth.test"},
	}
}

func TestManageSieveOAuthCapabilitiesSuccessAndChallenge(t *testing.T) {
	dir := setupOAuthManageSieveDir(t)
	srv := &Server{Auth: dir, Dir: dir, Hostname: "mail.oauth.test", AllowInsecureAuth: true}
	c, banner := dialManageSieve(t, srv)
	if !strings.Contains(banner, `"SASL" "PLAIN LOGIN OAUTHBEARER XOAUTH2"`) {
		t.Fatalf("missing OAuth2 SASL mechanisms in ManageSieve greeting:\n%s", banner)
	}

	xo := base64.StdEncoding.EncodeToString([]byte("user=alice@oauth.test\x01auth=Bearer sieve-tok\x01\x01"))
	c.send(`AUTHENTICATE "XOAUTH2" "` + xo + `"`)
	okResp := c.readUntilResponse()
	if !strings.Contains(okResp, "OK") {
		t.Fatalf("expected OK after XOAUTH2, got %q", okResp)
	}

	c2, _ := dialManageSieve(t, srv)
	badOB := base64.StdEncoding.EncodeToString([]byte("n,a=alice@oauth.test,\x01auth=Bearer bad\x01\x01"))
	c2.send(`AUTHENTICATE "OAUTHBEARER" "` + badOB + `"`)
	chalLine := c2.readLine()
	b64Part := strings.Trim(strings.TrimSpace(chalLine), `"`)
	raw, decErr := base64.StdEncoding.DecodeString(b64Part)
	if decErr != nil {
		t.Fatalf("decode challenge %q: %v", chalLine, decErr)
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err != nil || obj["status"] != "invalid_token" {
		t.Fatalf("unexpected OAUTHBEARER error JSON: %s (%v)", raw, err)
	}
	c2.send(`"AQ=="`)
	resp := c2.readUntilResponse()
	if !strings.HasPrefix(resp, "NO ") {
		t.Fatalf("expected NO after dummy reply, got %q", resp)
	}
}
