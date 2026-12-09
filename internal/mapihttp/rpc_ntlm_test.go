package mapihttp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/ntlm"
)

type basicOnlyAuth struct {
	user string
	pass string
	path string
}

func (a *basicOnlyAuth) Authenticate(user, password string) (string, bool) {
	if user == a.user && password == a.pass {
		return a.path, true
	}
	return "", false
}

func (a *basicOnlyAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if user == a.user {
		return directory.ServicePrivileges{POP3IMAP: true, SMTP: true, Web: true, EAS: true, DAV: true}, true
	}
	return directory.ServicePrivileges{}, false
}

func newBasicAuthTestServer(t *testing.T) *Server {
	t.Helper()
	return NewServer(&basicOnlyAuth{
		user: "alice@hermex.test",
		pass: "SecretPass!1",
		path: t.TempDir(),
	}, directory.StaticAccounts{}, "mail.hermex.test", nil)
}

func TestRPCBasicAuthCapturesEphemeralNTHash(t *testing.T) {
	srv := newBasicAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/rpc/rpcproxy.dll?mail.hermex.test:6001", nil)
	req.SetBasicAuth("alice@hermex.test", "SecretPass!1")

	u, m, hashPtr, ok := srv.rpcBasicAuth(httptest.NewRecorder(), req)
	if !ok || u != "alice@hermex.test" || m == "" || hashPtr == nil {
		t.Fatalf("rpcBasicAuth = (%q, %q, %v, %v)", u, m, hashPtr, ok)
	}
	want := ntlm.NTHash("SecretPass!1")
	if !bytes.Equal(hashPtr[:], want[:]) {
		t.Fatalf("ephemeral NT hash mismatch: got %x want %x", *hashPtr, want)
	}
	if bu, bm, ok2 := srv.basicAuth(httptest.NewRecorder(), req); !ok2 || bu != u || bm != m {
		t.Fatalf("basicAuth = (%q, %q, %v)", bu, bm, ok2)
	}
}

func TestRPCBasicAuthRejectsWrongPassword(t *testing.T) {
	srv := newBasicAuthTestServer(t)
	badReq := httptest.NewRequest(http.MethodPost, "/rpc/rpcproxy.dll?mail.hermex.test:6001", nil)
	badReq.SetBasicAuth("alice@hermex.test", "Wrong")
	badRec := httptest.NewRecorder()
	badUser, badMbox, badHash, badOK := srv.rpcBasicAuth(badRec, badReq)
	if badOK || badUser != "" || badMbox != "" || badHash != nil || badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 + nil hash, got ok=%v hash=%v code=%d", badOK, badHash, badRec.Code)
	}
}
