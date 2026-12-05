package rop

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/ext"
)

type ropRouteServers struct{ srv []directory.Server }

func (s ropRouteServers) ListServers() ([]directory.Server, error) { return s.srv, nil }

type ropRouteResolver struct {
	routes map[string]struct {
		dir string
		hs  int
	}
	sameScope bool
}

func (r ropRouteResolver) Resolve(addr string) (string, bool) {
	item, ok := r.routes[strings.ToLower(addr)]
	return item.dir, ok
}
func (r ropRouteResolver) Authenticate(string, string) (string, bool)  { return "", false }
func (r ropRouteResolver) MayImpersonate(string, string) (bool, error) { return false, nil }
func (r ropRouteResolver) SameScope(string, string) (bool, error)      { return r.sameScope, nil }
func (r ropRouteResolver) ResolveRoute(addr string) (string, int, bool) {
	item, ok := r.routes[strings.ToLower(addr)]
	return item.dir, item.hs, ok
}

func readLogonHeader(t *testing.T, p *ext.Pull) uint32 {
	t.Helper()
	ropID, e1 := p.Uint8()
	hidx, e2 := p.Uint8()
	rv, e3 := p.Uint32()
	if e1 != nil || e2 != nil || e3 != nil || ropID != ropLogon || hidx != 0 {
		t.Fatalf("malformed logon header: rop=%#x hidx=%d errs=%v/%v/%v", ropID, hidx, e1, e2, e3)
	}
	return rv
}

func readWrongServerESSDN(t *testing.T, resp []byte) (ec uint32, flags uint8, essdn string) {
	t.Helper()
	p := ext.NewPull(resp, ext.FlagUTF16)
	rv := readLogonHeader(t, p)
	if rv != ecWrongServer {
		return rv, 0, ""
	}
	lf, e1 := p.Uint8()
	sz, e2 := p.Uint8()
	raw, e3 := p.Raw(int(sz))
	if e1 != nil || e2 != nil || e3 != nil || len(raw) == 0 {
		t.Fatalf("malformed wrong-server redirect: errs=%v/%v/%v raw=%x", e1, e2, e3, raw)
	}
	if raw[len(raw)-1] != 0 {
		t.Fatalf("redirect server ESSDN missing NUL terminator: %x", raw)
	}
	return rv, lf, string(bytes.TrimSuffix(raw, []byte{0}))
}

func TestRopLogonWrongServerAndRateLimit(t *testing.T) {
	callerDir := provisionedDir(t)
	acct := ropRouteResolver{
		sameScope: true,
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"alice@hermex.test": {dir: callerDir, hs: 1},
			"bob@hermex.test":   {dir: "/remote/bob", hs: 2},
		},
	}
	router := cluster.NewRouter(1, false, ropRouteServers{srv: []directory.Server{
		{ID: 1, Name: "pod1", Hostname: "pod1.hermex.test", Enabled: true},
		{ID: 2, Name: "pod2", Hostname: "pod2.hermex.test", Enabled: true},
	}}, acct, nil)

	sess := NewSession(callerDir, acct, "alice@hermex.test", WithClusterRouter(router))
	defer sess.Close()
	req := delegateLogonRequest(0, 0x01, userDNFor("bob@hermex.test"))
	verifyWrongServerRedirects(t, sess, req)

	acct.sameScope = false
	verifyCrossOrgWrongServerDenied(t, callerDir, acct, router, req)
}

func verifyWrongServerRedirects(t *testing.T, sess *Session, req []byte) {
	t.Helper()
	for i := range 5 {
		resp, handles := sess.Dispatch(req, []uint32{0xFFFFFFFF})
		ec, flags, essdn := readWrongServerESSDN(t, resp)
		if ec != ecWrongServer || flags != 0x01 || !strings.HasSuffix(essdn, "/cn=Servers/cn=pod2.hermex.test") {
			t.Fatalf("attempt %d: got ec=%#x flags=%#x essdn=%q", i+1, ec, flags, essdn)
		}
		if handles[0] != 0xFFFFFFFF {
			t.Fatalf("attempt %d opened handle %#x", i+1, handles[0])
		}
	}
	resp, handles := sess.Dispatch(req, []uint32{0xFFFFFFFF})
	ec, flags6, dn6 := readWrongServerESSDN(t, resp)
	if ec != ecServerPaused || flags6 != 0 || dn6 != "" || handles[0] != 0xFFFFFFFF {
		t.Fatalf("6th attempt = (%#x, %#x, %q), handles=%#x", ec, flags6, dn6, handles)
	}
}

func verifyCrossOrgWrongServerDenied(t *testing.T, callerDir string, acct ropRouteResolver, router *cluster.Router, req []byte) {
	t.Helper()
	outsider := NewSession(callerDir, acct, "alice@hermex.test", WithClusterRouter(router))
	defer outsider.Close()
	respOut, handlesOut := outsider.Dispatch(req, []uint32{0xFFFFFFFF})
	if ecOut, flagsOut, dnOut := readWrongServerESSDN(t, respOut); ecOut != ecAccessDenied || flagsOut != 0 || dnOut != "" || handlesOut[0] != 0xFFFFFFFF {
		t.Fatalf("cross-org target = (%#x, %#x, %q)", ecOut, flagsOut, dnOut)
	}
}
