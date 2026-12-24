package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"

	"hermex/internal/config"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

// TestRouteHandlerReachesEachBackend pins the front door's route table against
// the paths real clients send. Each backend answers with its own name, so a
// request routed to the wrong daemon is visible. The paths are the wire paths:
// Outlook and Exchange clients spell /EWS/, /Autodiscover/ and
// /Microsoft-Server-ActiveSync in mixed case, MAPI/HTTP uses /mapi/emsmdb/,
// RPC over HTTP uses /rpc/rpcproxy.dll, CalDAV/CardDAV discovery uses the
// RFC 6764 well-known paths, and TLS reports arrive at /tlsrpt (RFC 8460 §3).
// Everything the table does not name falls through to webmail.
func TestRouteHandlerReachesEachBackend(t *testing.T) {
	backend := func(name string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, name); err != nil {
				t.Errorf("backend %s: write the reply: %v", name, err)
			}
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	h := routeHandler(gatewaySettings{
		backendMapi: backend("mapi"), backendEws: backend("ews"), backendActiveSync: backend("activesync"),
		backendDav: backend("dav"), backendJmap: backend("jmap"), backendWebmail: backend("webmail"),
		backendMta: backend("mta"), backendAdmin: backend("admin"),
	})

	for path, want := range map[string]string{
		"/mapi/emsmdb/?MailboxId=x":                         "mapi",
		"/rpc/rpcproxy.dll":                                 "mapi",
		"/rpcwithcert/rpcproxy.dll":                         "mapi",
		"/EWS/Exchange.asmx":                                "ews",
		"/Autodiscover/Autodiscover.xml":                    "ews",
		"/oab/11111111-2222-4333-8444-555555555555/oab.xml": "ews",
		"/Microsoft-Server-ActiveSync?Cmd=Sync":             "activesync",
		"/.well-known/caldav":                               "dav",
		"/.well-known/carddav":                              "dav",
		"/dav/calendars/alice@hermex.test/Calendar/":        "dav",
		"/.well-known/jmap":                                 "jmap",
		"/jmap/session":                                     "jmap",
		"/jmap/api":                                         "jmap",
		"/.well-known/openpgpkey/policy":                    "webmail",
		"/.well-known/openpgpkey/hermex.test/hu/iy9q119e":   "webmail",
		"/.well-known/pks/lookup":                           "webmail",
		"/pks/lookup":                                       "webmail",
		"/pks/add":                                          "webmail",
		"/tlsrpt":                                           "mta",
		"/tlsrpt/":                                          "mta",
		"/_internal/cluster/deliver":                        "mta",
		"/_internal/cluster/pod/photo":                      "admin",
		"/scim/v2/Users":                                    "admin",
		"/scim/v2/Groups/123":                               "admin",
		"/inbound-attachments/iatt_1":                       "admin",
		"/inbox":                                            "webmail",
		"/":                                                 "webmail",
		"/ewsx/not-ews":                                     "webmail",
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		if got := rr.Body.String(); got != want {
			t.Errorf("%s reached %q, want %q", path, got, want)
		}
	}
}

// TestAdminPanelOnlyUnderItsHostName: the admin panel is published under its
// configured host name and nowhere else. Every path of that name reaches the
// panel; the panel's own paths under a mail host reach webmail, never the panel;
// a client-sent X-Forwarded-Host cannot steer a request there; and with no host
// name configured no request reaches it.
func TestAdminPanelOnlyUnderItsHostName(t *testing.T) {
	backend := func(name string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if _, err := io.WriteString(w, name); err != nil {
				t.Errorf("backend %s: write the reply: %v", name, err)
			}
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	gw := gatewaySettings{
		backendMapi: backend("mapi"), backendEws: backend("ews"), backendActiveSync: backend("activesync"),
		backendDav: backend("dav"), backendJmap: backend("jmap"), backendWebmail: backend("webmail"), backendMta: backend("mta"),
		backendAdmin: backend("admin"), adminHost: "admin.example.com",
	}
	h := routeHandler(gw)
	reach := func(host, path string, header map[string]string) string {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = host
		for k, v := range header {
			r.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr.Body.String()
	}
	for _, c := range []struct{ host, path, want string }{
		{"admin.example.com", "/admin/ui/", "admin"},
		{"admin.example.com", "/", "admin"},
		{"ADMIN.Example.COM:443", "/ews/exchange.asmx", "admin"},
		{"admin.example.com.", "/admin/ui/login", "admin"},
		{"mail.example.com", "/admin/ui/", "webmail"},
		{"admin.example.com.evil.test", "/admin/ui/", "webmail"},
		{"xadmin.example.com", "/admin/ui/", "webmail"},
	} {
		if got := reach(c.host, c.path, nil); got != c.want {
			t.Errorf("Host %q %s reached %q, want %q", c.host, c.path, got, c.want)
		}
	}
	if got := reach("mail.example.com", "/admin/ui/", map[string]string{"X-Forwarded-Host": "admin.example.com"}); got != "webmail" {
		t.Errorf("a forged X-Forwarded-Host reached %q, want webmail", got)
	}
	gw.adminHost = ""
	h = routeHandler(gw)
	if got := reach("admin.example.com", "/admin/ui/", nil); got != "webmail" {
		t.Errorf("with no admin host name the panel was reached (%q)", got)
	}
}

func startServeTestServer(t *testing.T, handler http.Handler, sub logging.Subsystem) *serve.Server {
	t.Helper()
	srv, err := serve.New("127.0.0.1:0", handler, &config.Config{}, logging.New(&noOpLogSink{}), sub, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if sErr := srv.Start(); sErr != nil {
			t.Logf("%s exit: %v", sub, sErr)
		}
	}()
	t.Cleanup(func() {
		if sErr := srv.Shutdown(context.Background()); sErr != nil {
			t.Logf("%s shutdown: %v", sub, sErr)
		}
	})
	return srv
}

func jmapWSEchoHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"jmap"}})
		if err != nil {
			return
		}
		defer func() {
			if cErr := c.CloseNow(); cErr != nil {
				t.Logf("ws server close: %v", cErr)
			}
		}()
		typ, msg, err := c.Read(r.Context())
		if err != nil {
			return
		}
		if wErr := c.Write(r.Context(), typ, append([]byte("echo:"), msg...)); wErr != nil {
			return
		}
		if cErr := c.Close(websocket.StatusNormalClosure, "bye"); cErr != nil {
			t.Logf("ws close: %v", cErr)
		}
	})
}

func TestGatewayProxiesJMAPWebSocketThroughServeChain(t *testing.T) {
	backendSrv := startServeTestServer(t, jmapWSEchoHandler(t), logging.JMAP)
	h := routeHandler(gatewaySettings{
		backendMapi: "http://127.0.0.1:1", backendEws: "http://127.0.0.1:1",
		backendActiveSync: "http://127.0.0.1:1", backendDav: "http://127.0.0.1:1",
		backendJmap:    "http://" + backendSrv.Addr().String(),
		backendWebmail: "http://127.0.0.1:1", backendMta: "http://127.0.0.1:1", backendAdmin: "http://127.0.0.1:1",
	})
	gwSrv := startServeTestServer(t, h, logging.Gateway)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, "ws://"+gwSrv.Addr().String()+"/jmap/ws", &websocket.DialOptions{
		Subprotocols: []string{"jmap"},
	})
	if err != nil {
		t.Fatalf("websocket.Dial failed: %v", err)
	}
	defer func() {
		if cErr := conn.CloseNow(); cErr != nil {
			t.Logf("client close: %v", cErr)
		}
	}()
	if resp.Header.Get("Sec-WebSocket-Protocol") != "jmap" {
		t.Fatalf("subprotocol = %q, want jmap", resp.Header.Get("Sec-WebSocket-Protocol"))
	}
	if wErr := conn.Write(ctx, websocket.MessageText, []byte(`{"@type":"Request"}`)); wErr != nil {
		t.Fatal(wErr)
	}
	typ, got, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(got) != `echo:{"@type":"Request"}` {
		t.Fatalf("ws read = (%v, %q, %v)", typ, string(got), err)
	}
}

type noOpLogSink struct{}

func (*noOpLogSink) Write(logging.Event) {}
