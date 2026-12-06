package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type stubOAuthDomains struct {
	domains []directory.DomainInfo
	avail   bool
	req     bool
}

func (s stubOAuthDomains) ListDomains() ([]directory.DomainInfo, error) { return s.domains, nil }
func (s stubOAuthDomains) OAuthDomainStatus(string) (bool, bool)        { return s.avail, s.req }

func TestAutoconfigOAuth2ModesAndRoutes(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://autoconfig.oauth.test/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice@oauth.test", nil)
	rec := httptest.NewRecorder()
	h := withAutoconfig("mail.oauth.test", stubOAuthDomains{
		domains: []directory.DomainInfo{{ID: 1, Name: "oauth.test", Status: 0}},
		avail:   true,
		req:     true,
	}, nil, http.NotFoundHandler())
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "<authentication>OAuth2</authentication>") || strings.Contains(body, "password-cleartext") {
		t.Fatalf("require_oauth autoconfig = %d\n%s", rec.Code, body)
	}

	webStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte("webmail:" + r.URL.Path)); err != nil {
			t.Fatal(err)
		}
	}))
	defer webStub.Close()

	gw := gatewaySettings{backendWebmail: webStub.URL, backendMapi: "http://127.0.0.1:1", backendEws: "http://127.0.0.1:1", backendActiveSync: "http://127.0.0.1:1", backendDav: "http://127.0.0.1:1", backendJmap: "http://127.0.0.1:1", backendMta: "http://127.0.0.1:1"}
	handler := routeHandler(gw)
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/.well-known/jwks.json", "/oauth2/token"} {
		r := httptest.NewRequest(http.MethodGet, "https://mail.oauth.test"+p, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Body.String() != "webmail:"+p {
			t.Errorf("route %s = %d %q, want 200 webmail:%s", p, w.Code, w.Body.String(), p)
		}
	}
}
