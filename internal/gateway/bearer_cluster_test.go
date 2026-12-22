package gateway

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtractBearerRoutingHintAndGlobalPaths(t *testing.T) {
	payload, err := json.Marshal(map[string]string{"email": "Alice@OAuth.Test"})
	if err != nil {
		t.Fatal(err)
	}
	fakeJWT := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
	req := httptest.NewRequest(http.MethodGet, "/jmap/", nil)
	req.Header.Set("Authorization", "Bearer "+fakeJWT)
	if got := extractAuthUser(req, nil); got != "alice@oauth.test" {
		t.Fatalf("extractAuthUser(Bearer) = %q, want alice@oauth.test", got)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/jmap/", nil)
	reqBad.Header.Set("Authorization", "Bearer not-a-jwt")
	if got := extractAuthUser(reqBad, nil); got != "" {
		t.Fatalf("extractAuthUser(opaque) = %q, want empty", got)
	}

	for _, p := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/mcp/user",
		"/.well-known/openid-configuration",
		"/.well-known/jwks.json",
		"/oauth2/token",
	} {
		if !isSymmetricGlobalPath(p) {
			t.Errorf("isSymmetricGlobalPath(%q) = false, want true", p)
		}
	}
}
