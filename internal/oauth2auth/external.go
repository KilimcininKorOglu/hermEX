package oauth2auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	externalCacheTTL = 5 * time.Minute
	maxMetadataBytes = 256 << 10
)

// JWK represents one public JSON Web Key from an external or built-in JWKS.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
}

type cachedJWKS struct {
	fetchedAt time.Time
	keys      map[string]crypto.PublicKey
	all       []crypto.PublicKey
}

type jwksCache struct {
	http          *http.Client
	allowInternal bool
	mu            sync.RWMutex
	oidc          map[string]oidcDiscovery
	jwks          map[string]cachedJWKS
}

func newJWKSCache(allowInternal bool) *jwksCache {
	tr := http.DefaultTransport
	if !allowInternal {
		tr = &http.Transport{DialContext: ssrfguard.GuardedDial(false)}
	}
	return &jwksCache{
		http:          &http.Client{Timeout: 8 * time.Second, Transport: tr},
		allowInternal: allowInternal,
		oidc:          make(map[string]oidcDiscovery),
		jwks:          make(map[string]cachedJWKS),
	}
}

func (c *jwksCache) validateExternalURL(raw string) error {
	return ssrfguard.ValidateURL(raw, c.allowInternal)
}

func (c *jwksCache) resolveJWKSURI(ctx context.Context, p directory.OAuthProvider) (string, error) {
	if strings.TrimSpace(p.JWKSURI) != "" {
		return strings.TrimSpace(p.JWKSURI), nil
	}
	if p.ProviderType != "oidc" {
		return "", nil
	}
	disc, err := c.fetchDiscovery(ctx, p.Issuer)
	if err != nil {
		return "", err
	}
	return disc.JWKSURI, nil
}

func (c *jwksCache) fetchDiscovery(ctx context.Context, issuer string) (oidcDiscovery, error) {
	c.mu.RLock()
	if d, ok := c.oidc[issuer]; ok {
		c.mu.RUnlock()
		return d, nil
	}
	c.mu.RUnlock()

	discURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	if err := c.validateExternalURL(discURL); err != nil {
		return oidcDiscovery{}, err
	}
	var disc oidcDiscovery
	if err := c.getJSON(ctx, discURL, &disc); err != nil {
		return oidcDiscovery{}, err
	}
	c.mu.Lock()
	c.oidc[issuer] = disc
	c.mu.Unlock()
	return disc, nil
}

func (c *jwksCache) getKey(ctx context.Context, jwksURI, kid string) (crypto.PublicKey, []crypto.PublicKey, error) {
	c.mu.RLock()
	entry, ok := c.jwks[jwksURI]
	c.mu.RUnlock()
	now := time.Now()
	if ok && now.Sub(entry.fetchedAt) < externalCacheTTL {
		if k, found := entry.keys[kid]; found {
			return k, entry.all, nil
		}
		if kid == "" && len(entry.all) > 0 {
			return nil, entry.all, nil
		}
	}
	if err := c.refreshJWKS(ctx, jwksURI); err != nil {
		return nil, nil, err
	}
	c.mu.RLock()
	entry = c.jwks[jwksURI]
	c.mu.RUnlock()
	return entry.keys[kid], entry.all, nil
}

func (c *jwksCache) refreshJWKS(ctx context.Context, jwksURI string) error {
	if err := c.validateExternalURL(jwksURI); err != nil {
		return err
	}
	var set struct {
		Keys []JWK `json:"keys"`
	}
	if err := c.getJSON(ctx, jwksURI, &set); err != nil {
		return err
	}
	parsed := cachedJWKS{fetchedAt: time.Now(), keys: make(map[string]crypto.PublicKey)}
	for _, k := range set.Keys {
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		if k.Kid != "" {
			parsed.keys[k.Kid] = pub
		}
		parsed.all = append(parsed.all, pub)
	}
	if len(parsed.all) == 0 {
		return errors.New("oauth2auth: JWKS returned no usable keys")
	}
	c.mu.Lock()
	c.jwks[jwksURI] = parsed
	c.mu.Unlock()
	return nil
}

func closeResponseBody(body io.Closer, errp *error) {
	if cerr := body.Close(); cerr != nil && *errp == nil {
		*errp = cerr
	}
}

func (c *jwksCache) getJSON(ctx context.Context, rawURL string, dst any) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer closeResponseBody(resp.Body, &err)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oauth2auth: metadata HTTP %d from %s", resp.StatusCode, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

func (c *jwksCache) introspect(ctx context.Context, p directory.OAuthProvider, token string) (claims jwt.MapClaims, err error) {
	ep := strings.TrimSpace(p.IntrospectionEndpoint)
	if ep == "" {
		return nil, errors.New("oauth2auth: no introspection endpoint configured")
	}
	if err = c.validateExternalURL(ep); err != nil {
		return nil, err
	}
	req, err := buildIntrospectRequest(ctx, ep, p, token)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer closeResponseBody(resp.Body, &err)
	return parseIntrospectResponse(resp)
}

func buildIntrospectRequest(ctx context.Context, ep string, p directory.OAuthProvider, token string) (*http.Request, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.ClientID != "" || p.ClientSecret != "" {
		req.SetBasicAuth(p.ClientID, p.ClientSecret)
	}
	return req, nil
}

func parseIntrospectResponse(resp *http.Response) (jwt.MapClaims, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth2auth: introspection HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
	if err != nil {
		return nil, err
	}
	var claims jwt.MapClaims
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, err
	}
	if active, ok := claims["active"].(bool); !ok || !active {
		return nil, errors.New("oauth2auth: introspected token is inactive")
	}
	return claims, nil
}

// ParseJWKPublicKey decodes an RSA, EC, or OKP (Ed25519) JSON Web Key.
func ParseJWKPublicKey(k JWK) (crypto.PublicKey, error) {
	return parseJWKPublicKey(k)
}

func parseJWKPublicKey(k JWK) (crypto.PublicKey, error) {
	switch strings.ToUpper(k.Kty) {
	case "RSA":
		return parseRSAJWK(k)
	case "EC":
		return parseECJWK(k)
	case "OKP":
		return parseOKPJWK(k)
	default:
		return nil, errors.New("unsupported JWK kty")
	}
}

func parseRSAJWK(k JWK) (crypto.PublicKey, error) {
	nBytes, errN := base64.RawURLEncoding.DecodeString(k.N)
	eBytes, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(nBytes) == 0 || len(eBytes) == 0 {
		return nil, errors.New("invalid RSA JWK")
	}
	eInt := new(big.Int).SetBytes(eBytes)
	if !eInt.IsInt64() || eInt.Int64() <= 1 {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(eInt.Int64())}, nil
}

func parseOKPJWK(k JWK) (crypto.PublicKey, error) {
	if k.Crv != "Ed25519" {
		return nil, errors.New("unsupported OKP curve")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 JWK")
	}
	return ed25519.PublicKey(raw), nil
}

func parseECJWK(k JWK) (crypto.PublicKey, error) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, errors.New("unsupported EC curve")
	}
	xb, errX := base64.RawURLEncoding.DecodeString(k.X)
	yb, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil {
		return nil, errors.New("invalid EC coordinates")
	}
	coordLen := (curve.Params().BitSize + 7) / 8
	if len(xb) == 0 || len(yb) == 0 || len(xb) > coordLen || len(yb) > coordLen {
		return nil, errors.New("invalid EC coordinate length")
	}
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1+coordLen-len(xb):1+coordLen], xb)
	copy(uncompressed[1+2*coordLen-len(yb):], yb)
	return ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
}
