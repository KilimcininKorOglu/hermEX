package webauthn

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ErrInvalidRP reports an HTTP Host header that cannot form a valid WebAuthn
// Relying Party ID or Origin (for example an empty host, raw IP address, or
// public suffix).
var ErrInvalidRP = errors.New("webauthn: invalid relying party host")

// RPConfig describes the WebAuthn Relying Party derived from an HTTP request.
type RPConfig struct {
	ID     string
	Name   string
	Origin string
}

// ResolveRP computes the registrable-domain (eTLD+1) RP ID and exact expected
// Origin directly from r.Host and TLS state. It never trusts X-Forwarded-Host or
// a client-supplied Origin header.
func ResolveRP(r *http.Request, secure bool, rpName string) (RPConfig, error) {
	if r == nil {
		return RPConfig{}, fmt.Errorf("%w: nil request", ErrInvalidRP)
	}
	hostport := strings.TrimSpace(r.Host)
	hostname, err := extractHostname(hostport)
	if err != nil {
		return RPConfig{}, err
	}
	rpID, err := effectiveRPID(hostname)
	if err != nil {
		return RPConfig{}, err
	}
	scheme := "https"
	if (hostname == "localhost" || strings.HasSuffix(hostname, ".localhost")) && !secure && r.TLS == nil {
		scheme = "http"
	}
	name := strings.TrimSpace(rpName)
	if name == "" {
		name = rpID
	}
	return RPConfig{
		ID:     rpID,
		Name:   name,
		Origin: scheme + "://" + strings.ToLower(hostport),
	}, nil
}

func extractHostname(hostport string) (string, error) {
	if hostport == "" {
		return "", fmt.Errorf("%w: empty Host", ErrInvalidRP)
	}
	host := hostport
	if strings.Contains(hostport, ":") {
		h, port, err := net.SplitHostPort(hostport)
		if err != nil || h == "" || port == "" {
			return "", fmt.Errorf("%w: malformed Host %q", ErrInvalidRP, hostport)
		}
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || net.ParseIP(host) != nil {
		return "", fmt.Errorf("%w: IP or empty host %q disallowed", ErrInvalidRP, hostport)
	}
	return host, nil
}

func effectiveRPID(host string) (string, error) {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost", nil
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRP, err)
	}
	return etld1, nil
}

// OriginMatchesRP checks that clientOrigin equals expectedOrigin and its
// hostname is rpID or a subdomain of rpID.
func OriginMatchesRP(clientOrigin, expectedOrigin, rpID string) bool {
	if clientOrigin == "" || expectedOrigin == "" || rpID == "" {
		return false
	}
	if !strings.EqualFold(clientOrigin, expectedOrigin) {
		return false
	}
	u, err := url.Parse(clientOrigin)
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	rp := strings.ToLower(rpID)
	return host == rp || strings.HasSuffix(host, "."+rp)
}
