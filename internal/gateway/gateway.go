// Package gateway is the hermEX single-FQDN front door. It reverse-proxies each
// request to a backend daemon chosen by the longest matching path prefix, so a
// client (Outlook, a browser, a phone) reaches autodiscover, EWS, MAPI/HTTP,
// RPC/HTTP, ActiveSync, DAV and webmail through one host. TLS is terminated by
// the caller (serve.ListenAndServe); the gateway forwards to the backends on the
// internal network, plaintext, or HTTPS with verification skipped on that internal
// hop when the backends present self-signed certificates, and passes the
// Authorization header through for the backends to authenticate.
package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"hermex/internal/observability"
	"hermex/internal/serve"
)

// Route maps a path prefix (matched case-insensitively) to a backend base URL.
// The prefix "/" is the catch-all default.
type Route struct {
	Prefix string
	Target string // backend base URL, e.g. http://mapi:8080
}

// Handler builds the reverse-proxy front door. Each request is routed to the
// backend whose prefix is the longest case-insensitive match for the request
// path; an unmatched path (no "/" default supplied) yields 502. It errors if a
// target URL cannot be parsed or no routes are given.
func Handler(routes []Route) (http.Handler, error) {
	if len(routes) == 0 {
		return nil, fmt.Errorf("gateway: no routes")
	}
	type compiled struct {
		prefix string
		proxy  *httputil.ReverseProxy
	}
	compiledRoutes := make([]compiled, 0, len(routes))
	// Backends share one transport. When TLS is terminated end-to-end they present
	// self-signed certificates on the internal network, so verification is skipped on
	// the gateway→backend hop (the external hop to the client stays verified).
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- gateway to backend internal hop presents self-signed certs, the external hop to the client stays verified
	for _, r := range routes {
		p, err := compileProxyRoute(r, transport)
		if err != nil {
			return nil, err
		}
		compiledRoutes = append(compiledRoutes, compiled{strings.ToLower(r.Prefix), p})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := strings.ToLower(req.URL.Path)
		best, bestLen := -1, -1
		for i, c := range compiledRoutes {
			if strings.HasPrefix(path, c.prefix) && len(c.prefix) > bestLen {
				best, bestLen = i, len(c.prefix)
			}
		}
		if best < 0 {
			writeGatewayError(w, req, http.StatusBadGateway,
				"Not available here",
				"No service is configured to answer this address.")
			return
		}
		compiledRoutes[best].proxy.ServeHTTP(&strictCSPResponseWriter{ResponseWriter: w}, markGatewayRequestID(w, req))
	}), nil
}

type gatewayRequestIDKey struct{}

func markGatewayRequestID(w http.ResponseWriter, req *http.Request) *http.Request {
	if w.Header().Get("X-Request-Id") == "" {
		return req
	}
	return req.WithContext(context.WithValue(req.Context(), gatewayRequestIDKey{}, true))
}

func dropProxiedRequestIDIfOwned(res *http.Response) {
	if res == nil || res.Request == nil {
		return
	}
	if owned, ok := res.Request.Context().Value(gatewayRequestIDKey{}).(bool); ok && owned {
		res.Header.Del("X-Request-Id")
	}
}

const internalStrictCSPHeader = "X-Hermex-Internal-Strict-CSP"

type strictCSPResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *strictCSPResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		if val := w.Header().Get(internalStrictCSPHeader); val != "" {
			w.Header().Del(internalStrictCSPHeader)
			w.Header().Set("Content-Security-Policy", val)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *strictCSPResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *strictCSPResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func sanitizeProxiedSecurityHeaders(h http.Header) {
	h.Del(internalStrictCSPHeader)
	h.Del("Reporting-Endpoints")
	h.Del("NEL")
	strict, hasStrict := serve.StrictSandboxCSP(h)
	serve.StripSecurityHeaders(h)
	if hasStrict {
		h.Set(internalStrictCSPHeader, strict)
	}
}

func compileProxyRoute(r Route, transport *http.Transport) (*httputil.ReverseProxy, error) {
	u, err := url.Parse(r.Target)
	if err != nil {
		return nil, fmt.Errorf("gateway: target %q: %w", r.Target, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("gateway: target %q must be an absolute URL", r.Target)
	}
	prefix := strings.ToLower(r.Prefix)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.SetXForwarded()
			if xff := pr.In.Header.Get("X-Forwarded-For"); xff != "" {
				pr.Out.Header.Set("X-Forwarded-For", xff)
			}
			pr.Out.Host = pr.In.Host
			observability.InjectHTTPHeaders(pr.In.Context(), pr.Out.Header)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			sanitizeProxiedSecurityHeaders(res.Header)
			dropProxiedRequestIDIfOwned(res)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, _ error) {
			observability.RecordGatewayUpstreamError(prefix)
			writeGatewayError(w, req, http.StatusServiceUnavailable,
				"Service unavailable",
				"This service is temporarily unreachable. Please try again in a moment.")
		},
	}
	return proxy, nil
}
