package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/securitytxt"
	"hermex/internal/serve"
)

type securityTxtDirectory interface {
	GetSecurityTxtPolicy(domainID int64) (directory.SecurityTxtPolicy, bool, error)
	GetSecurityTxtSigningSecrets(domainID int64) (directory.SecurityTxtSigningSecrets, bool, error)
	ListDomains() ([]directory.DomainInfo, error)
}

type securityTxtCache struct {
	mu      sync.RWMutex
	entries map[string][]byte
}

func newSecurityTxtCache() *securityTxtCache {
	return &securityTxtCache{entries: map[string][]byte{}}
}

func (c *securityTxtCache) get(key string) ([]byte, bool) {
	c.mu.RLock()
	val, ok := c.entries[key]
	c.mu.RUnlock()
	return val, ok
}

func (c *securityTxtCache) put(key string, val []byte) {
	c.mu.Lock()
	if len(c.entries) >= 256 {
		c.entries = map[string][]byte{}
	}
	c.entries[key] = val
	c.mu.Unlock()
}

// withSecurityTxt serves RFC 9116 /.well-known/security.txt, legacy /security.txt
// redirect, and /.well-known/security-pgp-key.asc directly at the TLS front door.
func withSecurityTxt(cfg *config.Config, dir securityTxtDirectory, logger *logging.Logger, next http.Handler) http.Handler {
	cache := newSecurityTxtCache()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p != securitytxt.WellKnownPath && p != securitytxt.LegacyPath && p != securitytxt.PublicKeyPath {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		handleSecurityTxtRequest(w, r, cfg, dir, logger, cache)
	})
}

func handleSecurityTxtRequest(
	w http.ResponseWriter,
	r *http.Request,
	cfg *config.Config,
	dir securityTxtDirectory,
	logger *logging.Logger,
	cache *securityTxtCache,
) {
	host := normalizeHost(r.Host)
	pol, found, err := resolveSecurityTxtForHost(cfg, dir, host)
	if err != nil {
		securityTxtUnavailable(w, r, logger, err)
		return
	}
	if !found || !pol.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == securitytxt.LegacyPath {
		http.Redirect(w, r, securitytxt.WellKnownPath, http.StatusMovedPermanently)
		return
	}
	if r.URL.Path == securitytxt.PublicKeyPath {
		serveSecurityTxtPublicKey(w, r, logger, pol)
		return
	}
	serveSecurityTxtBody(w, r, dir, logger, cache, host, pol)
}

func resolveSecurityTxtForHost(cfg *config.Config, dir securityTxtDirectory, host string) (directory.SecurityTxtPolicy, bool, error) {
	if host == "" {
		return directory.SecurityTxtPolicy{}, false, nil
	}
	domID, isHosted, err := matchHostedDomainID(dir, host)
	if err != nil {
		return directory.SecurityTxtPolicy{}, false, err
	}
	if isHosted {
		override, found, oErr := dir.GetSecurityTxtPolicy(domID)
		if oErr != nil {
			return directory.SecurityTxtPolicy{}, false, oErr
		}
		if found {
			return override, true, nil
		}
		return dir.GetSecurityTxtPolicy(0)
	}
	if isServerSecurityHost(cfg, host) {
		return dir.GetSecurityTxtPolicy(0)
	}
	return directory.SecurityTxtPolicy{}, false, nil
}

func isServerSecurityHost(cfg *config.Config, host string) bool {
	if cfg == nil {
		return false
	}
	if cfg.Hostname != "" && strings.EqualFold(normalizeHost(cfg.Hostname), host) {
		return true
	}
	return cfg.AdminHostname != "" && strings.EqualFold(normalizeHost(cfg.AdminHostname), host)
}

func matchHostedDomainID(dir securityTxtDirectory, host string) (int64, bool, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return 0, false, err
	}
	activeIDs := map[int64]bool{}
	for i := range domains {
		d := domains[i]
		if d.Status != 0 {
			continue
		}
		activeIDs[d.ID] = true
		if strings.EqualFold(d.Name, host) {
			return d.ID, true, nil
		}
	}
	return matchHostedAliasDomainID(dir, activeIDs, host)
}

func matchHostedAliasDomainID(dir securityTxtDirectory, activeIDs map[int64]bool, host string) (int64, bool, error) {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := dir.(domainAliasLister)
	if !ok {
		return 0, false, nil
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		return 0, false, err
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status == 0 && activeIDs[a.TargetDomainID] && strings.EqualFold(a.AliasDomain, host) {
			return a.TargetDomainID, true, nil
		}
	}
	return 0, false, nil
}

func serveSecurityTxtPublicKey(w http.ResponseWriter, r *http.Request, logger *logging.Logger, pol directory.SecurityTxtPolicy) {
	key := strings.TrimSpace(pol.PGPPublicKey)
	if key == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		return
	}
	if n, err := io.WriteString(w, key+"\n"); err != nil || n < 0 {
		logSecurityTxtWriteErr(r, logger, "security_txt.key_write.fail", err)
	}
}

func serveSecurityTxtBody(
	w http.ResponseWriter,
	r *http.Request,
	dir securityTxtDirectory,
	logger *logging.Logger,
	cache *securityTxtCache,
	host string,
	pol directory.SecurityTxtPolicy,
) {
	doc := pol.ToDocument()
	if securitytxt.IsExpired(doc, time.Now().UTC()) {
		if logger != nil {
			logger.Emit(logging.Event{
				Level: logging.LevelWarn, Subsystem: logging.Gateway,
				Name: "security_txt.expired", RemoteAddr: serve.ClientAddr(r),
				Fields: logging.Fields{"host": host, "domain_id": pol.DomainID},
			})
		}
		http.NotFound(w, r)
		return
	}
	body, err := renderCachedSecurityTxt(dir, cache, host, pol, doc)
	if err != nil {
		securityTxtUnavailable(w, r, logger, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		return
	}
	if n, writeErr := w.Write(body); writeErr != nil || n < 0 {
		logSecurityTxtWriteErr(r, logger, "security_txt.write.fail", writeErr)
	}
}

func renderCachedSecurityTxt(
	dir securityTxtDirectory,
	cache *securityTxtCache,
	host string,
	pol directory.SecurityTxtPolicy,
	doc securitytxt.Document,
) ([]byte, error) {
	cacheKey := fmt.Sprintf("%d|%s|%d|%s", pol.DomainID, host, pol.UpdatedAt, pol.PGPFingerprint)
	if cached, ok := cache.get(cacheKey); ok {
		return cached, nil
	}
	var privArmor, pass string
	if doc.SignMode == securitytxt.SignModeManaged {
		secrets, found, err := dir.GetSecurityTxtSigningSecrets(pol.DomainID)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("security.txt signing key missing for domain_id=%d", pol.DomainID)
		}
		privArmor = secrets.PrivateKeyArmor
		pass = secrets.Passphrase
	}
	body, err := securitytxt.RenderAndSignWithArmor(doc, host, privArmor, pass, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	cache.put(cacheKey, body)
	return body, nil
}

func securityTxtUnavailable(w http.ResponseWriter, r *http.Request, logger *logging.Logger, err error) {
	if logger != nil {
		logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.Gateway,
			Name: "security_txt.failed", RemoteAddr: serve.ClientAddr(r), Err: err.Error(),
		})
	}
	http.Error(w, "security.txt unavailable", http.StatusInternalServerError)
}

func logSecurityTxtWriteErr(r *http.Request, logger *logging.Logger, name string, err error) {
	if logger == nil || err == nil {
		return
	}
	logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.Gateway,
		Name: name, RemoteAddr: serve.ClientAddr(r), Err: err.Error(),
	})
}
