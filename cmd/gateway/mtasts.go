package main

import (
	"io"
	"net/http"
	"strings"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mtasts"
	"hermex/internal/serve"
)

// mtastsDirectory is the slice of the directory the MTA-STS policy handler reads: the
// publishing settings and the domain list (to confirm a request is for an active
// local domain). *directory.SQLDirectory satisfies it.
type mtastsDirectory interface {
	GetMTASTSSettings() (directory.MTASTSSettings, bool, error)
	ListDomains() ([]directory.DomainInfo, error)
}

// mtastsPolicyPath is the well-known location a sending MTA fetches an MTA-STS policy
// from (RFC 8461 §3.3), under the per-domain policy host mta-sts.<domain>.
const mtastsPolicyPath = "/.well-known/mta-sts.txt"

// withMTASTS wraps next so a request to an MTA-STS policy host, Host mta-sts.<domain>
// for the well-known policy path, is answered locally with this server's published
// policy, while every other request is proxied to a backend. Publishing MTA-STS means
// serving this file over HTTPS, and the gateway is the TLS front door, so it is where
// the policy is served. A per-request directory failure answers 5xx rather than
// panicking, consistent with the front door's resilience model, and the failure is
// recorded so the operator sees why senders are getting no policy.
func withMTASTS(cfg *config.Config, dir mtastsDirectory, logger *logging.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if i := strings.IndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
		domain, isPolicyHost := strings.CutPrefix(strings.ToLower(host), "mta-sts.")
		if !isPolicyHost || r.URL.Path != mtastsPolicyPath {
			next.ServeHTTP(w, r)
			return
		}
		serveMTASTSPolicy(w, r, cfg, dir, logger, domain)
	})
}

// mtastsUnavailable records a directory failure, with the client address the
// front door resolved, and answers 500 without the error's detail.
func mtastsUnavailable(w http.ResponseWriter, r *http.Request, logger *logging.Logger, err error) {
	logger.Emit(logging.Event{
		Level:      logging.LevelError,
		Subsystem:  logging.Gateway,
		Name:       "mtasts.policy_failed",
		RemoteAddr: serve.ClientAddr(r),
		Err:        err.Error(),
	})
	http.Error(w, "mta-sts unavailable", http.StatusInternalServerError)
}

// serveMTASTSPolicy writes the published MTA-STS policy for domain, or 404 when
// publishing is disabled or domain is not an active local domain. The policy's single
// mx is this server's hostname, the MX target every domain's mail routes to, and the
// mode and max_age come from the operator's settings.
func serveMTASTSPolicy(w http.ResponseWriter, r *http.Request, cfg *config.Config, dir mtastsDirectory, logger *logging.Logger, domain string) {
	settings, _, err := dir.GetMTASTSSettings()
	if err != nil {
		mtastsUnavailable(w, r, logger, err)
		return
	}
	if !settings.Enabled {
		http.Error(w, "no MTA-STS policy", http.StatusNotFound)
		return
	}
	domains, err := dir.ListDomains()
	if err != nil {
		mtastsUnavailable(w, r, logger, err)
		return
	}
	if !isDomainMTASTSActive(dir, domains, domain) {
		http.Error(w, "no MTA-STS policy", http.StatusNotFound)
		return
	}
	policy := mtasts.Policy{
		Mode:   mtasts.Mode(settings.Mode),
		MX:     []string{cfg.Hostname},
		MaxAge: settings.MaxAge,
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// A sender caches the policy itself for max_age and re-fetches when the
	// _mta-sts id changes (RFC 8461 §3.3). An HTTP cache in between that answered
	// that re-fetch with the old body would pin the sender to the old policy under
	// the new id, so every fetch must reach this server.
	w.Header().Set("Cache-Control", "no-cache")
	// Final response body; a write failure means the client is gone, so it is
	// recorded rather than answered.
	if bytesWritten, writeErr := io.WriteString(w, mtasts.Build(policy)); writeErr != nil || bytesWritten < 0 {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Gateway,
			Name: "mtasts.write.fail", RemoteAddr: serve.ClientAddr(r), Err: writeErr.Error()})
	}
}

func isAliasMTASTSActive(dir mtastsDirectory, activeIDs map[int64]bool, domain string) bool {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := dir.(domainAliasLister)
	if !ok {
		return false
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		return false
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status == 0 && a.MTASTSEnabled && activeIDs[a.TargetDomainID] && strings.EqualFold(a.AliasDomain, domain) {
			return true
		}
	}
	return false
}

func isDomainMTASTSActive(dir mtastsDirectory, domains []directory.DomainInfo, domain string) bool {
	activeIDs := map[int64]bool{}
	for idx := range domains {
		d := domains[idx]
		if d.Status != 0 {
			continue
		}
		activeIDs[d.ID] = true
		if strings.EqualFold(d.Name, domain) && d.MTASTSEnabled {
			return true
		}
	}
	return isAliasMTASTSActive(dir, activeIDs, domain)
}
