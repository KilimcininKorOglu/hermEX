package webmailapi

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	pgplib "hermex/internal/openpgp"
)

// handleHKPAdd rejects HTTP key submission because this HKP endpoint is strictly
// read-only (draft-shaw-openpgp-hkp-00 §4 recommends 403 or 501, never 404).
func (s *Server) handleHKPAdd(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	if _, err := w.Write([]byte("HKP key submission is disabled (read-only keyserver).\n")); err != nil {
		logError("hkp-add-write", err, nil)
	}
}

// handleHKPLookup serves read-only OpenPGP HTTP Keyserver Protocol (HKP) queries
// at /pks/lookup and /.well-known/pks/lookup for active domains with hkp_enabled=true.
func (s *Server) handleHKPLookup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	op := strings.ToLower(strings.TrimSpace(q.Get("op")))
	search := strings.TrimSpace(q.Get("search"))
	if op != "get" && op != "index" && op != "vindex" {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	if search == "" {
		http.Error(w, "missing search parameter", http.StatusBadRequest)
		return
	}
	mr := hasHKPOption(q.Get("options"), "mr")
	exact := strings.EqualFold(strings.TrimSpace(q.Get("exact")), "on")
	showFP := strings.EqualFold(strings.TrimSpace(q.Get("fingerprint")), "on")
	parsed := pgplib.ParseHKPSearch(search)
	records := s.searchHKPKeys(r.Host, parsed, exact, op == "get")
	if len(records) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-cache")
	writeHKPResponse(w, op, mr, showFP, records)
}

func hasHKPOption(raw, opt string) bool {
	parts := strings.Split(strings.ToLower(raw), ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return slices.Contains(parts, strings.ToLower(opt))
}

func writeHKPResponse(w http.ResponseWriter, op string, mr, showFP bool, records []pgplib.HKPKeyRecord) {
	if op == "get" {
		blocks := make([]string, 0, len(records))
		for _, rec := range records {
			blocks = append(blocks, rec.Armor)
		}
		body := strings.Join(blocks, "")
		if mr {
			w.Header().Set("Content-Type", "application/pgp-keys")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte(body)); err != nil {
			logError("hkp-get-write", err, nil)
		}
		return
	}
	if mr {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		// #nosec G705 -- machine-readable HKP index served as text/plain with nosniff
		if _, err := w.Write([]byte(pgplib.FormatHKPMachineIndex(records))); err != nil {
			logError("hkp-mr-index-write", err, nil)
		}
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- FormatHKPHumanIndex escapes every user-controlled field with html.EscapeString
	if _, err := w.Write([]byte(pgplib.FormatHKPHumanIndex(records, showFP))); err != nil {
		logError("hkp-html-index-write", err, nil)
	}
}

func (s *Server) searchHKPKeys(host string, q pgplib.HKPSearchQuery, exact, excludeRevoked bool) []pgplib.HKPKeyRecord {
	lister, ok := s.accounts.(wkdDomainLister)
	if !ok || q.Kind == pgplib.HKPSearchV3Unsupported || q.Value == "" {
		return nil
	}
	domains, err := lister.ListDomains()
	if err != nil {
		logError("hkp-list-domains", err, logging.Fields{"host": host})
		return nil
	}
	targetDomains := filterHKPDomains(domains, host, q)
	now := time.Now().UTC()
	var out []pgplib.HKPKeyRecord
	for _, d := range targetDomains {
		out = append(out, s.collectDomainHKPKeys(lister, d.ID, q, exact, excludeRevoked, now)...)
	}
	return out
}

func filterHKPDomains(domains []directory.DomainInfo, host string, q pgplib.HKPSearchQuery) []directory.DomainInfo {
	hostDom := wkdHostDomain(host)
	var active []directory.DomainInfo
	for _, d := range domains {
		if d.Status == 0 && d.HKPEnabled {
			active = append(active, d)
		}
	}
	if q.Kind == pgplib.HKPSearchText && !strings.Contains(q.Value, "@") && hostDom != "" {
		for _, d := range active {
			if strings.EqualFold(d.Name, hostDom) {
				return []directory.DomainInfo{d}
			}
		}
	}
	return active
}

func (s *Server) collectDomainHKPKeys(lister wkdDomainLister, domainID int64, q pgplib.HKPSearchQuery, exact, excludeRevoked bool, now time.Time) []pgplib.HKPKeyRecord {
	users, err := lister.ListUsersInDomain(domainID)
	if err != nil {
		return nil
	}
	var out []pgplib.HKPKeyRecord
	for _, u := range users {
		if (u.Status & 15) != 0 {
			continue
		}
		pub, ok := s.publishedOpenPGPKey(u.Username)
		if !ok {
			continue
		}
		ent, info, err := pgplib.ParsePublicKey(pub)
		if err != nil || ent == nil {
			continue
		}
		if excludeRevoked && info.Revoked {
			continue
		}
		if !pgplib.MatchesHKPSearch(info, q, exact) {
			continue
		}
		out = append(out, pgplib.BuildHKPRecord(ent, info, pub, now))
	}
	return out
}
