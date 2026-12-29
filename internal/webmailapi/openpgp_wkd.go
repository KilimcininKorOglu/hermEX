package webmailapi

import (
	"net"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	pgplib "hermex/internal/openpgp"
)

type wkdDomainLister interface {
	ListDomains() ([]directory.DomainInfo, error)
	ListUsersInDomain(domainID int64) ([]directory.UserInfo, error)
}

func wkdHostDomain(host string) string {
	h := host
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if dom, ok := strings.CutPrefix(h, "openpgpkey."); ok {
		return dom
	}
	if dom, ok := strings.CutPrefix(h, "mail."); ok {
		return dom
	}
	return h
}

func (s *Server) handleWKD(w http.ResponseWriter, r *http.Request) {
	rel, ok := strings.CutPrefix(r.URL.Path, "/.well-known/openpgpkey/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	switch len(parts) {
	case 1:
		if parts[0] == "policy" {
			s.serveWKDPolicy(w, r, wkdHostDomain(r.Host))
			return
		}
	case 2:
		if parts[0] == "hu" {
			s.serveWKDKey(w, r, wkdHostDomain(r.Host), parts[1])
			return
		}
		if parts[1] == "policy" {
			s.serveWKDPolicy(w, r, strings.ToLower(parts[0]))
			return
		}
	case 3:
		if parts[1] == "hu" {
			s.serveWKDKey(w, r, strings.ToLower(parts[0]), parts[2])
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) lookupActiveWKDDomain(domain string) (directory.DomainInfo, wkdDomainLister, bool) {
	lister, ok := s.accounts.(wkdDomainLister)
	if !ok || domain == "" {
		return directory.DomainInfo{}, nil, false
	}
	domains, err := lister.ListDomains()
	if err != nil {
		logError("wkd-list-domains", err, logging.Fields{"domain": domain})
		return directory.DomainInfo{}, nil, false
	}
	byID := make(map[int64]directory.DomainInfo, len(domains))
	for _, d := range domains {
		if d.Status != 0 {
			continue
		}
		byID[d.ID] = d
		if d.WKDEnabled && strings.EqualFold(d.Name, domain) {
			return d, lister, true
		}
	}
	return s.lookupActiveWKDAliasDomain(domain, byID, lister)
}

func (s *Server) lookupActiveWKDAliasDomain(domain string, activeTargets map[int64]directory.DomainInfo, lister wkdDomainLister) (directory.DomainInfo, wkdDomainLister, bool) {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := s.accounts.(domainAliasLister)
	if !ok {
		return directory.DomainInfo{}, nil, false
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		logError("wkd-list-domain-aliases", err, logging.Fields{"domain": domain})
		return directory.DomainInfo{}, nil, false
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status == 0 && a.WKDEnabled && strings.EqualFold(a.AliasDomain, domain) {
			if target, active := activeTargets[a.TargetDomainID]; active {
				return target, lister, true
			}
		}
	}
	return directory.DomainInfo{}, nil, false
}

func (s *Server) serveWKDPolicy(w http.ResponseWriter, r *http.Request, domain string) {
	if _, _, ok := s.lookupActiveWKDDomain(domain); !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte("")); err != nil {
		logError("wkd-policy-write", err, logging.Fields{"domain": domain})
	}
}

func (s *Server) serveWKDKey(w http.ResponseWriter, r *http.Request, domain, hash string) {
	if !pgplib.ValidWKDHash(hash) {
		http.NotFound(w, r)
		return
	}
	if localQuery := strings.TrimSpace(r.URL.Query().Get("l")); localQuery != "" && pgplib.WKDHash(localQuery) != hash {
		http.NotFound(w, r)
		return
	}
	domInfo, lister, ok := s.lookupActiveWKDDomain(domain)
	if !ok {
		http.NotFound(w, r)
		return
	}
	bin := s.findWKDBinaryKey(lister, domInfo.ID, hash)
	if len(bin) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- binary OpenPGP public key served as octet-stream with nosniff
	if _, err := w.Write(bin); err != nil {
		logError("wkd-key-write", err, logging.Fields{"domain": domain})
	}
}

func (s *Server) findWKDBinaryKey(lister wkdDomainLister, domainID int64, hash string) []byte {
	users, err := lister.ListUsersInDomain(domainID)
	if err != nil {
		return nil
	}
	for _, u := range users {
		if bin := s.wkdBinaryKeyForUser(u, hash); len(bin) > 0 {
			return bin
		}
	}
	return nil
}

func (s *Server) wkdBinaryKeyForUser(u directory.UserInfo, hash string) []byte {
	if (u.Status & 15) != 0 {
		return nil
	}
	local, _, hasAt := strings.Cut(strings.ToLower(u.Username), "@")
	if !hasAt || pgplib.WKDHash(local) != hash {
		return nil
	}
	pub, ok := s.publishedOpenPGPKey(u.Username)
	if !ok {
		return nil
	}
	ent, info, err := pgplib.ParsePublicKey(pub)
	if err != nil || ent == nil || info.Revoked {
		return nil
	}
	bin, err := pgplib.ExportPublicBinary(ent)
	if err != nil {
		return nil
	}
	return bin
}
