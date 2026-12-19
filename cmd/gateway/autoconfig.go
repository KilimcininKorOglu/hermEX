package main

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

type domainLister interface {
	ListDomains() ([]directory.DomainInfo, error)
}

type oauthStatusLookup interface {
	OAuthDomainStatus(domain string) (available, required bool)
}

type mailServerAd struct {
	Type       string   `xml:"type,attr"`
	Hostname   string   `xml:"hostname"`
	Port       int      `xml:"port"`
	SocketType string   `xml:"socketType"`
	Username   string   `xml:"username"`
	Auth       []string `xml:"authentication"`
}

// The two locations a mail client fetches its account configuration from
// (Thunderbird autoconfig, "clientConfig" version 1.1): the autoconfig.<domain>
// host and the well-known path on the mail domain itself.
const (
	autoconfigPath          = "/mail/config-v1.1.xml"
	autoconfigWellKnownPath = "/.well-known/autoconfig/mail/config-v1.1.xml"
)

type clientConfig struct {
	XMLName  xml.Name      `xml:"clientConfig"`
	Version  string        `xml:"version,attr"`
	Provider emailProvider `xml:"emailProvider"`
}

type emailProvider struct {
	ID          string         `xml:"id,attr"`
	Domain      string         `xml:"domain"`
	DisplayName string         `xml:"displayName"`
	ShortName   string         `xml:"displayShortName"`
	Incoming    []mailServerAd `xml:"incomingServer"`
	Outgoing    []mailServerAd `xml:"outgoingServer"`
}

// withAutoconfig answers the mail-client autoconfiguration request locally and
// passes every other request to next. It answers only for an active local
// domain, so the server never advertises itself for a domain it does not host.
func withAutoconfig(hostname string, dir domainLister, logger *logging.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != autoconfigPath && r.URL.Path != autoconfigWellKnownPath {
			next.ServeHTTP(w, r)
			return
		}
		domain := autoconfigDomain(r)
		if domain == "" {
			http.Error(w, "no configuration", http.StatusNotFound)
			return
		}
		hosted, targetDom, err := resolveActiveAutoconfigDomain(dir, domain)
		if err != nil {
			logger.Emit(logging.Event{Level: logging.LevelError, Subsystem: logging.Gateway,
				Name: "autoconfig.failed", RemoteAddr: serve.ClientAddr(r), Err: err.Error()})
			http.Error(w, "autoconfig unavailable", http.StatusInternalServerError)
			return
		}
		if !hosted {
			http.Error(w, "no configuration", http.StatusNotFound)
			return
		}
		auths := autoconfigAuthModes(dir, targetDom)
		if err := writeClientConfig(w, hostname, domain, auths); err != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Gateway,
				Name: "autoconfig.write.fail", RemoteAddr: serve.ClientAddr(r), Err: err.Error()})
		}
	})
}

// autoconfigDomain picks the domain the client asks about: the part after the
// last '@' of the emailaddress parameter, else the Host minus a leading
// "autoconfig." label. The result is lower case; "" means none could be found.
func autoconfigDomain(r *http.Request) string {
	if addr := r.URL.Query().Get("emailaddress"); addr != "" {
		if i := strings.LastIndexByte(addr, '@'); i >= 0 {
			return strings.ToLower(addr[i+1:])
		}
		return ""
	}
	host := normalizeHost(r.Host)
	return strings.TrimPrefix(host, "autoconfig.")
}

func resolveAutoconfigAlias(dir domainLister, activeTargets map[int64]string, domain string) (bool, string, error) {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := dir.(domainAliasLister)
	if !ok {
		return false, "", nil
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		return false, "", err
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status == 0 && strings.EqualFold(a.AliasDomain, domain) {
			if target, active := activeTargets[a.TargetDomainID]; active {
				return true, target, nil
			}
		}
	}
	return false, "", nil
}

func resolveActiveAutoconfigDomain(dir domainLister, domain string) (bool, string, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return false, "", err
	}
	activeTargets := map[int64]string{}
	for _, d := range domains {
		if d.Status != 0 {
			continue
		}
		activeTargets[d.ID] = d.Name
		if strings.EqualFold(d.Name, domain) {
			return true, d.Name, nil
		}
	}
	return resolveAutoconfigAlias(dir, activeTargets, domain)
}

func autoconfigAuthModes(dir domainLister, domain string) []string {
	oa, ok := dir.(oauthStatusLookup)
	if !ok {
		return []string{"password-cleartext"}
	}
	avail, req := oa.OAuthDomainStatus(domain)
	if !avail {
		return []string{"password-cleartext"}
	}
	if req {
		return []string{"OAuth2"}
	}
	return []string{"OAuth2", "password-cleartext"}
}

func writeClientConfig(w http.ResponseWriter, hostname, domain string, authModes []string) error {
	if len(authModes) == 0 {
		authModes = []string{"password-cleartext"}
	}
	server := func(typ string, port int, socket string) mailServerAd {
		return mailServerAd{Type: typ, Hostname: hostname, Port: port, SocketType: socket,
			Username: "%EMAILADDRESS%", Auth: authModes}
	}
	cfg := clientConfig{Version: "1.1", Provider: emailProvider{
		ID: domain, Domain: domain, DisplayName: domain, ShortName: domain,
		Incoming: []mailServerAd{server("imap", 993, "SSL"), server("pop3", 995, "SSL")},
		Outgoing: []mailServerAd{server("smtp", 465, "SSL"), server("smtp", 587, "STARTTLS")},
	}}
	out, err := xml.MarshalIndent(cfg, "", "  ")
	if err != nil {
		http.Error(w, "autoconfig unavailable", http.StatusInternalServerError)
		return fmt.Errorf("build the autoconfig document: %w", err)
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	if _, err := w.Write(append([]byte(xml.Header), out...)); err != nil {
		return fmt.Errorf("write the autoconfig document: %w", err)
	}
	return nil
}
