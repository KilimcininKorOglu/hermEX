package dmarctools

import (
	"fmt"
	"strings"

	"hermex/internal/directory"
)

// RedactHeaders masks sensitive RFC 5322 header values in forensic ruf reports.
func RedactHeaders(raw string) string {
	if raw == "" {
		return ""
	}
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	masking := false
	for _, line := range lines {
		clean := strings.TrimRight(line, "\r")
		if masking && (strings.HasPrefix(clean, " ") || strings.HasPrefix(clean, "\t")) {
			continue
		}
		masking = false
		name, _, ok := strings.Cut(clean, ":")
		if ok && isSensitiveRUFHeader(name) {
			out = append(out, name+": [REDACTED]")
			masking = true
			continue
		}
		out = append(out, clean)
	}
	return strings.Join(out, "\r\n")
}

func isSensitiveRUFHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "subject", "to", "cc", "bcc", "reply-to", "authorization", "cookie", "set-cookie", "x-api-key":
		return true
	}
	return false
}

// BuildDMARCRecord renders the RFC 7489 _dmarc TXT record value for pol.
func BuildDMARCRecord(pol directory.DomainDMARCPolicy) string {
	parts := []string{"v=DMARC1", "p=" + valueOr(pol.P, "quarantine")}
	if sp := strings.TrimSpace(pol.SP); sp != "" {
		parts = append(parts, "sp="+sp)
	}
	if pol.Pct > 0 && pol.Pct < 100 {
		parts = append(parts, fmt.Sprintf("pct=%d", pol.Pct))
	}
	if pol.ADKIM == "s" {
		parts = append(parts, "adkim=s")
	}
	if pol.ASPF == "s" {
		parts = append(parts, "aspf=s")
	}
	return strings.Join(appendDMARCReportingURIs(parts, pol), "; ")
}

func appendDMARCReportingURIs(parts []string, pol directory.DomainDMARCPolicy) []string {
	if rua := defaultReportURI(pol.RUAURI, pol.Domain); rua != "" {
		parts = append(parts, "rua="+rua)
	}
	if !pol.RUFEnabled {
		return parts
	}
	if ruf := defaultReportURI(pol.RUFURI, pol.Domain); ruf != "" {
		parts = append(parts, "ruf="+ruf, "fo="+valueOr(pol.FO, "1"))
	}
	return parts
}

func defaultReportURI(raw, domain string) string {
	if s := strings.TrimSpace(raw); s != "" {
		return s
	}
	if d := strings.TrimSpace(domain); d != "" {
		return "mailto:postmaster@" + d
	}
	return ""
}

func valueOr(v, fallback string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return fallback
	}
	return s
}
