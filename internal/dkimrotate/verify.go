package dkimrotate

import (
	"unicode"
	"unicode/utf8"

	"hermex/internal/dkimsign"
)

// VerifyPublishedDKIMTXT checks whether any TXT record published under
// <selector>._domainkey.<domain> contains the expected v=DKIM1 public key payload (p=).
// Empty p= values (revoked keys per RFC 6376 section 3.6.1) never match.
func VerifyPublishedDKIMTXT(records []string, expectedPublicTXT string) bool {
	wantKey := stripWhitespace(dkimsign.PublicKeyPayload(expectedPublicTXT))
	if wantKey == "" {
		return false
	}
	for _, rec := range records {
		gotKey := stripWhitespace(dkimsign.PublicKeyPayload(rec))
		if gotKey != "" && gotKey == wantKey {
			return true
		}
	}
	return false
}

func stripWhitespace(s string) string {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if !unicode.IsSpace(r) {
			out = utf8.AppendRune(out, r)
		}
	}
	return string(out)
}
