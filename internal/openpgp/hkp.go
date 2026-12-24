package openpgp

import (
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// HKPSearchKind identifies how a HKP search query should match stored keys.
type HKPSearchKind int

const (
	// HKPSearchText matches User IDs or email addresses case-insensitively.
	HKPSearchText HKPSearchKind = iota
	// HKPSearchHex matches an 8/16-hex key ID or 40-hex v4 fingerprint.
	HKPSearchHex
	// HKPSearchV3Unsupported represents a 32-hex v3 fingerprint query.
	HKPSearchV3Unsupported
)

// HKPSearchQuery is a parsed draft-shaw-openpgp-hkp-00 search parameter.
type HKPSearchQuery struct {
	Kind  HKPSearchKind
	Value string
}

// HKPKeyRecord carries the metadata required to render HKP get/index/vindex output.
type HKPKeyRecord struct {
	Armor      string
	Info       KeyInfo
	AlgoNumber uint8
	Expired    bool
	Disabled   bool
}

// BuildHKPRecord constructs an HKPKeyRecord from a validated public entity and armor.
func BuildHKPRecord(ent *openpgp.Entity, info KeyInfo, armorText string, now time.Time) HKPKeyRecord {
	var algo uint8
	if ent != nil && ent.PrimaryKey != nil {
		algo = uint8(ent.PrimaryKey.PubKeyAlgo)
	}
	expired := info.ExpiresAt != nil && now.After(*info.ExpiresAt)
	return HKPKeyRecord{
		Armor:      strings.TrimSpace(armorText) + "\n",
		Info:       info,
		AlgoNumber: algo,
		Expired:    expired,
	}
}

// ParseHKPSearch parses the HKP search query variable per draft-shaw-openpgp-hkp-00 §3.1.1.
func ParseHKPSearch(raw string) HKPSearchQuery {
	s := strings.TrimSpace(raw)
	if hexPart, ok := strings.CutPrefix(strings.ToLower(s), "0x"); ok && isAllHex(hexPart) {
		switch len(hexPart) {
		case 8, 16, 40:
			return HKPSearchQuery{Kind: HKPSearchHex, Value: strings.ToUpper(hexPart)}
		case 32:
			return HKPSearchQuery{Kind: HKPSearchV3Unsupported, Value: strings.ToUpper(hexPart)}
		}
	}
	return HKPSearchQuery{Kind: HKPSearchText, Value: strings.ToLower(s)}
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		if !isDigit && !isLower {
			return false
		}
	}
	return true
}

// MatchesHKPSearch reports whether info satisfies q (respecting exact mode).
func MatchesHKPSearch(info KeyInfo, q HKPSearchQuery, exact bool) bool {
	if q.Value == "" || q.Kind == HKPSearchV3Unsupported {
		return false
	}
	if q.Kind == HKPSearchHex {
		return strings.HasSuffix(strings.ToUpper(info.Fingerprint), q.Value)
	}
	for _, em := range info.Emails {
		low := strings.ToLower(em)
		if matchText(low, q.Value, exact) {
			return true
		}
	}
	for _, uid := range info.UserIDs {
		low := strings.ToLower(uid)
		if matchText(low, q.Value, exact) {
			return true
		}
	}
	return false
}

func matchText(haystack, needle string, exact bool) bool {
	if exact {
		return haystack == needle
	}
	return strings.Contains(haystack, needle)
}

// FormatHKPMachineIndex renders draft-shaw-openpgp-hkp-00 §5.2 machine-readable index output.
func FormatHKPMachineIndex(records []HKPKeyRecord) string {
	lines := make([]string, 0, 1+len(records)*2)
	lines = append(lines, "info:1:"+strconv.Itoa(len(records)))
	for _, r := range records {
		created := strconv.FormatInt(r.Info.CreatedAt.Unix(), 10)
		expires := ""
		if r.Info.ExpiresAt != nil {
			expires = strconv.FormatInt(r.Info.ExpiresAt.Unix(), 10)
		}
		flags := hkpFlags(r)
		lines = append(lines, strings.Join([]string{
			"pub", r.Info.Fingerprint, strconv.Itoa(int(r.AlgoNumber)),
			strconv.Itoa(r.Info.Bits), created, expires, flags,
		}, ":"))
		for _, uid := range r.Info.UserIDs {
			lines = append(lines, strings.Join([]string{
				"uid", escapeHKPUID(uid), created, expires, flags,
			}, ":"))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// FormatHKPHumanIndex renders a minimal HTML index safely escaping all user-controlled fields.
func FormatHKPHumanIndex(records []HKPKeyRecord, showFingerprint bool) string {
	lines := []string{
		`<!DOCTYPE html><html><head><meta charset="utf-8"><title>HKP Search Results</title></head><body><pre>`,
		fmt.Sprintf("Search results: %d key(s)", len(records)),
		"",
	}
	for _, r := range records {
		flags := hkpFlags(r)
		pubLine := fmt.Sprintf("pub  %s  %s/%d  %s", html.EscapeString(r.Info.KeyID), html.EscapeString(r.Info.Algorithm), r.Info.Bits, r.Info.CreatedAt.UTC().Format("2006-01-02"))
		if flags != "" {
			pubLine += " [" + flags + "]"
		}
		lines = append(lines, pubLine)
		if showFingerprint {
			lines = append(lines, "     Fingerprint: "+html.EscapeString(r.Info.Fingerprint))
		}
		for _, uid := range r.Info.UserIDs {
			lines = append(lines, "uid  "+html.EscapeString(uid))
		}
		lines = append(lines, "")
	}
	lines = append(lines, "</pre></body></html>")
	return strings.Join(lines, "\n") + "\n"
}

func hkpFlags(r HKPKeyRecord) string {
	out := make([]byte, 0, 3)
	if r.Info.Revoked {
		out = append(out, 'r')
	}
	if r.Disabled {
		out = append(out, 'd')
	}
	if r.Expired {
		out = append(out, 'e')
	}
	return string(out)
}

func escapeHKPUID(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == ':' || c == '%' {
			out = append(out, fmt.Sprintf("%%%02X", c)...)
			continue
		}
		out = append(out, c)
	}
	return string(out)
}
