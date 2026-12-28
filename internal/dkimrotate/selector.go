// Package dkimrotate implements scheduled DKIM key generation, DNS TXT
// propagation verification, atomic selector promotion, and grace-period retirement
// following RFC 6376 and RFC 5863 section 3.5.
package dkimrotate

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

// NextSelector chooses a unique RFC 6376 selector formatted as <prefix>-YYYYMM
// (with numeric suffix -2, -3, ... if an earlier key already used that label).
// Retired selectors are included in existing so they are never reused.
func NextSelector(prefix string, existing []directory.DKIMKeyInfo, now time.Time) string {
	base := normalizePrefix(prefix)
	ym := now.UTC().Format("200601")
	used := make(map[string]bool, len(existing))
	for i := range existing {
		used[strings.ToLower(strings.TrimSpace(existing[i].Selector))] = true
	}
	candidate := trimSelector(base+"-"+ym, "")
	if !used[candidate] {
		return candidate
	}
	for n := 2; n < 10000; n++ {
		suffix := fmt.Sprintf("-%d", n)
		alt := trimSelector(base+"-"+ym, suffix)
		if !used[alt] {
			return alt
		}
	}
	return trimSelector(base+"-"+ym, fmt.Sprintf("-%d", now.UTC().Unix()%100000))
}

// NextSelectorForKeyType produces an algorithm-tagged selector (<prefix>-<keyType>-YYYYMM)
// for dual-signing rotation so concurrent RSA and Ed25519 keys never collide.
func NextSelectorForKeyType(prefix, keyType string, existing []directory.DKIMKeyInfo, now time.Time) string {
	base := normalizePrefix(prefix)
	kt := strings.ToLower(strings.TrimSpace(keyType))
	if kt == "" {
		return NextSelector(base, existing, now)
	}
	return NextSelector(base+"-"+kt, existing, now)
}

func normalizePrefix(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return directory.DefaultDKIMRotationSelectorPrefix
	}
	if len(p) > 32 {
		p = p[:32]
	}
	return strings.Trim(p, "-")
}

func trimSelector(base, suffix string) string {
	maxBase := 63 - len(suffix)
	if maxBase < 1 {
		maxBase = 1
	}
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
	}
	return base + suffix
}
