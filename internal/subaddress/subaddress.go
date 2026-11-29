// Package subaddress implements RFC 5233 subaddressing (plus addressing)
// parsing and extraction.
package subaddress

import (
	"strings"
)

// Address represents the parsed result of an email address.
type Address struct {
	Base string // base address without detail tag (e.g. "user@domain")
	Tag  string // subaddress detail tag (e.g. "tag" in "user+tag@domain")
	OK   bool   // true if a valid subaddress delimiter was present
}

// Parse parses an email address into an Address structure.
// If the address contains no valid subaddress tag, Base is the original
// address and OK is false.
func Parse(raw string) Address {
	addr := strings.TrimSpace(raw)
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at >= len(addr)-1 {
		return Address{Base: addr, Tag: "", OK: false}
	}
	local := addr[:at]
	domain := addr[at+1:]
	baseLocal, detail, found := strings.Cut(local, "+")
	if !found || baseLocal == "" {
		return Address{Base: addr, Tag: "", OK: false}
	}
	return Address{
		Base: baseLocal + "@" + domain,
		Tag:  detail,
		OK:   true,
	}
}

// Is reports whether the address carries a valid subaddress tag.
func Is(address string) bool {
	return Parse(address).OK
}
