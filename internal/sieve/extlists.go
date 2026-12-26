package sieve

import (
	"fmt"
	"net/url"
	"strings"
)

const sieveURNPrefix = "urn:ietf:params:sieve:"

// NormalizeExtListURI expands the RFC 6134 §2.5 ":" shorthand prefix into
// "urn:ietf:params:sieve:", validates that the result is an absolute urn: or
// tag: URI, and normalizes reserved "addrbook:default" case-insensitively.
func NormalizeExtListURI(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00 \t") {
		return "", false
	}
	if strings.HasPrefix(trimmed, ":") {
		trimmed = sieveURNPrefix + trimmed[1:]
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Opaque == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "urn" && scheme != "tag" {
		return "", false
	}
	if scheme == "urn" {
		return normalizeURNExtList(u.Opaque)
	}
	return "tag:" + u.Opaque, true
}

func normalizeURNExtList(opaque string) (string, bool) {
	decoded, derr := url.PathUnescape(opaque)
	if derr != nil {
		return "", false
	}
	if strings.EqualFold(decoded, "ietf:params:sieve:addrbook:default") {
		return sieveURNPrefix + "addrbook:default", true
	}
	const abPrefix = "ietf:params:sieve:addrbook:"
	if strings.HasPrefix(strings.ToLower(decoded), abPrefix) {
		name := decoded[len(abPrefix):]
		if name == "" {
			return "", false
		}
		return sieveURNPrefix + "addrbook:" + name, true
	}
	return "urn:" + decoded, true
}

func (sc *Script) validateValidExtList(t Test) error {
	return sc.validateSingleListTest(t, "extlists")
}

func (st *evalState) evalValidExtList(args []Arg) (bool, error) {
	names, err := st.expandList(argStrings(args[0]))
	if err != nil {
		return false, err
	}
	if len(names) == 0 {
		return false, nil
	}
	for _, raw := range names {
		norm, ok := NormalizeExtListURI(raw)
		if !ok {
			return false, nil
		}
		if st.in.ExtLists != nil {
			valid, verr := st.in.ExtLists.ValidExtList(norm)
			if verr != nil || !valid {
				return false, verr
			}
		} else if norm != sieveURNPrefix+"addrbook:default" {
			return false, nil
		}
	}
	return true, nil
}

func (st *evalState) matchExtListValues(vals, listURIs []string) (bool, error) {
	if st.in.ExtLists == nil {
		return false, nil
	}
	for _, raw := range listURIs {
		norm, ok := NormalizeExtListURI(raw)
		if !ok {
			return false, fmt.Errorf("invalid external list URI %q", raw)
		}
		valid, verr := st.in.ExtLists.ValidExtList(norm)
		if verr != nil {
			return false, verr
		}
		if !valid {
			return false, nil
		}
		for _, val := range vals {
			hit, err := st.in.ExtLists.ListContains(norm, val)
			if err != nil {
				return false, err
			}
			if hit {
				return true, nil
			}
		}
	}
	return false, nil
}

func (st *evalState) execRedirectList(isCopy bool, rawURI string) error {
	if st.in.ExtLists == nil {
		return fmt.Errorf("external list lookup unavailable for redirect :list")
	}
	uri, err := st.expand(rawURI)
	if err != nil {
		return err
	}
	norm, ok := NormalizeExtListURI(uri)
	if !ok {
		return fmt.Errorf("invalid external list URI %q", uri)
	}
	members, err := st.in.ExtLists.ListMembers(norm)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return fmt.Errorf("external list %q resolved to no addresses", norm)
	}
	return st.appendRedirectTargets(members, isCopy)
}

func (st *evalState) appendRedirectTargets(members []string, isCopy bool) error {
	for _, raw := range members {
		addr := strings.TrimSpace(raw)
		if !validateSieveEmailAddr(addr) {
			return fmt.Errorf("invalid redirect :list member %q", addr)
		}
		st.redirects++
		if st.redirects > st.maxRedirects {
			return fmt.Errorf("redirect limit %d exceeded", st.maxRedirects)
		}
		if !isCopy {
			st.out.ImplicitKeep = false
		}
		st.out.Redirects = append(st.out.Redirects, RedirectAction{Address: addr, IsCopy: isCopy})
	}
	return nil
}
