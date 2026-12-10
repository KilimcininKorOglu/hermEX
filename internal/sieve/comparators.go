package sieve

import (
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

type matchSpec struct {
	comparator string
	matchType  string
	relOp      string
}

func comparePair(spec matchSpec, left, right string) (bool, []string, error) {
	switch spec.matchType {
	case "is":
		cmp, ok, err := compareByCollation(spec.comparator, left, right)
		return ok && cmp == 0, nil, err
	case "contains":
		return containsByCollation(spec.comparator, left, right)
	case "matches":
		matched, caps := wildcardMatch(left, right, spec.comparator == "i;octet")
		return matched, caps, nil
	case "regex":
		return matchRegex(left, right, spec.comparator)
	case "value":
		return evalRelational(spec.comparator, spec.relOp, left, right)
	default:
		return false, nil, fmt.Errorf("unsupported match type %q", spec.matchType)
	}
}

func compareByCollation(comp, left, right string) (int, bool, error) {
	switch comp {
	case "i;octet":
		return strings.Compare(left, right), true, nil
	case "i;ascii-casemap", "":
		return strings.Compare(asciiToLower(left), asciiToLower(right)), true, nil
	case "i;ascii-numeric":
		ln, lok := parseASCIINumeric(left)
		rn, rok := parseASCIINumeric(right)
		if !lok && !rok {
			return 0, true, nil
		}
		if !lok {
			return 1, true, nil
		}
		if !rok {
			return -1, true, nil
		}
		return ln.Cmp(rn), true, nil
	default:
		return 0, false, fmt.Errorf("unsupported comparator %q", comp)
	}
}

func containsByCollation(comp, haystack, needle string) (bool, []string, error) {
	switch comp {
	case "i;octet":
		return strings.Contains(haystack, needle), nil, nil
	case "i;ascii-casemap", "":
		return strings.Contains(asciiToLower(haystack), asciiToLower(needle)), nil, nil
	default:
		return false, nil, fmt.Errorf("comparator %q does not support :contains", comp)
	}
}

func evalRelational(comp, op, left, right string) (bool, []string, error) {
	cmp, ok, err := compareByCollation(comp, left, right)
	if err != nil || !ok {
		return false, nil, err
	}
	switch op {
	case "gt":
		return cmp > 0, nil, nil
	case "ge":
		return cmp >= 0, nil, nil
	case "lt":
		return cmp < 0, nil, nil
	case "le":
		return cmp <= 0, nil, nil
	case "eq":
		return cmp == 0, nil, nil
	case "ne":
		return cmp != 0, nil, nil
	default:
		return false, nil, fmt.Errorf("invalid relational operator %q", op)
	}
}

// parseASCIINumeric reads RFC 4790 §9.1 unsigned decimal integer prefix.
func parseASCIINumeric(s string) (*big.Int, bool) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return nil, false
	}
	v, ok := new(big.Int).SetString(s[:end], 10)
	return v, ok
}

func asciiToLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

type patTok struct {
	kind byte // 0=literal rune, '*', '?'
	r    rune
}

func parseWildcardPattern(pattern string) []patTok {
	var toks []patTok
	esc := false
	for _, r := range pattern {
		if esc {
			toks = append(toks, patTok{r: r})
			esc = false
			continue
		}
		if r == '\\' {
			esc = true
			continue
		}
		if r == '*' || r == '?' {
			toks = append(toks, patTok{kind: byte(r)})
			continue
		}
		toks = append(toks, patTok{r: r})
	}
	if esc {
		toks = append(toks, patTok{r: '\\'})
	}
	return toks
}

// wildcardMatch performs RFC 5228 §2.7.1 / RFC 5229 §3.2 non-greedy pattern matching
// returning full match in captures[0] and each wildcard capture in captures[1..N].
func wildcardMatch(text, pattern string, caseSensitive bool) (bool, []string) {
	runes := []rune(text)
	toks := parseWildcardPattern(pattern)
	caps := make([]string, countWildcards(toks))
	if matchRunes(runes, 0, toks, 0, caseSensitive, caps, 0) {
		return true, append([]string{text}, caps...)
	}
	return false, nil
}

func countWildcards(toks []patTok) int {
	n := 0
	for _, t := range toks {
		if t.kind == '*' || t.kind == '?' {
			n++
		}
	}
	return n
}

func matchRunes(runes []rune, ri int, toks []patTok, ti int, cs bool, caps []string, ci int) bool {
	if ti == len(toks) {
		return ri == len(runes)
	}
	pt := toks[ti]
	switch pt.kind {
	case '*':
		for k := ri; k <= len(runes); k++ {
			if matchRunes(runes, k, toks, ti+1, cs, caps, ci+1) {
				caps[ci] = string(runes[ri:k])
				return true
			}
		}
		return false
	case '?':
		if ri >= len(runes) {
			return false
		}
		if matchRunes(runes, ri+1, toks, ti+1, cs, caps, ci+1) {
			caps[ci] = string(runes[ri : ri+1])
			return true
		}
		return false
	default:
		if ri >= len(runes) || !runeEq(runes[ri], pt.r, cs) {
			return false
		}
		return matchRunes(runes, ri+1, toks, ti+1, cs, caps, ci)
	}
}

func runeEq(a, b rune, caseSensitive bool) bool {
	if caseSensitive || a == b {
		return a == b
	}
	if a < 128 && b < 128 {
		return unicode.ToLower(a) == unicode.ToLower(b)
	}
	return false
}
