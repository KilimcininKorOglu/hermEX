package imap

import (
	"fmt"
	"strconv"
	"strings"
)

// partialRange represents an RFC 9394 PARTIAL index window over 1-based
// ordered matches (positive from start, negative from end).
type partialRange struct {
	lo, hi  int
	fromEnd bool
	raw     string
}

// parsePartialRange parses "<nz>:<nz>" or "-<nz>:-<nz>" per RFC 9394 §4.
// Order is normalized (lo <= hi), while the original token text stays in raw.
func parsePartialRange(raw string) (partialRange, error) {
	left, right, ok := strings.Cut(raw, ":")
	if !ok || left == "" || right == "" || strings.Contains(right, ":") {
		return partialRange{}, fmt.Errorf("%w: invalid PARTIAL range %q", errProtocol, raw)
	}
	a, negA, err := parsePartialBound(left)
	if err != nil {
		return partialRange{}, err
	}
	b, negB, err := parsePartialBound(right)
	if err != nil {
		return partialRange{}, err
	}
	if negA != negB {
		return partialRange{}, fmt.Errorf("%w: mixed sign in PARTIAL range %q", errProtocol, raw)
	}
	if a > b {
		a, b = b, a
	}
	return partialRange{lo: a, hi: b, fromEnd: negA, raw: raw}, nil
}

func parsePartialBound(s string) (val int, neg bool, err error) {
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	if s == "" || !allDigits(s) {
		return 0, false, fmt.Errorf("%w: invalid PARTIAL bound %q", errProtocol, s)
	}
	n, convErr := strconv.Atoi(s)
	if convErr != nil || n <= 0 {
		return 0, false, fmt.Errorf("%w: invalid PARTIAL bound %q", errProtocol, s)
	}
	return n, neg, nil
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// slicePartial returns the matching sub-slice in ascending mailbox order.
func slicePartial[T any](items []T, pr partialRange) []T {
	n := len(items)
	if n == 0 || pr.lo <= 0 {
		return nil
	}
	if !pr.fromEnd {
		start := pr.lo - 1
		if start >= n {
			return nil
		}
		end := min(pr.hi, n)
		return items[start:end]
	}
	start := max(0, n-pr.hi)
	end := n - pr.lo + 1
	if end <= 0 || start >= end {
		return nil
	}
	return items[start:end]
}
