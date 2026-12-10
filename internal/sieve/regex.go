package sieve

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	maxRegexPatternLen = 2048
	maxRegexSubjectLen = 1 << 20 // 1 MiB safety cap per match call
)

func compileSieveRegex(pattern, comparator string) (*regexp.Regexp, error) {
	if len(pattern) > maxRegexPatternLen {
		return nil, fmt.Errorf("regex pattern exceeds %d bytes", maxRegexPatternLen)
	}
	if _, err := regexp.CompilePOSIX(pattern); err != nil {
		return nil, fmt.Errorf("invalid POSIX regex %q: %w", pattern, err)
	}
	switch comparator {
	case "i;octet":
		return regexp.CompilePOSIX(pattern)
	case "i;ascii-casemap", "":
		re, err := regexp.Compile("(?i:" + pattern + ")")
		if err != nil {
			// Fallback to case-folded POSIX ERE when RE2 flag wrapping rejects valid POSIX ERE.
			return regexp.CompilePOSIX(asciiToLower(pattern))
		}
		return re, nil
	default:
		return nil, fmt.Errorf("comparator %q does not support :regex", comparator)
	}
}

func matchRegex(left, pattern, comparator string) (bool, []string, error) {
	if comparator == "i;ascii-numeric" {
		return false, nil, fmt.Errorf("comparator %q does not support :regex", comparator)
	}
	re, err := compileSieveRegex(pattern, comparator)
	if err != nil {
		return false, nil, err
	}
	subj := left
	if len(subj) > maxRegexSubjectLen {
		subj = subj[:maxRegexSubjectLen]
	}
	if comparator == "i;ascii-casemap" || comparator == "" {
		// Compare against POSIX-folded pattern transparently; RE2 (?i:) already handles case.
		if !strings.HasPrefix(re.String(), "(?i:") {
			subj = asciiToLower(subj)
		}
	}
	caps := re.FindStringSubmatch(subj)
	if caps == nil {
		return false, nil, nil
	}
	if len(caps) > 10 {
		caps = caps[:10]
	}
	return true, caps, nil
}

// quoteRegex escapes POSIX ERE metacharacters for RFC 5229 / draft-ietf-sieve-regex :quoteregex.
func quoteRegex(s string) string {
	const meta = `.[\()*+?{^$|`
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(meta, s[i]) >= 0 {
			b = append(b, '\\')
		}
		b = append(b, s[i])
	}
	return string(b)
}

func validateCompileTimeRegexArgs(line int, args []Arg, keysArg Arg) error {
	hasRegex, comp := scanRegexMatchOptions(args)
	if !hasRegex {
		return nil
	}
	if comp == "i;ascii-numeric" {
		return &CompileError{Line: line, Message: "comparator i;ascii-numeric does not support :regex"}
	}
	if !keysArg.IsConst {
		return nil
	}
	for _, pat := range argStrings(keysArg) {
		if _, err := compileSieveRegex(pat, comp); err != nil {
			return &CompileError{Line: line, Message: err.Error()}
		}
	}
	return nil
}

func scanRegexMatchOptions(args []Arg) (bool, string) {
	hasRegex := false
	comp := "i;ascii-casemap"
	for i := 0; i < len(args) && args[i].Kind == ArgTag; i++ {
		if args[i].Text == "regex" {
			hasRegex = true
		} else if args[i].Text == "comparator" && i+1 < len(args) {
			comp = strings.ToLower(args[i+1].Text)
			i++
		} else if tagTakesArg(args[i].Text) {
			i++
		}
	}
	return hasRegex, comp
}

func tagTakesArg(tag string) bool {
	switch tag {
	case "value", "count", "comparator", "index", "zone", "content", "handle", "header", "uniqueid", "seconds", "days", "subject", "from", "addresses", "flags", "specialuse":
		return true
	}
	return false
}
