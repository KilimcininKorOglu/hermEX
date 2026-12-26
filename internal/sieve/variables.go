package sieve

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

func (st *evalState) expand(s string) (string, error) {
	if !st.requires["variables"] || !strings.Contains(s, "${") {
		return s, nil
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			rep, adv, ok, err := st.lookupVarRef(s[i:])
			if err != nil {
				return "", err
			}
			if ok {
				b = append(b, rep...)
				i += adv
				continue
			}
		}
		b = append(b, s[i])
		i++
	}
	return string(b), nil
}

func (st *evalState) expandList(list []string) ([]string, error) {
	out := make([]string, len(list))
	for i, s := range list {
		v, err := st.expand(s)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (st *evalState) lookupVarRef(rest string) (rep string, adv int, ok bool, err error) {
	end := strings.IndexByte(rest[2:], '}')
	if end < 0 {
		return "", 0, false, nil
	}
	name := rest[2 : 2+end]
	if !validVarRefSyntax(name) {
		return "", 0, false, nil
	}
	if allDigits(name) {
		return st.lookupMatchVar(name, 2+end+1), 2 + end + 1, true, nil
	}
	val, err := st.readNamedVar(name)
	if err != nil {
		return "", 0, false, err
	}
	return val, 2 + end + 1, true, nil
}

func (st *evalState) lookupMatchVar(name string, adv int) string {
	idx, perr := strconv.Atoi(name)
	if perr != nil || idx < 0 || idx >= len(st.matchVars) {
		return ""
	}
	return st.matchVars[idx]
}

func (st *evalState) readNamedVar(name string) (string, error) {
	low := strings.ToLower(name)
	if strings.Contains(low, ".") {
		ident, isGlobal := parseGlobalVarName(low)
		if !isGlobal || !st.requires["include"] {
			return "", fmt.Errorf("unknown variable namespace %q", name)
		}
		return st.globalVars[ident], nil
	}
	if st.globalDeclared[low] {
		return st.globalVars[low], nil
	}
	return st.vars[low], nil
}

func parseGlobalVarName(name string) (string, bool) {
	low := strings.ToLower(name)
	if !strings.HasPrefix(low, "global.") {
		return "", false
	}
	ident := low[len("global."):]
	if ident == "" || strings.Contains(ident, ".") || !isValidIdent(ident) {
		return "", false
	}
	return ident, true
}

func isValidSetTarget(name string, allowGlobal bool) bool {
	if isValidIdent(name) {
		return true
	}
	if !allowGlobal {
		return false
	}
	_, ok := parseGlobalVarName(name)
	return ok
}

func validVarRefSyntax(name string) bool {
	if name == "" {
		return false
	}
	if allDigits(name) {
		return true
	}
	parts := strings.Split(name, ".")
	for i, part := range parts {
		if part == "" {
			return false
		}
		if i == len(parts)-1 && allDigits(part) {
			return false
		}
		if !isValidIdent(part) {
			return false
		}
	}
	return true
}

func isValidIdent(s string) bool {
	if s == "" || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentCont(s[i]) {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type setModifiers struct {
	caseAll    string // lower | upper
	caseFirst  string // lowerfirst | upperfirst
	quote      bool
	quoteRegex bool
	encodeURL  bool
	length     bool
}

func applySetModifiers(val string, m setModifiers) string {
	switch m.caseAll {
	case "lower":
		val = asciiToLower(val)
	case "upper":
		val = asciiToUpper(val)
	}
	switch m.caseFirst {
	case "lowerfirst":
		val = lowerFirstASCII(val)
	case "upperfirst":
		val = upperFirstASCII(val)
	}
	if m.quote {
		val = quoteWildcard(val)
	}
	if m.quoteRegex {
		val = quoteRegex(val)
	}
	if m.encodeURL {
		val = encodeURL(val)
	}
	if m.length {
		val = strconv.Itoa(utf8.RuneCountInString(val))
	}
	return val
}

func asciiToUpper(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func lowerFirstASCII(s string) string {
	if len(s) > 0 && s[0] >= 'A' && s[0] <= 'Z' {
		return string(s[0]+'a'-'A') + s[1:]
	}
	return s
}

func upperFirstASCII(s string) string {
	if len(s) > 0 && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]+'A'-'a') + s[1:]
	}
	return s
}

func quoteWildcard(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '*' || s[i] == '?' || s[i] == '\\' {
			b = append(b, '\\')
		}
		b = append(b, s[i])
	}
	return string(b)
}
