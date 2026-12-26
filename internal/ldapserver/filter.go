package ldapserver

import (
	"errors"
	"strings"
)

const maxFilterDepth = 16

type filterKind int

const (
	filterAnd filterKind = iota
	filterOr
	filterNot
	filterEq
	filterSubstr
	filterPresent
	filterGE
	filterLE
	filterApprox
)

type ldapFilter struct {
	kind     filterKind
	children []ldapFilter
	attr     string
	val      string
	initial  string
	anyParts []string
	final    string
}

func parseFilter(node berNode, depth int) (ldapFilter, error) {
	if depth > maxFilterDepth {
		return ldapFilter{}, errors.New("ldapserver: search filter nested too deeply")
	}
	switch node.tag {
	case 0xA0:
		return parseCompoundFilter(filterAnd, node, depth)
	case 0xA1:
		return parseCompoundFilter(filterOr, node, depth)
	case 0xA2:
		return parseNotFilter(node, depth)
	case 0x87:
		return ldapFilter{kind: filterPresent, attr: strings.ToLower(string(node.value))}, nil
	default:
		return parseMatchFilter(node)
	}
}

func parseMatchFilter(node berNode) (ldapFilter, error) {
	switch node.tag {
	case 0xA3:
		return parseAVAFilter(filterEq, node)
	case 0xA4:
		return parseSubstringsFilter(node)
	case 0xA5:
		return parseAVAFilter(filterGE, node)
	case 0xA6:
		return parseAVAFilter(filterLE, node)
	case 0xA8:
		return parseAVAFilter(filterApprox, node)
	default:
		return ldapFilter{}, errors.New("ldapserver: unsupported search filter")
	}
}

func parseCompoundFilter(kind filterKind, node berNode, depth int) (ldapFilter, error) {
	if len(node.items) == 0 {
		return ldapFilter{}, errors.New("ldapserver: empty compound filter")
	}
	children := make([]ldapFilter, 0, len(node.items))
	for _, ch := range node.items {
		parsed, err := parseFilter(ch, depth+1)
		if err != nil {
			return ldapFilter{}, err
		}
		children = append(children, parsed)
	}
	return ldapFilter{kind: kind, children: children}, nil
}

func parseNotFilter(node berNode, depth int) (ldapFilter, error) {
	if len(node.items) != 1 {
		return ldapFilter{}, errors.New("ldapserver: invalid NOT filter")
	}
	child, err := parseFilter(node.items[0], depth+1)
	if err != nil {
		return ldapFilter{}, err
	}
	return ldapFilter{kind: filterNot, children: []ldapFilter{child}}, nil
}

func parseAVAFilter(kind filterKind, node berNode) (ldapFilter, error) {
	if len(node.items) != 2 {
		return ldapFilter{}, errors.New("ldapserver: invalid attribute value assertion")
	}
	attr, err := node.items[0].asString()
	if err != nil {
		return ldapFilter{}, err
	}
	val, err := node.items[1].asString()
	if err != nil {
		return ldapFilter{}, err
	}
	return ldapFilter{kind: kind, attr: strings.ToLower(attr), val: val}, nil
}

func parseSubstringsFilter(node berNode) (ldapFilter, error) {
	if len(node.items) != 2 {
		return ldapFilter{}, errors.New("ldapserver: invalid substring filter")
	}
	attr, err := node.items[0].asString()
	if err != nil {
		return ldapFilter{}, err
	}
	f := ldapFilter{kind: filterSubstr, attr: strings.ToLower(attr)}
	for _, part := range node.items[1].items {
		applySubstringPart(&f, part)
	}
	return f, nil
}

func applySubstringPart(f *ldapFilter, part berNode) {
	s := string(part.value)
	switch part.tag {
	case 0x80:
		f.initial = s
	case 0x81:
		f.anyParts = append(f.anyParts, s)
	case 0x82:
		f.final = s
	}
}

func (f ldapFilter) matches(attrs map[string][]string) bool {
	switch f.kind {
	case filterAnd:
		return matchAnd(f.children, attrs)
	case filterOr:
		return matchOr(f.children, attrs)
	case filterNot:
		return len(f.children) == 1 && !f.children[0].matches(attrs)
	case filterPresent:
		return len(attrs[f.attr]) > 0
	case filterEq, filterApprox:
		return matchEq(attrs[f.attr], f.val)
	case filterSubstr:
		return matchSubstrList(attrs[f.attr], f)
	case filterGE:
		return matchOrder(attrs[f.attr], f.val, true)
	case filterLE:
		return matchOrder(attrs[f.attr], f.val, false)
	default:
		return false
	}
}

func matchAnd(children []ldapFilter, attrs map[string][]string) bool {
	for _, ch := range children {
		if !ch.matches(attrs) {
			return false
		}
	}
	return true
}

func matchOr(children []ldapFilter, attrs map[string][]string) bool {
	for _, ch := range children {
		if ch.matches(attrs) {
			return true
		}
	}
	return false
}

func matchEq(vals []string, want string) bool {
	for _, v := range vals {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func matchOrder(vals []string, bound string, ge bool) bool {
	lb := strings.ToLower(bound)
	for _, v := range vals {
		lv := strings.ToLower(v)
		if ge && lv >= lb {
			return true
		}
		if !ge && lv <= lb {
			return true
		}
	}
	return false
}

func matchSubstrList(vals []string, f ldapFilter) bool {
	for _, v := range vals {
		if matchSubstrOne(strings.ToLower(v), f) {
			return true
		}
	}
	return false
}

func matchSubstrOne(lv string, f ldapFilter) bool {
	if f.initial != "" {
		li := strings.ToLower(f.initial)
		if !strings.HasPrefix(lv, li) {
			return false
		}
		lv = lv[len(li):]
	}
	if f.final != "" {
		lf := strings.ToLower(f.final)
		if !strings.HasSuffix(lv, lf) {
			return false
		}
		lv = lv[:len(lv)-len(lf)]
	}
	for _, mid := range f.anyParts {
		lm := strings.ToLower(mid)
		idx := strings.Index(lv, lm)
		if idx < 0 {
			return false
		}
		lv = lv[idx+len(lm):]
	}
	return true
}
