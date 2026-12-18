package scim

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxFilterDepth  = 16
	maxFilterTokens = 256
)

// Filter is a compiled RFC 7644 §3.4.2.2 filter expression.
type Filter interface {
	Match(resource map[string]any) (bool, *Error)
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokNumber
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
)

type filterToken struct {
	kind tokenKind
	val  string
}

// ParseFilter parses an RFC 7644 §3.4.2.2 filter string into a Filter AST.
func ParseFilter(raw string) (Filter, *Error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	tokens, err := tokenizeFilter(trimmed)
	if err != nil {
		return nil, err
	}
	p := &filterParser{tokens: tokens}
	expr, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "unexpected trailing token in filter")
	}
	return expr, nil
}

func tokenizeFilter(s string) ([]filterToken, *Error) {
	var out []filterToken
	for i := 0; i < len(s); {
		if len(out) >= maxFilterTokens {
			return nil, NewError(http.StatusBadRequest, "invalidFilter", "filter exceeds maximum token limit")
		}
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' {
			i++
			continue
		}
		tok, next, err := readFilterToken(s, i)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
		i = next
	}
	return out, nil
}

func readFilterToken(s string, i int) (filterToken, int, *Error) {
	switch s[i] {
	case '(':
		return filterToken{kind: tokLParen, val: "("}, i + 1, nil
	case ')':
		return filterToken{kind: tokRParen, val: ")"}, i + 1, nil
	case '[':
		return filterToken{kind: tokLBracket, val: "["}, i + 1, nil
	case ']':
		return filterToken{kind: tokRBracket, val: "]"}, i + 1, nil
	case '"':
		return readFilterString(s, i)
	default:
		return readFilterWord(s, i)
	}
}

func readFilterString(s string, start int) (filterToken, int, *Error) {
	buf := make([]byte, 0, 16)
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return filterToken{}, 0, NewError(http.StatusBadRequest, "invalidFilter", "unterminated escape in filter string")
			}
			i++
			buf = append(buf, s[i])
			continue
		}
		if s[i] == '"' {
			return filterToken{kind: tokString, val: string(buf)}, i + 1, nil
		}
		buf = append(buf, s[i])
	}
	return filterToken{}, 0, NewError(http.StatusBadRequest, "invalidFilter", "unterminated string in filter")
}

func readFilterWord(s string, start int) (filterToken, int, *Error) {
	i := start
	for i < len(s) && !isFilterDelim(s[i]) {
		i++
	}
	word := s[start:i]
	if word == "" {
		return filterToken{}, 0, NewError(http.StatusBadRequest, "invalidFilter", "unexpected character in filter")
	}
	if _, err := strconv.ParseFloat(word, 64); err == nil {
		return filterToken{kind: tokNumber, val: word}, i, nil
	}
	return filterToken{kind: tokIdent, val: word}, i, nil
}

func isFilterDelim(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' ||
		b == '(' || b == ')' || b == '[' || b == ']' || b == '"'
}

type filterParser struct {
	tokens []filterToken
	pos    int
}

func (p *filterParser) peek() filterToken {
	if p.pos >= len(p.tokens) {
		return filterToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *filterParser) next() filterToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *filterParser) parseOr(depth int) (Filter, *Error) {
	if depth > maxFilterDepth {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "filter nesting exceeds maximum depth")
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, rErr := p.parseAnd(depth + 1)
		if rErr != nil {
			return nil, rErr
		}
		left = logicExpr{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd(depth int) (Filter, *Error) {
	if depth > maxFilterDepth {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "filter nesting exceeds maximum depth")
	}
	left, err := p.parsePrimary(depth + 1)
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, rErr := p.parsePrimary(depth + 1)
		if rErr != nil {
			return nil, rErr
		}
		left = logicExpr{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *filterParser) parsePrimary(depth int) (Filter, *Error) {
	if depth > maxFilterDepth {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "filter nesting exceeds maximum depth")
	}
	tok := p.peek()
	if tok.kind == tokIdent && strings.EqualFold(tok.val, "not") {
		return p.parseNot(depth + 1)
	}
	if tok.kind == tokLParen {
		return p.parseGroup(depth + 1)
	}
	if tok.kind != tokIdent {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "expected attribute name in filter")
	}
	attr := p.next().val
	if p.peek().kind == tokLBracket {
		return p.parseValuePath(attr, depth+1)
	}
	return p.parseAttrExpr(attr)
}

func (p *filterParser) parseNot(depth int) (Filter, *Error) {
	p.next()
	if p.peek().kind != tokLParen {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "not operator requires parentheses")
	}
	inner, err := p.parseGroup(depth + 1)
	if err != nil {
		return nil, err
	}
	return notExpr{inner: inner}, nil
}

func (p *filterParser) parseGroup(depth int) (Filter, *Error) {
	p.next()
	inner, err := p.parseOr(depth + 1)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokRParen {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "missing closing parenthesis in filter")
	}
	p.next()
	return inner, nil
}

func (p *filterParser) parseValuePath(attr string, depth int) (Filter, *Error) {
	p.next()
	sub, err := p.parseOr(depth + 1)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokRBracket {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "missing closing bracket in valuePath filter")
	}
	p.next()
	return valuePathExpr{attr: attr, filter: sub}, nil
}

func (p *filterParser) parseAttrExpr(attr string) (Filter, *Error) {
	opTok := p.next()
	if opTok.kind != tokIdent {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "expected filter operator")
	}
	op := strings.ToLower(opTok.val)
	if op == "pr" {
		return attrExpr{attr: attr, op: op}, nil
	}
	if !isCompareOp(op) {
		return nil, NewError(http.StatusBadRequest, "invalidFilter", fmt.Sprintf("unsupported filter operator %q", opTok.val))
	}
	val, err := p.parseFilterValue()
	if err != nil {
		return nil, err
	}
	return attrExpr{attr: attr, op: op, val: val}, nil
}

func (p *filterParser) parseFilterValue() (any, *Error) {
	tok := p.next()
	switch tok.kind {
	case tokString:
		return tok.val, nil
	case tokNumber:
		n, err := strconv.ParseFloat(tok.val, 64)
		if err != nil {
			return nil, NewError(http.StatusBadRequest, "invalidFilter", "invalid numeric filter value")
		}
		return n, nil
	case tokIdent:
		return parseIdentLiteral(tok.val)
	default:
		return nil, NewError(http.StatusBadRequest, "invalidFilter", "expected comparison value in filter")
	}
}

func parseIdentLiteral(val string) (any, *Error) {
	switch strings.ToLower(val) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	default:
		return nil, NewError(http.StatusBadRequest, "invalidFilter", fmt.Sprintf("invalid filter value %q", val))
	}
}

func isCompareOp(op string) bool {
	switch op {
	case "eq", "ne", "co", "sw", "ew", "gt", "ge", "lt", "le":
		return true
	default:
		return false
	}
}

type logicExpr struct {
	op    string
	left  Filter
	right Filter
}

func (l logicExpr) Match(res map[string]any) (bool, *Error) {
	lv, err := l.left.Match(res)
	if err != nil {
		return false, err
	}
	if l.op == "and" && !lv {
		return false, nil
	}
	if l.op == "or" && lv {
		return true, nil
	}
	return l.right.Match(res)
}

type notExpr struct {
	inner Filter
}

func (n notExpr) Match(res map[string]any) (bool, *Error) {
	ok, err := n.inner.Match(res)
	if err != nil {
		return false, err
	}
	return !ok, nil
}

type valuePathExpr struct {
	attr   string
	filter Filter
}

func (v valuePathExpr) Match(res map[string]any) (bool, *Error) {
	val, ok := resolveAttrValue(res, v.attr)
	if !ok {
		return false, nil
	}
	list, isList := val.([]any)
	if !isList {
		m, isMap := val.(map[string]any)
		if !isMap {
			return false, nil
		}
		return v.filter.Match(m)
	}
	for idx := range list {
		item, isMap := list[idx].(map[string]any)
		if !isMap {
			continue
		}
		matched, err := v.filter.Match(item)
		if err != nil {
			return false, err
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}

type attrExpr struct {
	attr string
	op   string
	val  any
}

func (a attrExpr) Match(res map[string]any) (bool, *Error) {
	if isOrderingOp(a.op) {
		if _, isBool := a.val.(bool); isBool {
			return false, NewError(http.StatusBadRequest, "invalidFilter", "ordering operator is invalid for boolean attribute")
		}
	}
	cand, found := resolveAttrValue(res, a.attr)
	if a.op == "pr" {
		return isPresent(found, cand), nil
	}
	if !found {
		return a.op == "ne", nil
	}
	if list, isList := cand.([]any); isList {
		return matchSliceAttr(list, a.op, a.val)
	}
	return compareSingleAttr(cand, a.op, a.val)
}

func isOrderingOp(op string) bool {
	return op == "gt" || op == "ge" || op == "lt" || op == "le"
}

func isPresent(found bool, v any) bool {
	if !found || v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func matchSliceAttr(list []any, op string, target any) (bool, *Error) {
	if op == "ne" {
		for idx := range list {
			eq, err := compareSingleAttr(list[idx], "eq", target)
			if err != nil {
				return false, err
			}
			if eq {
				return false, nil
			}
		}
		return true, nil
	}
	for idx := range list {
		ok, err := compareSingleAttr(list[idx], op, target)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func compareSingleAttr(cand any, op string, target any) (bool, *Error) {
	if cand == nil || target == nil {
		return compareNull(cand, op, target), nil
	}
	if cb, ok := cand.(bool); ok {
		return compareBool(cb, op, target)
	}
	if cn, ok := asFloat(cand); ok {
		return compareNumber(cn, op, target)
	}
	if m, ok := cand.(map[string]any); ok {
		if mv, hasVal := m["value"]; hasVal {
			return compareSingleAttr(mv, op, target)
		}
	}
	return compareString(fmt.Sprint(cand), op, fmt.Sprint(target)), nil
}

func compareNull(cand any, op string, target any) bool {
	if op == "eq" {
		return cand == nil && target == nil
	}
	if op == "ne" {
		return cand != nil || target != nil
	}
	return false
}

func compareBool(cb bool, op string, target any) (bool, *Error) {
	if isOrderingOp(op) {
		return false, NewError(http.StatusBadRequest, "invalidFilter", "ordering operator is invalid for boolean attribute")
	}
	tb, ok := target.(bool)
	if !ok {
		if s, isStr := target.(string); isStr {
			if parsed, pErr := parseBoolString(s); pErr == nil {
				tb, ok = parsed, true
			}
		}
	}
	if !ok {
		return op == "ne", nil
	}
	if op == "eq" {
		return cb == tb, nil
	}
	if op == "ne" {
		return cb != tb, nil
	}
	return false, NewError(http.StatusBadRequest, "invalidFilter", "unsupported operator for boolean attribute")
}

func compareNumber(cn float64, op string, target any) (bool, *Error) {
	tn, ok := asFloat(target)
	if !ok {
		return compareString(strconv.FormatFloat(cn, 'f', -1, 64), op, fmt.Sprint(target)), nil
	}
	switch op {
	case "eq":
		return cn == tn, nil
	case "ne":
		return cn != tn, nil
	case "gt":
		return cn > tn, nil
	case "ge":
		return cn >= tn, nil
	case "lt":
		return cn < tn, nil
	case "le":
		return cn <= tn, nil
	default:
		return false, nil
	}
}

func compareString(cs, op, ts string) bool {
	lcs, lts := strings.ToLower(cs), strings.ToLower(ts)
	if isOrderingOp(op) {
		if cmp, ok := compareRFC3339(cs, ts); ok {
			return evalOrderCmp(cmp, op)
		}
		return evalOrderCmp(strings.Compare(lcs, lts), op)
	}
	switch op {
	case "eq":
		return lcs == lts
	case "ne":
		return lcs != lts
	case "co":
		return strings.Contains(lcs, lts)
	case "sw":
		return strings.HasPrefix(lcs, lts)
	case "ew":
		return strings.HasSuffix(lcs, lts)
	default:
		return false
	}
}

func compareRFC3339(a, b string) (int, bool) {
	ta, errA := time.Parse(time.RFC3339, a)
	tb, errB := time.Parse(time.RFC3339, b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return ta.Compare(tb), true
}

func evalOrderCmp(cmp int, op string) bool {
	switch op {
	case "gt":
		return cmp > 0
	case "ge":
		return cmp >= 0
	case "lt":
		return cmp < 0
	case "le":
		return cmp <= 0
	default:
		return false
	}
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	default:
		return 0, false
	}
}

func resolveAttrValue(res map[string]any, path string) (any, bool) {
	top, sub := splitAttrTop(path)
	_, val, ok := findMapKeyCI(res, top)
	if !ok {
		return nil, false
	}
	if sub == "" {
		return val, true
	}
	if m, isMap := val.(map[string]any); isMap {
		_, subVal, subOK := findMapKeyCI(m, sub)
		return subVal, subOK
	}
	if list, isList := val.([]any); isList {
		return collectSubValues(list, sub)
	}
	return nil, false
}

func collectSubValues(list []any, sub string) ([]any, bool) {
	var out []any
	for idx := range list {
		m, isMap := list[idx].(map[string]any)
		if !isMap {
			continue
		}
		if _, subVal, ok := findMapKeyCI(m, sub); ok {
			out = append(out, subVal)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func parseBoolString(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("not a boolean: %q", s)
	}
}
