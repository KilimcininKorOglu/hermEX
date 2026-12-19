package directory

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	maxDynamicExprBytes = 2048
	maxDynamicExprDepth = 16
	maxDynamicExprToks  = 128
)

// DynamicCandidate holds the directory attributes inspected when evaluating a
// dynamic distribution group's structured rules and optional filter expression.
type DynamicCandidate struct {
	Username   string
	Domain     string
	Department string
	Office     string
	Title      string
	Company    string
}

func (c DynamicCandidate) fieldValue(field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "department":
		return c.Department
	case "office":
		return c.Office
	case "title":
		return c.Title
	case "company":
		return c.Company
	case "domain":
		return c.Domain
	default:
		return ""
	}
}

type dynExprNode interface {
	eval(c DynamicCandidate) bool
}

type dynAndNode struct{ left, right dynExprNode }

func (n dynAndNode) eval(c DynamicCandidate) bool { return n.left.eval(c) && n.right.eval(c) }

type dynOrNode struct{ left, right dynExprNode }

func (n dynOrNode) eval(c DynamicCandidate) bool { return n.left.eval(c) || n.right.eval(c) }

type dynNotNode struct{ child dynExprNode }

func (n dynNotNode) eval(c DynamicCandidate) bool { return !n.child.eval(c) }

type dynCmpNode struct {
	field string
	op    string
	value string
}

func (n dynCmpNode) eval(c DynamicCandidate) bool {
	return matchDynamicOp(c.fieldValue(n.field), n.op, n.value)
}

func matchDynamicOp(actual, op, expected string) bool {
	a := strings.ToLower(strings.TrimSpace(actual))
	e := strings.ToLower(strings.TrimSpace(expected))
	if res, ok := matchDynamicEqOrLike(a, op, e); ok {
		return res
	}
	return matchDynamicSubstring(a, op, e)
}

func matchDynamicEqOrLike(a, op, e string) (bool, bool) {
	switch op {
	case "equals":
		return a == e, true
	case "not_equals":
		return a != e, true
	case "like":
		return matchWildcard(a, e), true
	case "not_like":
		return !matchWildcard(a, e), true
	default:
		return false, false
	}
}

func matchDynamicSubstring(a, op, e string) bool {
	switch op {
	case "contains":
		return e != "" && strings.Contains(a, e)
	case "not_contains":
		return e == "" || !strings.Contains(a, e)
	case "starts_with":
		return e != "" && strings.HasPrefix(a, e)
	default:
		return false
	}
}

func isWildcardRune(r rune) bool {
	return r == '*' || r == '%'
}

func matchWildcardStep(v, p []rune, vi, pi, starIdx, matchIdx int) (int, int, int, int, bool) {
	if pi < len(p) && p[pi] == v[vi] {
		return vi + 1, pi + 1, starIdx, matchIdx, true
	}
	if pi < len(p) && isWildcardRune(p[pi]) {
		return vi, pi + 1, pi, vi, true
	}
	if starIdx != -1 {
		return matchIdx + 1, starIdx + 1, starIdx, matchIdx + 1, true
	}
	return vi, pi, starIdx, matchIdx, false
}

// matchWildcard compares value against pattern supporting * and % as multi-char wildcards.
func matchWildcard(value, pattern string) bool {
	if pattern == "" {
		return value == ""
	}
	v, p := []rune(value), []rune(pattern)
	vi, pi, starIdx, matchIdx := 0, 0, -1, 0
	for vi < len(v) {
		var ok bool
		vi, pi, starIdx, matchIdx, ok = matchWildcardStep(v, p, vi, pi, starIdx, matchIdx)
		if !ok {
			return false
		}
	}
	for pi < len(p) && isWildcardRune(p[pi]) {
		pi++
	}
	return pi == len(p)
}

type dynTokKind int

const (
	dynTokEOF dynTokKind = iota
	dynTokLParen
	dynTokRParen
	dynTokIdent
	dynTokString
	dynTokOp
)

type dynTok struct {
	kind dynTokKind
	text string
}

// ParseDynamicFilterExpr parses an Exchange-style boolean filter expression into
// an executable AST. No SQL string concatenation is ever performed.
func ParseDynamicFilterExpr(expr string) (dynExprNode, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, nil
	}
	if len(trimmed) > maxDynamicExprBytes {
		return nil, fmt.Errorf("directory: dynamic filter expression exceeds %d bytes", maxDynamicExprBytes)
	}
	toks, err := tokenizeDynamicExpr(trimmed)
	if err != nil {
		return nil, err
	}
	p := &dynParser{toks: toks}
	node, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != dynTokEOF {
		return nil, fmt.Errorf("directory: unexpected token %q in dynamic filter expression", p.peek().text)
	}
	return node, nil
}

func tokenizeDynamicExpr(src string) ([]dynTok, error) {
	var out []dynTok
	i := 0
	for i < len(src) {
		if unicode.IsSpace(rune(src[i])) {
			i++
			continue
		}
		tok, next, err := readNextDynTok(src, i)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
		if len(out) > maxDynamicExprToks {
			return nil, fmt.Errorf("directory: dynamic filter expression exceeds %d tokens", maxDynamicExprToks)
		}
		i = next
	}
	return out, nil
}

func readNextDynTok(src string, i int) (dynTok, int, error) {
	ch := src[i]
	if ch == '(' {
		return dynTok{kind: dynTokLParen, text: "("}, i + 1, nil
	}
	if ch == ')' {
		return dynTok{kind: dynTokRParen, text: ")"}, i + 1, nil
	}
	if ch == '\'' || ch == '"' {
		return readDynQuoted(src, i)
	}
	if ch == '=' || ch == '!' || ch == '<' || ch == '>' {
		return readDynSymbolOp(src, i)
	}
	return readDynWord(src, i)
}

func readDynQuoted(src string, start int) (dynTok, int, error) {
	quote := src[start]
	var b strings.Builder
	i := start + 1
	for i < len(src) {
		ch := src[i]
		if ch == '\\' && i+1 < len(src) {
			if err := b.WriteByte(src[i+1]); err != nil {
				return dynTok{}, 0, err
			}
			i += 2
			continue
		}
		if ch == quote {
			return dynTok{kind: dynTokString, text: b.String()}, i + 1, nil
		}
		if err := b.WriteByte(ch); err != nil {
			return dynTok{}, 0, err
		}
		i++
	}
	return dynTok{}, 0, errors.New("directory: unterminated string literal in dynamic filter expression")
}

func readDynSymbolOp(src string, start int) (dynTok, int, error) {
	if start+1 < len(src) {
		two := src[start : start+2]
		if two == "==" || two == "!=" || two == "<>" {
			return dynTok{kind: dynTokOp, text: two}, start + 2, nil
		}
	}
	if src[start] == '=' {
		return dynTok{kind: dynTokOp, text: "="}, start + 1, nil
	}
	return dynTok{}, 0, fmt.Errorf("directory: unsupported operator near %q in dynamic filter expression", src[start:])
}

func readDynWord(src string, start int) (dynTok, int, error) {
	i := start
	for i < len(src) && isDynWordChar(src[i]) {
		i++
	}
	if i == start {
		return dynTok{}, 0, fmt.Errorf("directory: unexpected character %q in dynamic filter expression", src[start])
	}
	return dynTok{kind: dynTokIdent, text: src[start:i]}, i, nil
}

func isDynWordChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '_' || ch == '-' || ch == '.'
}

type dynParser struct {
	toks []dynTok
	pos  int
}

func (p *dynParser) peek() dynTok {
	if p.pos >= len(p.toks) {
		return dynTok{kind: dynTokEOF}
	}
	return p.toks[p.pos]
}

func (p *dynParser) next() dynTok {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *dynParser) parseOr(depth int) (dynExprNode, error) {
	if depth > maxDynamicExprDepth {
		return nil, fmt.Errorf("directory: dynamic filter expression exceeds nesting depth %d", maxDynamicExprDepth)
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for isDynKeyword(p.peek(), "or", "-or") {
		p.next()
		right, rErr := p.parseAnd(depth + 1)
		if rErr != nil {
			return nil, rErr
		}
		left = dynOrNode{left: left, right: right}
	}
	return left, nil
}

func (p *dynParser) parseAnd(depth int) (dynExprNode, error) {
	left, err := p.parseUnary(depth + 1)
	if err != nil {
		return nil, err
	}
	for isDynKeyword(p.peek(), "and", "-and") {
		p.next()
		right, rErr := p.parseUnary(depth + 1)
		if rErr != nil {
			return nil, rErr
		}
		left = dynAndNode{left: left, right: right}
	}
	return left, nil
}

func (p *dynParser) parseUnary(depth int) (dynExprNode, error) {
	if depth > maxDynamicExprDepth {
		return nil, fmt.Errorf("directory: dynamic filter expression exceeds nesting depth %d", maxDynamicExprDepth)
	}
	if isDynKeyword(p.peek(), "not", "-not") {
		p.next()
		child, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		return dynNotNode{child: child}, nil
	}
	return p.parsePrimary(depth)
}

func (p *dynParser) parsePrimary(depth int) (dynExprNode, error) {
	tok := p.peek()
	if tok.kind == dynTokLParen {
		p.next()
		node, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		if p.peek().kind != dynTokRParen {
			return nil, errors.New("directory: missing closing parenthesis in dynamic filter expression")
		}
		p.next()
		return node, nil
	}
	return p.parseComparison()
}

func (p *dynParser) parseComparison() (dynExprNode, error) {
	fieldTok := p.next()
	if fieldTok.kind != dynTokIdent {
		return nil, fmt.Errorf("directory: expected attribute name, got %q", fieldTok.text)
	}
	field := strings.ToLower(fieldTok.text)
	if !isValidDynamicField(field) {
		return nil, fmt.Errorf("directory: unknown dynamic filter field %q", fieldTok.text)
	}
	op, err := p.parseCmpOp()
	if err != nil {
		return nil, err
	}
	valTok := p.next()
	if valTok.kind != dynTokString && valTok.kind != dynTokIdent {
		return nil, fmt.Errorf("directory: expected string value for %q", field)
	}
	return dynCmpNode{field: field, op: op, value: valTok.text}, nil
}

func (p *dynParser) parseCmpOp() (string, error) {
	tok := p.next()
	if tok.kind == dynTokEOF {
		return "", errors.New("directory: expected comparison operator in dynamic filter expression")
	}
	low := strings.ToLower(tok.text)
	if low == "not" {
		return p.parseNegatedCmpOp()
	}
	return normalizeDynExprOp(low)
}

func (p *dynParser) parseNegatedCmpOp() (string, error) {
	second := strings.ToLower(p.next().text)
	switch second {
	case "contains":
		return "not_contains", nil
	case "like":
		return "not_like", nil
	default:
		return "", fmt.Errorf("directory: unsupported negated operator %q", second)
	}
}

func normalizeDynExprOp(op string) (string, error) {
	switch op {
	case "=", "==", "-eq":
		return "equals", nil
	case "!=", "<>", "-ne":
		return "not_equals", nil
	case "contains", "-contains":
		return "contains", nil
	case "-notcontains":
		return "not_contains", nil
	case "starts_with", "-startswith":
		return "starts_with", nil
	case "like", "-like":
		return "like", nil
	case "-notlike":
		return "not_like", nil
	default:
		return "", fmt.Errorf("directory: unsupported comparison operator %q", op)
	}
}

func isDynKeyword(tok dynTok, plain, dashed string) bool {
	if tok.kind != dynTokIdent {
		return false
	}
	low := strings.ToLower(tok.text)
	return low == plain || low == dashed
}
