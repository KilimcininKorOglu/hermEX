package kql

import (
	"fmt"
	"strconv"
	"strings"
)

type parser struct {
	tokens    []token
	pos       int
	depth     int
	keywords  int
	hasNonPrp bool
}

// Parse compiles raw into a [MS-KQL] Query AST. An empty raw string yields a
// Query whose Root is MatchAllExpr.
func Parse(raw string) (*Query, error) {
	if len(raw) > MaxQueryBytes {
		return nil, ErrQueryTooLong
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return &Query{Raw: raw, Root: MatchAllExpr{}}, nil
	}
	toks, err := tokenize(trimmed)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return &Query{Raw: raw, Root: MatchAllExpr{}}, nil
	}
	p := &parser{tokens: toks, hasNonPrp: hasAnyExplicitOp(toks)}
	expr, err := p.parseExprList()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		return nil, fmt.Errorf("%w: unexpected token %q", ErrSyntax, p.tokens[p.pos].val)
	}
	return &Query{
		Raw:      raw,
		Root:     expr,
		Keywords: ExtractKeywords(expr),
	}, nil
}

// Validate parses raw and returns any syntax, depth, length, or keyword-count error.
func Validate(raw string) error {
	_, err := Parse(raw)
	return err
}

func hasAnyExplicitOp(toks []token) bool {
	for i := range toks {
		if toks[i].kind == tokOp {
			return true
		}
	}
	return false
}

func (p *parser) peek() token {
	if p.pos >= len(p.tokens) {
		return token{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *parser) next() token {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *parser) countKeyword() error {
	p.keywords++
	if p.keywords > MaxKeywords {
		return ErrTooManyKeywords
	}
	return nil
}

func (p *parser) parseExprList() (Expr, error) {
	first, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	items := []Expr{first}
	for canStartPrimary(p.peek()) {
		nextExpr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		items = append(items, nextExpr)
	}
	return combineImplicit(items, p.hasNonPrp), nil
}

func canStartPrimary(t token) bool {
	switch t.kind {
	case tokLParen, tokWord, tokQuoted, tokProp, tokPropGroup:
		return true
	case tokOp:
		return t.val == "NOT" || t.val == "ALL" || t.val == "ANY" || t.val == "NONE" || t.val == "WORDS"
	default:
		return false
	}
}

// combineImplicit enforces [MS-KQL] 2.1.11 and 2.2.4: adjacent bare restrictions
// sharing the same property combine with OR when no non-property operators exist;
// otherwise adjacent terms combine with AND.
func combineImplicit(items []Expr, hasNonProp bool) Expr {
	if len(items) == 1 {
		return items[0]
	}
	if !hasNonProp {
		items = groupSamePropertyImplicitOr(items)
	}
	cur := items[0]
	for i := 1; i < len(items); i++ {
		cur = AndExpr{Left: cur, Right: items[i]}
	}
	return cur
}

func groupSamePropertyImplicitOr(items []Expr) []Expr {
	out := make([]Expr, 0, len(items))
	byField := map[string]int{}
	for _, it := range items {
		pe, ok := it.(PropertyExpr)
		if !ok || pe.SubExpr != nil || pe.Op == "<>" {
			out = append(out, it)
			continue
		}
		if idx, seen := byField[pe.Field]; seen {
			out[idx] = OrExpr{Left: out[idx], Right: pe}
			continue
		}
		byField[pe.Field] = len(out)
		out = append(out, it)
	}
	return out
}

func (p *parser) parseOr() (Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && p.peek().val == "OR" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = OrExpr{Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Expr, error) {
	left, err := p.parseXRank()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && p.peek().val == "AND" {
		p.next()
		right, err := p.parseXRank()
		if err != nil {
			return nil, err
		}
		left = AndExpr{Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseXRank() (Expr, error) {
	left, err := p.parseNear()
	if err != nil {
		return nil, err
	}
	if p.peek().kind == tokOp && p.peek().val == "XRANK" {
		tok := p.next()
		if strings.TrimSpace(tok.param) == "" {
			return nil, fmt.Errorf("%w: XRANK requires boost parameters", ErrSyntax)
		}
		if _, err := p.parseXRank(); err != nil {
			return nil, err
		}
	}
	return left, nil
}

func (p *parser) parseNear() (Expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOp && (p.peek().val == "NEAR" || p.peek().val == "ONEAR") {
		tok := p.next()
		dist, err := parseNearDistance(tok.param)
		if err != nil {
			return nil, err
		}
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = NearExpr{Left: left, Right: right, Distance: dist, Ordered: tok.val == "ONEAR"}
	}
	return left, nil
}

func parseNearDistance(param string) (int, error) {
	if param == "" {
		return 8, nil
	}
	raw := strings.TrimSpace(param)
	if len(raw) >= 2 && (strings.HasPrefix(raw, "N=") || strings.HasPrefix(raw, "n=")) {
		raw = strings.TrimSpace(raw[2:])
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: invalid NEAR distance %q", ErrSyntax, param)
	}
	return n, nil
}

func (p *parser) parseUnary() (Expr, error) {
	t := p.peek()
	if t.kind == tokOp && t.val == "NOT" {
		p.next()
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return NotExpr{Inner: inner}, nil
	}
	if t.qual == '-' {
		return p.parseQualifiedNegation()
	}
	return p.parsePrimary()
}

func (p *parser) parseQualifiedNegation() (Expr, error) {
	t := p.peek()
	t.qual = 0
	p.tokens[p.pos] = t
	inner, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	return NotExpr{Inner: inner}, nil
}

func (p *parser) parsePrimary() (Expr, error) {
	t := p.peek()
	switch t.kind {
	case tokLParen:
		return p.parseParenthesized()
	case tokOp:
		return p.parseGroupOp()
	case tokPropGroup:
		return p.parsePropGroup()
	case tokProp:
		p.next()
		return p.buildPropertyExpr(t)
	case tokWord, tokQuoted:
		p.next()
		return p.buildTextExpr(t)
	default:
		return nil, fmt.Errorf("%w: expected expression near %q", ErrSyntax, t.val)
	}
}

func (p *parser) parseParenthesized() (Expr, error) {
	p.next() // consume '('
	p.depth++
	if p.depth > MaxDepth {
		return nil, ErrNestingTooDeep
	}
	inner, err := p.parseExprList()
	p.depth--
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokRParen {
		return nil, fmt.Errorf("%w: missing closing parenthesis", ErrSyntax)
	}
	p.next()
	return inner, nil
}

func (p *parser) parsePropGroup() (Expr, error) {
	propTok := p.next()
	sub, err := p.parseParenthesized()
	if err != nil {
		return nil, err
	}
	return PropertyExpr{Field: propTok.val, Op: propTok.op, SubExpr: sub}, nil
}

func (p *parser) parseGroupOp() (Expr, error) {
	opTok := p.next()
	switch opTok.val {
	case "ALL", "ANY", "NONE", "WORDS":
	default:
		return nil, fmt.Errorf("%w: unexpected operator %s", ErrSyntax, opTok.val)
	}
	if p.peek().kind != tokLParen {
		return nil, fmt.Errorf("%w: %s requires parenthesized terms", ErrSyntax, opTok.val)
	}
	p.next()
	terms, err := p.readGroupTerms(opTok.val == "WORDS")
	if err != nil {
		return nil, err
	}
	return GroupOpExpr{Kind: opTok.val, Terms: terms}, nil
}

func (p *parser) readGroupTerms(allowCommas bool) ([]string, error) {
	var terms []string
	for p.peek().kind != tokEOF && p.peek().kind != tokRParen {
		t := p.next()
		if allowCommas && t.kind == tokComma {
			continue
		}
		if t.kind != tokWord && t.kind != tokQuoted {
			return nil, fmt.Errorf("%w: expected string term inside group operator", ErrSyntax)
		}
		if err := p.countKeyword(); err != nil {
			return nil, err
		}
		terms = append(terms, t.val)
	}
	if p.peek().kind != tokRParen || len(terms) == 0 {
		return nil, fmt.Errorf("%w: invalid group operator term list", ErrSyntax)
	}
	p.next()
	return terms, nil
}

func (p *parser) buildTextExpr(t token) (Expr, error) {
	if err := p.countKeyword(); err != nil {
		return nil, err
	}
	val, wild := trimTrailingWildcard(t.val)
	return TextExpr{
		Value:          val,
		PrefixWildcard: wild,
		Quoted:         t.quoted,
	}, nil
}

func (p *parser) buildPropertyExpr(t token) (Expr, error) {
	if err := p.countKeyword(); err != nil {
		return nil, err
	}
	val := t.propV
	rangeEnd := ""
	if idx := strings.Index(val, ".."); idx >= 0 {
		rangeEnd = strings.TrimSpace(val[idx+2:])
		val = strings.TrimSpace(val[:idx])
	}
	return PropertyExpr{
		Field:    t.val,
		Op:       t.op,
		Value:    val,
		RangeEnd: rangeEnd,
		Quoted:   t.quoted,
	}, nil
}

func trimTrailingWildcard(s string) (string, bool) {
	if strings.HasSuffix(s, "*") && len(s) > 1 {
		return strings.TrimSuffix(s, "*"), true
	}
	return s, false
}

// ExtractKeywords returns every deduplicated lowercase keyword/value in expr
// for KeywordStats reporting ([MS-OXWSEDISC] 3.1.4.4.3.12).
func ExtractKeywords(expr Expr) []string {
	seen := map[string]bool{}
	var out []string
	collectKeywords(expr, seen, &out)
	return out
}

func collectKeywords(e Expr, seen map[string]bool, out *[]string) {
	switch n := e.(type) {
	case TextExpr:
		addKeyword(n.Value, seen, out)
	case PropertyExpr:
		collectPropKeywords(n, seen, out)
	case NotExpr:
		collectKeywords(n.Inner, seen, out)
	case AndExpr:
		collectKeywords(n.Left, seen, out)
		collectKeywords(n.Right, seen, out)
	case OrExpr:
		collectKeywords(n.Left, seen, out)
		collectKeywords(n.Right, seen, out)
	case NearExpr:
		collectKeywords(n.Left, seen, out)
		collectKeywords(n.Right, seen, out)
	case GroupOpExpr:
		for _, t := range n.Terms {
			addKeyword(t, seen, out)
		}
	}
}

func collectPropKeywords(n PropertyExpr, seen map[string]bool, out *[]string) {
	if n.SubExpr != nil {
		collectKeywords(n.SubExpr, seen, out)
		return
	}
	if n.Value != "" {
		addKeyword(n.Field+n.Op+n.Value, seen, out)
	}
}

func addKeyword(k string, seen map[string]bool, out *[]string) {
	norm := strings.ToLower(strings.TrimSpace(k))
	if norm == "" || seen[norm] {
		return
	}
	seen[norm] = true
	*out = append(*out, norm)
}
