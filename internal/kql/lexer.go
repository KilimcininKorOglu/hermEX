package kql

import (
	"strings"
	"unicode"
)

type tokKind int

const (
	tokEOF tokKind = iota
	tokLParen
	tokRParen
	tokComma
	tokWord
	tokQuoted
	tokProp
	tokPropGroup
	tokOp
)

type token struct {
	kind   tokKind
	val    string
	op     string // `:`, `=`, `<>`, `>=`, `<=`, `>`, `<`
	propV  string // value string for tokProp
	quoted bool   // true if property value or token was double-quoted
	qual   byte   // 0, '+', or '-'
	param  string // optional (...) parameter on NEAR/ONEAR/XRANK
}

func tokenize(input string) ([]token, error) {
	var out []token
	i := 0
	for i < len(input) {
		i = skipSpace(input, i)
		if i >= len(input) {
			break
		}
		if handled, next, err := scanSingleCharToken(input, i, &out); err != nil {
			return nil, err
		} else if handled {
			i = next
			continue
		}
		tok, next, err := scanWordOrPropToken(input, i)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
		i = next
	}
	return out, nil
}

func skipSpace(s string, i int) int {
	for i < len(s) && unicode.IsSpace(rune(s[i])) {
		i++
	}
	return i
}

func scanSingleCharToken(input string, i int, out *[]token) (bool, int, error) {
	switch input[i] {
	case '(':
		*out = append(*out, token{kind: tokLParen, val: "("})
		return true, i + 1, nil
	case ')':
		*out = append(*out, token{kind: tokRParen, val: ")"})
		return true, i + 1, nil
	case ',':
		*out = append(*out, token{kind: tokComma, val: ","})
		return true, i + 1, nil
	case '"':
		q, next, err := scanQuoted(input, i)
		if err != nil {
			return false, 0, err
		}
		*out = append(*out, token{kind: tokQuoted, val: q, quoted: true})
		return true, next, nil
	default:
		return false, i, nil
	}
}

func scanQuoted(input string, start int) (string, int, error) {
	var out []byte
	i := start + 1
	for i < len(input) {
		if input[i] == '"' {
			if i+1 < len(input) && input[i+1] == '"' {
				out = append(out, '"')
				i += 2
				continue
			}
			return string(out), i + 1, nil
		}
		out = append(out, input[i])
		i++
	}
	return "", 0, ErrSyntax
}

func scanWordOrPropToken(input string, i int) (token, int, error) {
	var qual byte
	if (input[i] == '-' || input[i] == '+') && i+1 < len(input) && !unicode.IsSpace(rune(input[i+1])) {
		qual = input[i]
		i++
	}
	if i < len(input) && input[i] == '"' {
		q, next, err := scanQuoted(input, i)
		if err != nil {
			return token{}, 0, err
		}
		return token{kind: tokQuoted, val: q, quoted: true, qual: qual}, next, nil
	}
	return scanUnquotedSegment(input, i, qual)
}

func scanUnquotedSegment(input string, i int, qual byte) (token, int, error) {
	start := i
	for i < len(input) && !isPropStopByte(input[i]) {
		i++
	}
	word := input[start:i]
	if i < len(input) && isPropOpByte(input[i]) {
		return scanPropAfterName(input, start, i, qual)
	}
	if qual == 0 {
		if tok, next, ok := tryKeywordOperator(input, word, i); ok {
			return tok, next, nil
		}
	}
	return token{kind: tokWord, val: word, qual: qual}, i, nil
}

func isPropStopByte(b byte) bool {
	return unicode.IsSpace(rune(b)) || b == '(' || b == ')' || b == ',' || b == '"' || isPropOpByte(b)
}

func isPropOpByte(b byte) bool {
	return b == ':' || b == '=' || b == '<' || b == '>'
}

func scanPropAfterName(input string, nameStart, opStart int, qual byte) (token, int, error) {
	name := input[nameStart:opStart]
	op, next := readPropOp(input, opStart)
	if next >= len(input) || unicode.IsSpace(rune(input[next])) || input[next] == ')' {
		return token{kind: tokWord, val: input[nameStart:next], qual: qual}, next, nil
	}
	canon, managed := CanonicalField(name)
	if !managed {
		rest := scanUnquotedRun(input, next)
		return token{kind: tokWord, val: input[nameStart:rest], qual: qual}, rest, nil
	}
	if input[next] == '(' && op == ":" {
		return token{kind: tokPropGroup, val: canon, op: op, qual: qual}, next, nil
	}
	return scanPropWithValue(input, canon, op, next, qual)
}

func scanPropWithValue(input, canon, op string, valStart int, qual byte) (token, int, error) {
	if input[valStart] == '"' {
		q, next, err := scanQuoted(input, valStart)
		if err != nil {
			return token{}, 0, err
		}
		return token{kind: tokProp, val: canon, op: op, propV: q, quoted: true, qual: qual}, next, nil
	}
	end := scanUnquotedRun(input, valStart)
	return token{kind: tokProp, val: canon, op: op, propV: input[valStart:end], qual: qual}, end, nil
}

func readPropOp(input string, i int) (string, int) {
	if i+1 < len(input) {
		two := input[i : i+2]
		if two == "<>" || two == ">=" || two == "<=" {
			return two, i + 2
		}
	}
	return input[i : i+1], i + 1
}

func scanUnquotedRun(input string, i int) int {
	for i < len(input) && !isUnquotedRunEnd(input[i]) {
		i++
	}
	return i
}

func isUnquotedRunEnd(b byte) bool {
	return unicode.IsSpace(rune(b)) || b == '(' || b == ')' || b == ',' || b == '"'
}

func tryKeywordOperator(input, word string, next int) (token, int, bool) {
	switch word {
	case "AND", "OR", "NOT":
		return token{kind: tokOp, val: word}, next, true
	case "ALL", "ANY", "NONE", "WORDS":
		if next < len(input) && input[next] == '(' {
			return token{kind: tokOp, val: word}, next, true
		}
	case "NEAR", "ONEAR", "XRANK":
		if next < len(input) && input[next] == '(' {
			param, after, ok := readParenParam(input, next)
			if ok {
				return token{kind: tokOp, val: word, param: param}, after, true
			}
		}
		return token{kind: tokOp, val: word}, next, true
	}
	return token{}, next, false
}

func readParenParam(input string, start int) (string, int, bool) {
	end := strings.IndexByte(input[start:], ')')
	if end < 0 {
		return "", start, false
	}
	return strings.TrimSpace(input[start+1 : start+end]), start + end + 1, true
}
