package sieve

import (
	"fmt"
	"strconv"
	"strings"
)

type tokKind int

const (
	tokEOF tokKind = iota
	tokIdent
	tokTag
	tokNumber
	tokString
	tokPunct
)

type token struct {
	kind tokKind
	val  string
	num  int64
	line int
}

type lexer struct {
	src  string
	pos  int
	line int
}

func tokenize(src string) ([]token, error) {
	lx := &lexer{src: src, line: 1}
	var out []token
	for {
		tok, err := lx.nextToken()
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
		if tok.kind == tokEOF {
			return out, nil
		}
	}
}

func (lx *lexer) nextToken() (token, error) {
	if err := lx.skipSpaceAndComments(); err != nil {
		return token{}, err
	}
	if lx.pos >= len(lx.src) {
		return token{kind: tokEOF, line: lx.line}, nil
	}
	ch := lx.src[lx.pos]
	if ch == '"' {
		return lx.readQuotedString()
	}
	if ch == ':' {
		return lx.readTag()
	}
	if ch >= '0' && ch <= '9' {
		return lx.readNumber()
	}
	if isPunct(ch) {
		lx.pos++
		return token{kind: tokPunct, val: string(ch), line: lx.line}, nil
	}
	if isIdentStart(ch) {
		return lx.readIdentOrText()
	}
	return token{}, &CompileError{Line: lx.line, Message: fmt.Sprintf("unexpected character %q", ch)}
}

func (lx *lexer) skipSpaceAndComments() error {
	for lx.pos < len(lx.src) {
		ch := lx.src[lx.pos]
		if isSieveBlank(ch) {
			lx.advanceByte()
			continue
		}
		if ch == '#' {
			lx.skipHashComment()
			continue
		}
		if lx.startsBlockComment() {
			if err := lx.skipBlockComment(); err != nil {
				return err
			}
			continue
		}
		break
	}
	return nil
}

func (lx *lexer) startsBlockComment() bool {
	return lx.src[lx.pos] == '/' && lx.pos+1 < len(lx.src) && lx.src[lx.pos+1] == '*'
}

func (lx *lexer) advanceByte() {
	if lx.src[lx.pos] == '\n' {
		lx.line++
	}
	lx.pos++
}

func (lx *lexer) skipHashComment() {
	for lx.pos < len(lx.src) && lx.src[lx.pos] != '\n' {
		lx.pos++
	}
}

func (lx *lexer) skipBlockComment() error {
	startLine := lx.line
	lx.pos += 2
	for lx.pos+1 < len(lx.src) {
		if lx.src[lx.pos] == '*' && lx.src[lx.pos+1] == '/' {
			lx.pos += 2
			return nil
		}
		lx.advanceByte()
	}
	return &CompileError{Line: startLine, Message: "unterminated /* comment"}
}

func (lx *lexer) readQuotedString() (token, error) {
	startLine := lx.line
	lx.pos++
	var b []byte
	for lx.pos < len(lx.src) {
		ch := lx.src[lx.pos]
		if ch == 0 {
			return token{}, &CompileError{Line: lx.line, Message: "NUL byte not permitted in string"}
		}
		if ch == '"' {
			lx.pos++
			return token{kind: tokString, val: string(b), line: startLine}, nil
		}
		if ch == '\\' {
			lx.advanceByte()
			if lx.pos >= len(lx.src) {
				break
			}
			b = append(b, lx.src[lx.pos])
			lx.advanceByte()
			continue
		}
		b = append(b, ch)
		lx.advanceByte()
	}
	return token{}, &CompileError{Line: startLine, Message: "unterminated quoted string"}
}

func (lx *lexer) readTag() (token, error) {
	startLine := lx.line
	lx.pos++
	if lx.pos >= len(lx.src) || !isIdentStart(lx.src[lx.pos]) {
		return token{}, &CompileError{Line: startLine, Message: "empty tag name after ':'"}
	}
	start := lx.pos
	for lx.pos < len(lx.src) && isIdentCont(lx.src[lx.pos]) {
		lx.pos++
	}
	return token{kind: tokTag, val: strings.ToLower(lx.src[start:lx.pos]), line: startLine}, nil
}

func (lx *lexer) readNumber() (token, error) {
	startLine := lx.line
	start := lx.pos
	for lx.pos < len(lx.src) && lx.src[lx.pos] >= '0' && lx.src[lx.pos] <= '9' {
		lx.pos++
	}
	val, err := strconv.ParseInt(lx.src[start:lx.pos], 10, 64)
	if err != nil {
		return token{}, &CompileError{Line: startLine, Message: "integer overflow"}
	}
	return lx.applyNumberMultiplier(startLine, start, val)
}

func (lx *lexer) applyNumberMultiplier(startLine, start int, val int64) (token, error) {
	mult := int64(1)
	if lx.pos < len(lx.src) && quantifierMultiplier(lx.src[lx.pos]) > 1 {
		mult = quantifierMultiplier(lx.src[lx.pos])
		lx.pos++
	}
	if mult > 1 && val > (1<<62)/mult {
		return token{}, &CompileError{Line: startLine, Message: "number exceeds range"}
	}
	if lx.pos < len(lx.src) && isIdentCont(lx.src[lx.pos]) {
		return token{}, &CompileError{Line: startLine, Message: "invalid number suffix"}
	}
	return token{kind: tokNumber, num: val * mult, val: lx.src[start:lx.pos], line: startLine}, nil
}

func quantifierMultiplier(b byte) int64 {
	switch b {
	case 'K', 'k':
		return 1024
	case 'M', 'm':
		return 1024 * 1024
	case 'G', 'g':
		return 1024 * 1024 * 1024
	default:
		return 1
	}
}

func (lx *lexer) readIdentOrText() (token, error) {
	startLine := lx.line
	start := lx.pos
	for lx.pos < len(lx.src) && isIdentCont(lx.src[lx.pos]) {
		lx.pos++
	}
	word := lx.src[start:lx.pos]
	if strings.EqualFold(word, "text") && lx.pos < len(lx.src) && lx.src[lx.pos] == ':' {
		lx.pos++
		return lx.readMultilineString(startLine)
	}
	return token{kind: tokIdent, val: strings.ToLower(word), line: startLine}, nil
}

func (lx *lexer) readMultilineString(startLine int) (token, error) {
	if err := lx.consumeTextHeader(); err != nil {
		return token{}, err
	}
	var b []byte
	for lx.pos < len(lx.src) {
		lineText, terminated, err := lx.readOneTextLine()
		if err != nil {
			return token{}, err
		}
		if terminated {
			return token{kind: tokString, val: string(b), line: startLine}, nil
		}
		b = append(b, lineText...)
	}
	return token{}, &CompileError{Line: startLine, Message: "unterminated text: multiline string"}
}

func (lx *lexer) consumeTextHeader() error {
	for lx.pos < len(lx.src) && (lx.src[lx.pos] == ' ' || lx.src[lx.pos] == '\t') {
		lx.pos++
	}
	if lx.pos < len(lx.src) && lx.src[lx.pos] == '#' {
		lx.skipHashComment()
	}
	if lx.pos < len(lx.src) && lx.src[lx.pos] == '\r' {
		lx.pos++
	}
	if lx.pos >= len(lx.src) || lx.src[lx.pos] != '\n' {
		return &CompileError{Line: lx.line, Message: "expected newline after text:"}
	}
	lx.advanceByte()
	return nil
}

func (lx *lexer) readOneTextLine() (string, bool, error) {
	start := lx.pos
	for lx.pos < len(lx.src) && lx.src[lx.pos] != '\n' {
		if lx.src[lx.pos] == 0 {
			return "", false, &CompileError{Line: lx.line, Message: "NUL byte not permitted in multiline string"}
		}
		lx.pos++
	}
	rawLine := lx.src[start:lx.pos]
	hasNL := lx.pos < len(lx.src) && lx.src[lx.pos] == '\n'
	if hasNL {
		lx.advanceByte()
	}
	rawLine = strings.TrimSuffix(rawLine, "\r")
	if rawLine == "." {
		return "", true, nil
	}
	if strings.HasPrefix(rawLine, "..") {
		rawLine = rawLine[1:]
	}
	return rawLine + "\r\n", false, nil
}

func isPunct(ch byte) bool {
	return ch == '{' || ch == '}' || ch == '(' || ch == ')' || ch == '[' || ch == ']' || ch == ',' || ch == ';'
}

func isIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isIdentCont(ch byte) bool {
	return isIdentStart(ch) || (ch >= '0' && ch <= '9')
}
