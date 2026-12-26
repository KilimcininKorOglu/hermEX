package sieve

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type parser struct {
	toks       []token
	pos        int
	blockDepth int
	testDepth  int
	seenNonReq bool
	requires   map[string]bool
}

// Parse compiles and validates a Sieve script according to RFC 5228 and extensions.
func Parse(src string) (*Script, error) {
	if !utf8.ValidString(src) {
		return nil, &CompileError{Line: 1, Message: "script is not valid UTF-8"}
	}
	toks, err := tokenize(src)
	if err != nil {
		return nil, err
	}
	p := &parser{
		toks:     toks,
		requires: map[string]bool{},
	}
	cmds, err := p.parseCommands(false)
	if err != nil {
		return nil, err
	}
	sc := &Script{
		Requires: p.requires,
		Commands: cmds,
	}
	if err := sc.validate(); err != nil {
		return nil, err
	}
	return sc, nil
}

func (p *parser) peek() token {
	if p.pos >= len(p.toks) {
		return token{kind: tokEOF}
	}
	return p.toks[p.pos]
}

func (p *parser) next() token {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *parser) parseCommands(inBlock bool) ([]Command, error) {
	var cmds []Command
	prevIf := false
	for {
		tok := p.peek()
		if tok.kind == tokEOF {
			if inBlock {
				return nil, &CompileError{Line: tok.line, Message: "unexpected end of file inside block"}
			}
			return cmds, nil
		}
		if tok.kind == tokPunct && tok.val == "}" {
			if !inBlock {
				return nil, &CompileError{Line: tok.line, Message: "unexpected '}'"}
			}
			p.next()
			return cmds, nil
		}
		cmd, err := p.parseOneCommand(inBlock, prevIf)
		if err != nil {
			return nil, err
		}
		prevIf = cmd.Name == "if" || cmd.Name == "elsif"
		cmds = append(cmds, cmd)
	}
}

func (p *parser) parseOneCommand(inBlock, prevIf bool) (Command, error) {
	tok := p.next()
	if tok.kind != tokIdent {
		return Command{}, &CompileError{Line: tok.line, Message: fmt.Sprintf("expected command identifier, got %q", tok.val)}
	}
	name := tok.val
	if err := p.checkControlPlacement(tok.line, name, inBlock, prevIf); err != nil {
		return Command{}, err
	}
	cmd := Command{Line: tok.line, Name: name}
	if name == "if" || name == "elsif" {
		return p.parseConditional(cmd)
	}
	if name == "else" {
		return p.parseElse(cmd)
	}
	if name == "foreverypart" {
		return p.parseForEveryPart(cmd)
	}
	return p.parseStatementTail(cmd)
}

func (p *parser) parseForEveryPart(cmd Command) (Command, error) {
	if err := p.collectArgs(&cmd.Args); err != nil {
		return Command{}, err
	}
	blk, err := p.parseBlock()
	if err != nil {
		return Command{}, err
	}
	cmd.Block = blk
	return cmd, nil
}

func (p *parser) parseStatementTail(cmd Command) (Command, error) {
	if err := p.collectArgs(&cmd.Args); err != nil {
		return Command{}, err
	}
	semi := p.next()
	if semi.kind != tokPunct || semi.val != ";" {
		return Command{}, &CompileError{Line: semi.line, Message: fmt.Sprintf("expected ';' after %s command", cmd.Name)}
	}
	if cmd.Name == "require" {
		if err := p.registerRequires(cmd); err != nil {
			return Command{}, err
		}
	}
	return cmd, nil
}

func (p *parser) checkControlPlacement(line int, name string, inBlock, prevIf bool) error {
	if name == "require" {
		if inBlock || p.seenNonReq {
			return &CompileError{Line: line, Message: "require must appear at top level before other commands"}
		}
		return nil
	}
	p.seenNonReq = true
	if (name == "elsif" || name == "else") && !prevIf {
		return &CompileError{Line: line, Message: fmt.Sprintf("%s without matching if/elsif", name)}
	}
	return nil
}

func (p *parser) parseConditional(cmd Command) (Command, error) {
	t, err := p.parseTest()
	if err != nil {
		return Command{}, err
	}
	blk, err := p.parseBlock()
	if err != nil {
		return Command{}, err
	}
	cmd.Test = &t
	cmd.Block = blk
	return cmd, nil
}

func (p *parser) parseElse(cmd Command) (Command, error) {
	blk, err := p.parseBlock()
	if err != nil {
		return Command{}, err
	}
	cmd.Block = blk
	return cmd, nil
}

func (p *parser) parseBlock() ([]Command, error) {
	tok := p.next()
	if tok.kind != tokPunct || tok.val != "{" {
		return nil, &CompileError{Line: tok.line, Message: "expected '{' to start block"}
	}
	p.blockDepth++
	if p.blockDepth > DefaultMaxDepth {
		return nil, &CompileError{Line: tok.line, Message: "block nesting depth exceeded"}
	}
	defer func() { p.blockDepth-- }()
	return p.parseCommands(true)
}

func (p *parser) collectArgs(dst *[]Arg) error {
	for {
		tok := p.peek()
		if tok.kind == tokEOF || (tok.kind == tokPunct && (tok.val == ";" || tok.val == "{" || tok.val == ")" || tok.val == ",")) {
			return nil
		}
		if tok.kind == tokIdent {
			return nil
		}
		arg, err := p.parseOneArg()
		if err != nil {
			return err
		}
		*dst = append(*dst, arg)
	}
}

func (p *parser) parseOneArg() (Arg, error) {
	tok := p.peek()
	switch tok.kind {
	case tokTag:
		p.next()
		return Arg{Line: tok.line, Kind: ArgTag, Text: tok.val}, nil
	case tokNumber:
		p.next()
		return Arg{Line: tok.line, Kind: ArgNumber, Num: tok.num, Text: tok.val}, nil
	case tokString:
		p.next()
		s, err := p.decodeString(tok.val, tok.line)
		if err != nil {
			return Arg{}, err
		}
		return Arg{Line: tok.line, Kind: ArgString, Text: s, IsConst: isConstString(tok.val)}, nil
	case tokPunct:
		if tok.val == "[" {
			return p.parseStringList()
		}
	}
	return Arg{}, &CompileError{Line: tok.line, Message: fmt.Sprintf("unexpected token %q in arguments", tok.val)}
}

func (p *parser) parseStringList() (Arg, error) {
	openTok := p.next()
	var list []string
	allConst := true
	for {
		tok := p.next()
		if tok.kind != tokString {
			return Arg{}, &CompileError{Line: tok.line, Message: "expected string inside '[' ... ']' list"}
		}
		s, err := p.decodeString(tok.val, tok.line)
		if err != nil {
			return Arg{}, err
		}
		if !isConstString(tok.val) {
			allConst = false
		}
		list = append(list, s)
		sep := p.next()
		if sep.kind == tokPunct && sep.val == "]" {
			return Arg{Line: openTok.line, Kind: ArgStringList, List: list, IsConst: allConst}, nil
		}
		if sep.kind != tokPunct || sep.val != "," {
			return Arg{}, &CompileError{Line: sep.line, Message: "expected ',' or ']' in string list"}
		}
	}
}

func (p *parser) decodeString(s string, line int) (string, error) {
	if !p.requires["encoded-character"] {
		return s, nil
	}
	dec, err := decodeEncodedCharacters(s)
	if err != nil {
		return "", &CompileError{Line: line, Message: err.Error()}
	}
	return dec, nil
}

func isConstString(s string) bool {
	return !strings.Contains(s, "${")
}

func (p *parser) registerRequires(cmd Command) error {
	if len(cmd.Args) != 1 || (cmd.Args[0].Kind != ArgString && cmd.Args[0].Kind != ArgStringList) {
		return &CompileError{Line: cmd.Line, Message: "require expects string or string list"}
	}
	caps := argStrings(cmd.Args[0])
	for _, capName := range caps {
		low := strings.ToLower(strings.TrimSpace(capName))
		if !HasCapability(low) {
			return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("unsupported capability %q", capName)}
		}
		p.requires[low] = true
		if low == "vacation-seconds" {
			p.requires["vacation"] = true
		}
		if low == "spamtestplus" {
			p.requires["spamtest"] = true
		}
	}
	return nil
}

func (p *parser) parseTest() (Test, error) {
	tok := p.next()
	if tok.kind != tokIdent {
		return Test{}, &CompileError{Line: tok.line, Message: fmt.Sprintf("expected test name, got %q", tok.val)}
	}
	t := Test{Line: tok.line, Name: tok.val}
	switch tok.val {
	case "not":
		p.testDepth++
		if p.testDepth > DefaultMaxDepth {
			return Test{}, &CompileError{Line: tok.line, Message: "test nesting depth exceeded"}
		}
		sub, err := p.parseTest()
		p.testDepth--
		if err != nil {
			return Test{}, err
		}
		t.Child = &sub
		return t, nil
	case "allof", "anyof":
		list, err := p.parseTestList()
		if err != nil {
			return Test{}, err
		}
		t.List = list
		return t, nil
	default:
		if err := p.collectArgs(&t.Args); err != nil {
			return Test{}, err
		}
		return t, nil
	}
}

func (p *parser) parseTestList() ([]Test, error) {
	openTok := p.next()
	if openTok.kind != tokPunct || openTok.val != "(" {
		return nil, &CompileError{Line: openTok.line, Message: "expected '(' to start test list"}
	}
	p.testDepth++
	if p.testDepth > DefaultMaxDepth {
		return nil, &CompileError{Line: openTok.line, Message: "test nesting depth exceeded"}
	}
	defer func() { p.testDepth-- }()
	var tests []Test
	for {
		sub, err := p.parseTest()
		if err != nil {
			return nil, err
		}
		tests = append(tests, sub)
		sep := p.next()
		if sep.kind == tokPunct && sep.val == ")" {
			return tests, nil
		}
		if sep.kind != tokPunct || sep.val != "," {
			return nil, &CompileError{Line: sep.line, Message: "expected ',' or ')' in test list"}
		}
	}
}

func argStrings(a Arg) []string {
	if a.Kind == ArgString {
		return []string{a.Text}
	}
	if a.Kind == ArgStringList {
		return a.List
	}
	return nil
}
