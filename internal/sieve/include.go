package sieve

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

func (sc *Script) validateInclude(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "include"); err != nil {
		return err
	}
	i, err := scanIncludeTags(cmd)
	if err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "include requires one script name string"}
	}
	if !cmd.Args[i].IsConst {
		return &CompileError{Line: cmd.Line, Message: "include script name must be constant"}
	}
	if !validIncludeScriptName(cmd.Args[i].Text) {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid include script name %q", cmd.Args[i].Text)}
	}
	return nil
}

func scanIncludeTags(cmd Command) (int, error) {
	hasLoc, hasOnce, hasOpt := false, false, false
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		switch tag {
		case "personal", "global":
			if hasLoc {
				return 0, &CompileError{Line: cmd.Line, Message: "include: conflicting location tags"}
			}
			hasLoc = true
		case "once":
			if hasOnce {
				return 0, &CompileError{Line: cmd.Line, Message: "include: duplicate :once tag"}
			}
			hasOnce = true
		case "optional":
			if hasOpt {
				return 0, &CompileError{Line: cmd.Line, Message: "include: duplicate :optional tag"}
			}
			hasOpt = true
		default:
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("include: unknown tag :%s", tag)}
		}
		i++
	}
	return i, nil
}

func validIncludeScriptName(name string) bool {
	if !validIncludeShape(name) {
		return false
	}
	for _, r := range name {
		if isForbiddenIncludeRune(r) {
			return false
		}
	}
	return true
}

func validIncludeShape(name string) bool {
	if name == "" || strings.TrimSpace(name) == "" || len(name) > 512 {
		return false
	}
	if utf8.RuneCountInString(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	return !strings.Contains(name, "..")
}

func isForbiddenIncludeRune(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	return r == 0x2028 || r == 0x2029 || r == '/' || r == '\\'
}

func (sc *Script) validateReturn(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "include"); err != nil {
		return err
	}
	return expectNoArgs(cmd)
}

func (sc *Script) validateGlobal(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "include"); err != nil {
		return err
	}
	if err := sc.requireCap(cmd.Line, "variables"); err != nil {
		return err
	}
	if len(cmd.Args) != 1 || !isStrOrList(cmd.Args[0]) {
		return &CompileError{Line: cmd.Line, Message: "global expects identifier string list"}
	}
	if !cmd.Args[0].IsConst {
		return &CompileError{Line: cmd.Line, Message: "global identifiers must be constant strings"}
	}
	for _, id := range argStrings(cmd.Args[0]) {
		if !isValidIdent(id) {
			return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid global variable identifier %q", id)}
		}
	}
	return nil
}

type includeOpts struct {
	isGlobal bool
	once     bool
	optional bool
	name     string
}

func parseIncludeRuntime(cmd Command) includeOpts {
	var opts includeOpts
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		switch cmd.Args[i].Text {
		case "global":
			opts.isGlobal = true
		case "once":
			opts.once = true
		case "optional":
			opts.optional = true
		}
		i++
	}
	opts.name = cmd.Args[i].Text
	return opts
}

func (st *evalState) execGlobal(cmd Command) error {
	for _, raw := range argStrings(cmd.Args[0]) {
		id := strings.ToLower(raw)
		if _, alreadyLocal := st.vars[id]; alreadyLocal {
			return fmt.Errorf("global variable %q was already set locally", raw)
		}
		st.globalDeclared[id] = true
	}
	return nil
}

func (st *evalState) execReturn(_ Command) error {
	st.returning = true
	return nil
}

func (st *evalState) execInclude(cmd Command) error {
	opts := parseIncludeRuntime(cmd)
	key := includeScopeKey(opts)
	skip, err := st.checkIncludeGuards(key, opts)
	if err != nil || skip {
		return err
	}
	src, found, err := st.lookupIncludeSource(opts.isGlobal, opts.name)
	if err != nil {
		return err
	}
	if !found {
		if opts.optional {
			return nil
		}
		return fmt.Errorf("included script %q not found", opts.name)
	}
	return st.runIncludedScript(key, src)
}

func includeScopeKey(opts includeOpts) string {
	if opts.isGlobal {
		return "global:" + strings.ToLower(opts.name)
	}
	return "personal:" + strings.ToLower(opts.name)
}

func (st *evalState) checkIncludeGuards(key string, opts includeOpts) (bool, error) {
	if opts.once && st.includedOnce[key] {
		return true, nil
	}
	if slices.Contains(st.includeStack, key) {
		if opts.once {
			return true, nil
		}
		return false, fmt.Errorf("recursive include cycle on %s", opts.name)
	}
	maxDepth := st.in.Options.MaxIncludeDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxIncludeDepth
	}
	if st.includeDepth+1 >= maxDepth {
		return false, fmt.Errorf("include depth limit %d exceeded", maxDepth)
	}
	return false, nil
}

func (st *evalState) lookupIncludeSource(isGlobal bool, name string) (string, bool, error) {
	if st.in.Scripts == nil {
		return "", false, nil
	}
	return st.in.Scripts.GetScript(isGlobal, name)
}

func (st *evalState) runIncludedScript(key, src string) error {
	child, err := Parse(src)
	if err != nil {
		return fmt.Errorf("included script %s parse error: %w", key, err)
	}
	if err := checkScriptAllowedForContext(child, st.in.IMAPSieve); err != nil {
		return err
	}
	st.includedOnce[key] = true
	st.includeStack = append(st.includeStack, key)
	st.includeDepth++

	prevReq, prevVars, prevGlobals, prevReturning := st.requires, st.vars, st.globalDeclared, st.returning
	st.requires = child.Requires
	st.vars = map[string]string{}
	st.globalDeclared = map[string]bool{}
	st.returning = false

	runErr := st.execBlock(child.Commands)

	st.requires = prevReq
	st.vars = prevVars
	st.globalDeclared = prevGlobals
	st.returning = prevReturning
	st.includeDepth--
	st.includeStack = st.includeStack[:len(st.includeStack)-1]
	return runErr
}
