package sieve

import (
	"fmt"
	"strings"
)

func (sc *Script) validate() error {
	for _, cmd := range sc.Commands {
		if err := sc.validateCommand(cmd); err != nil {
			return err
		}
	}
	return nil
}

func (sc *Script) validateCommand(cmd Command) error {
	if cmd.Name == "if" || cmd.Name == "elsif" {
		if cmd.Test != nil {
			if err := sc.validateTest(*cmd.Test); err != nil {
				return err
			}
		}
		return sc.validateBlock(cmd.Block)
	}
	if cmd.Name == "else" {
		return sc.validateBlock(cmd.Block)
	}
	if cmd.Name == "foreverypart" {
		return sc.validateForEveryPart(cmd)
	}
	return sc.validateActionCommand(cmd)
}

func (sc *Script) validateBlock(cmds []Command) error {
	for _, sub := range cmds {
		if err := sc.validateCommand(sub); err != nil {
			return err
		}
	}
	return nil
}

var actionValidators = map[string]func(*Script, Command) error{
	"require":      func(*Script, Command) error { return nil },
	"stop":         func(_ *Script, c Command) error { return expectNoArgs(c) },
	"discard":      func(_ *Script, c Command) error { return expectNoArgs(c) },
	"keep":         (*Script).validateKeep,
	"fileinto":     (*Script).validateFileInto,
	"redirect":     (*Script).validateRedirect,
	"reject":       (*Script).validateReject,
	"ereject":      (*Script).validateReject,
	"set":          (*Script).validateSet,
	"setflag":      (*Script).validateFlagAction,
	"addflag":      (*Script).validateFlagAction,
	"removeflag":   (*Script).validateFlagAction,
	"vacation":     (*Script).validateVacation,
	"addheader":    (*Script).validateAddHeader,
	"deleteheader": (*Script).validateDeleteHeader,
	"include":      (*Script).validateInclude,
	"return":       (*Script).validateReturn,
	"global":       (*Script).validateGlobal,
	"notify":       (*Script).validateNotify,
	"break":        (*Script).validateBreak,
	"replace":      (*Script).validateReplace,
	"enclose":      (*Script).validateEnclose,
	"extracttext":  (*Script).validateExtractText,
}

func (sc *Script) validateActionCommand(cmd Command) error {
	fn, ok := actionValidators[cmd.Name]
	if !ok {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("unknown or unsupported command %q", cmd.Name)}
	}
	return fn(sc, cmd)
}

func expectNoArgs(cmd Command) error {
	if len(cmd.Args) != 0 {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("%s takes no arguments", cmd.Name)}
	}
	return nil
}

func (sc *Script) requireCap(line int, capName string) error {
	if !sc.Requires[capName] {
		return &CompileError{Line: line, Message: fmt.Sprintf("%q extension must be declared in require", capName)}
	}
	return nil
}

func (sc *Script) validateKeep(cmd Command) error {
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		if cmd.Args[i].Text != "flags" {
			return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("keep: unknown tag :%s", cmd.Args[i].Text)}
		}
		if err := sc.requireCap(cmd.Line, "imap4flags"); err != nil {
			return err
		}
		if i+1 >= len(cmd.Args) || !isStrOrList(cmd.Args[i+1]) {
			return &CompileError{Line: cmd.Line, Message: "keep :flags requires string list"}
		}
		i += 2
	}
	if i != len(cmd.Args) {
		return &CompileError{Line: cmd.Line, Message: "keep takes no positional arguments"}
	}
	return nil
}

func (sc *Script) validateFileInto(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "fileinto"); err != nil {
		return err
	}
	i, err := sc.scanFileIntoTags(cmd)
	if err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "fileinto requires exactly one mailbox string"}
	}
	return nil
}

func (sc *Script) scanFileIntoTags(cmd Command) (int, error) {
	i := 0
	seen := map[string]bool{}
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		if seen[tag] {
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("duplicate :%s tag", tag)}
		}
		seen[tag] = true
		step, err := sc.checkFileIntoTag(cmd, i, tag)
		if err != nil {
			return 0, err
		}
		i += step
	}
	if seen["mailboxid"] && seen["specialuse"] {
		return 0, &CompileError{Line: cmd.Line, Message: "fileinto: :mailboxid and :specialuse cannot be combined"}
	}
	return i, nil
}

func (sc *Script) checkFileIntoTag(cmd Command, i int, tag string) (int, error) {
	if tag == "copy" {
		return 1, sc.requireCap(cmd.Line, "copy")
	}
	if tag == "create" {
		return 1, sc.requireCap(cmd.Line, "mailbox")
	}
	if tag == "mailboxid" {
		if err := sc.requireCap(cmd.Line, "mailboxid"); err != nil {
			return 0, err
		}
		if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
			return 0, &CompileError{Line: cmd.Line, Message: "fileinto :mailboxid requires objectid string"}
		}
		if cmd.Args[i+1].IsConst && !isValidMailboxObjectID(cmd.Args[i+1].Text) {
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("fileinto: invalid :mailboxid %q", cmd.Args[i+1].Text)}
		}
		return 2, nil
	}
	return sc.checkFileIntoArgTag(cmd, i, tag)
}

func (sc *Script) checkFileIntoArgTag(cmd Command, i int, tag string) (int, error) {
	if tag == "flags" {
		if err := sc.requireCap(cmd.Line, "imap4flags"); err != nil {
			return 0, err
		}
		if i+1 >= len(cmd.Args) || !isStrOrList(cmd.Args[i+1]) {
			return 0, &CompileError{Line: cmd.Line, Message: "fileinto :flags requires string list"}
		}
		return 2, nil
	}
	if tag == "specialuse" {
		if err := sc.requireCap(cmd.Line, "special-use"); err != nil {
			return 0, err
		}
		if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
			return 0, &CompileError{Line: cmd.Line, Message: "fileinto :specialuse requires attribute string"}
		}
		return 2, nil
	}
	return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("fileinto: unknown tag :%s", tag)}
}

func (sc *Script) validateRedirect(cmd Command) error {
	i, isList, err := sc.scanRedirectTags(cmd)
	if err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "redirect requires one address string"}
	}
	if isList {
		if cmd.Args[i].IsConst {
			if _, ok := NormalizeExtListURI(cmd.Args[i].Text); !ok {
				return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid redirect :list URI %q", cmd.Args[i].Text)}
			}
		}
		return nil
	}
	if cmd.Args[i].IsConst && !validateSieveEmailAddr(cmd.Args[i].Text) {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid redirect address %q", cmd.Args[i].Text)}
	}
	return nil
}

func (sc *Script) scanRedirectTags(cmd Command) (int, bool, error) {
	i := 0
	isList := false
	seen := map[string]bool{}
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		if seen[tag] {
			return 0, false, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("redirect: duplicate :%s tag", tag)}
		}
		seen[tag] = true
		switch tag {
		case "copy":
			if err := sc.requireCap(cmd.Line, "copy"); err != nil {
				return 0, false, err
			}
		case "list":
			if err := sc.requireCap(cmd.Line, "extlists"); err != nil {
				return 0, false, err
			}
			isList = true
		default:
			return 0, false, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("redirect: unknown tag :%s", tag)}
		}
		i++
	}
	return i, isList, nil
}

func (sc *Script) validateReject(cmd Command) error {
	if err := sc.requireCap(cmd.Line, cmd.Name); err != nil {
		return err
	}
	if len(cmd.Args) != 1 || cmd.Args[0].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("%s requires one reason string", cmd.Name)}
	}
	return nil
}

func (sc *Script) validateSet(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "variables"); err != nil {
		return err
	}
	i, m, err := parseSetModsFromArgs(cmd)
	if err != nil {
		return err
	}
	if err := sc.checkSetModifierCaps(cmd.Line, m); err != nil {
		return err
	}
	if i+2 != len(cmd.Args) || cmd.Args[i].Kind != ArgString || cmd.Args[i+1].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "set requires <name> and <value> strings"}
	}
	nameArg := cmd.Args[i]
	if !nameArg.IsConst || !isValidSetTarget(nameArg.Text, sc.Requires["include"]) {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid set variable name %q", nameArg.Text)}
	}
	return nil
}

func (sc *Script) checkSetModifierCaps(line int, m setModifiers) error {
	if m.quoteRegex {
		if err := sc.requireCap(line, "regex"); err != nil {
			return err
		}
	}
	if m.encodeURL {
		return sc.requireCap(line, "enotify")
	}
	return nil
}

func parseSetModsFromArgs(cmd Command) (int, setModifiers, error) {
	var m setModifiers
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		if err := applyModTag(&m, cmd.Args[i].Text, cmd.Line); err != nil {
			return 0, setModifiers{}, err
		}
		i++
	}
	return i, m, nil
}

func applyModTag(m *setModifiers, tag string, line int) error {
	switch tag {
	case "lower", "upper", "lowerfirst", "upperfirst":
		return applyCaseModTag(m, tag, line)
	case "quotewildcard", "quoteregex":
		return applyQuoteModTag(m, tag, line)
	case "encodeurl":
		if m.encodeURL {
			return &CompileError{Line: line, Message: "duplicate :encodeurl modifier"}
		}
		m.encodeURL = true
		return nil
	case "length":
		if m.length {
			return &CompileError{Line: line, Message: "duplicate :length modifier"}
		}
		m.length = true
		return nil
	default:
		return &CompileError{Line: line, Message: fmt.Sprintf("set: unknown modifier :%s", tag)}
	}
}

func applyCaseModTag(m *setModifiers, tag string, line int) error {
	if tag == "lower" || tag == "upper" {
		if m.caseAll != "" {
			return &CompileError{Line: line, Message: "conflicting :lower/:upper modifiers"}
		}
		m.caseAll = tag
		return nil
	}
	if m.caseFirst != "" {
		return &CompileError{Line: line, Message: "conflicting :lowerfirst/:upperfirst modifiers"}
	}
	m.caseFirst = tag
	return nil
}

func applyQuoteModTag(m *setModifiers, tag string, line int) error {
	if m.quote || m.quoteRegex {
		return &CompileError{Line: line, Message: "conflicting or duplicate :quotewildcard/:quoteregex modifier"}
	}
	if tag == "quotewildcard" {
		m.quote = true
	} else {
		m.quoteRegex = true
	}
	return nil
}

func (sc *Script) validateFlagAction(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "imap4flags"); err != nil {
		return err
	}
	if len(cmd.Args) == 1 && isStrOrList(cmd.Args[0]) {
		return nil
	}
	if len(cmd.Args) == 2 && cmd.Args[0].Kind == ArgString && isStrOrList(cmd.Args[1]) {
		if err := sc.requireCap(cmd.Line, "variables"); err != nil {
			return &CompileError{Line: cmd.Line, Message: "explicit flag variable requires variables extension"}
		}
		if !cmd.Args[0].IsConst || !isValidSetTarget(cmd.Args[0].Text, sc.Requires["include"]) {
			return &CompileError{Line: cmd.Line, Message: "invalid flag variable name"}
		}
		return nil
	}
	return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("%s expects [<variable>] <flags>", cmd.Name)}
}

func (sc *Script) validateVacation(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "vacation"); err != nil {
		return err
	}
	i, err := sc.scanVacationArgs(cmd)
	if err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "vacation requires one reason string"}
	}
	return nil
}

func (sc *Script) scanVacationArgs(cmd Command) (int, error) {
	seen := map[string]bool{}
	var fcc fccTagState
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		if seen[tag] {
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("vacation: duplicate :%s tag", tag)}
		}
		if (tag == "days" && seen["seconds"]) || (tag == "seconds" && seen["days"]) {
			return 0, &CompileError{Line: cmd.Line, Message: "vacation: :days and :seconds are mutually exclusive"}
		}
		seen[tag] = true
		step, err := sc.stepVacationTag(cmd, i, tag, &fcc)
		if err != nil {
			return 0, err
		}
		i += step
	}
	return i, fcc.finalize(cmd.Line)
}

func (sc *Script) stepVacationTag(cmd Command, i int, tag string, fcc *fccTagState) (int, error) {
	if step, handled, err := sc.checkFCCTag(cmd, i, tag, fcc); handled {
		return step, err
	}
	return sc.checkVacationTag(cmd, i, tag)
}

func (sc *Script) checkVacationTag(cmd Command, i int, tag string) (int, error) {
	switch tag {
	case "mime":
		return 1, nil
	case "seconds":
		return sc.checkVacationSecondsTag(cmd, i)
	case "days", "addresses":
		return checkVacationSpecialTag(cmd, i, tag)
	case "subject", "handle", "from":
		return checkVacationStringTag(cmd, i, tag)
	default:
		return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("vacation: unknown tag :%s", tag)}
	}
}

func (sc *Script) checkVacationSecondsTag(cmd Command, i int) (int, error) {
	if err := sc.requireCap(cmd.Line, "vacation-seconds"); err != nil {
		return 0, err
	}
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgNumber || cmd.Args[i+1].Num < 0 || cmd.Args[i+1].Num > MaxAllowedVacationSeconds {
		return 0, &CompileError{Line: cmd.Line, Message: "vacation :seconds requires number in [0, 2^31-1]"}
	}
	return 2, nil
}

func checkVacationSpecialTag(cmd Command, i int, tag string) (int, error) {
	if tag == "days" {
		if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgNumber {
			return 0, &CompileError{Line: cmd.Line, Message: "vacation :days requires a number"}
		}
		return 2, nil
	}
	if i+1 >= len(cmd.Args) || !isStrOrList(cmd.Args[i+1]) {
		return 0, &CompileError{Line: cmd.Line, Message: "vacation :addresses requires string list"}
	}
	return 2, nil
}

func checkVacationStringTag(cmd Command, i int, tag string) (int, error) {
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("vacation :%s requires string", tag)}
	}
	if tag == "from" && cmd.Args[i+1].IsConst && !validateSieveEmailAddr(cmd.Args[i+1].Text) {
		return 0, &CompileError{Line: cmd.Line, Message: "vacation :from is not a valid email address"}
	}
	return 2, nil
}

func (sc *Script) validateAddHeader(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "editheader"); err != nil {
		return err
	}
	i := 0
	if i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		if cmd.Args[i].Text != "last" {
			return &CompileError{Line: cmd.Line, Message: "addheader: unknown tag"}
		}
		i++
	}
	if i+2 != len(cmd.Args) || cmd.Args[i].Kind != ArgString || cmd.Args[i+1].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "addheader expects [:last] <field-name> <value>"}
	}
	if cmd.Args[i].IsConst && !validHeaderFieldName(cmd.Args[i].Text) {
		return &CompileError{Line: cmd.Line, Message: "addheader: invalid header field name"}
	}
	return nil
}

func (sc *Script) validateDeleteHeader(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "editheader"); err != nil {
		return err
	}
	i, err := sc.scanDeleteHeaderTags(cmd)
	if err != nil {
		return err
	}
	rem, err := checkDeleteHeaderTailArgs(cmd, i)
	if err != nil {
		return err
	}
	if rem == 2 {
		return validateCompileTimeRegexArgs(cmd.Line, cmd.Args, cmd.Args[i+1])
	}
	return nil
}

func checkDeleteHeaderTailArgs(cmd Command, i int) (int, error) {
	rem := len(cmd.Args) - i
	if (rem != 1 && rem != 2) || cmd.Args[i].Kind != ArgString || (rem == 2 && !isStrOrList(cmd.Args[i+1])) {
		return 0, &CompileError{Line: cmd.Line, Message: "deleteheader expects <field-name> [<value-patterns>]"}
	}
	if cmd.Args[i].IsConst && !validHeaderFieldName(cmd.Args[i].Text) {
		return 0, &CompileError{Line: cmd.Line, Message: "deleteheader: invalid header field name"}
	}
	return rem, nil
}

func (sc *Script) scanDeleteHeaderTags(cmd Command) (int, error) {
	i := 0
	hasIndex, hasLast := false, false
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		step, err := sc.stepDeleteHeaderTag(cmd, i, &hasIndex, &hasLast)
		if err != nil {
			return 0, err
		}
		i += step
	}
	if hasLast && !hasIndex {
		return 0, &CompileError{Line: cmd.Line, Message: "deleteheader :last requires :index"}
	}
	return i, nil
}

func (sc *Script) stepDeleteHeaderTag(cmd Command, i int, hasIndex, hasLast *bool) (int, error) {
	tag := cmd.Args[i].Text
	if tag == "last" {
		*hasLast = true
		return 1, nil
	}
	if tag == "index" {
		return checkDeleteIndexTag(cmd, i, hasIndex)
	}
	return sc.checkMatchOrCompTag(cmd.Args, i, tag, cmd.Line)
}

func checkDeleteIndexTag(cmd Command, i int, hasIndex *bool) (int, error) {
	if *hasIndex || i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgNumber || cmd.Args[i+1].Num <= 0 {
		return 0, &CompileError{Line: cmd.Line, Message: "deleteheader :index requires positive integer"}
	}
	*hasIndex = true
	return 2, nil
}

func (sc *Script) checkMatchOrCompTag(args []Arg, i int, tag string, line int) (int, error) {
	if tag == "is" || tag == "contains" || tag == "matches" {
		return 1, nil
	}
	if tag == "regex" {
		return 1, sc.requireCap(line, "regex")
	}
	if tag == "list" {
		return 1, sc.requireCap(line, "extlists")
	}
	if tag == "value" || tag == "count" {
		return sc.checkRelationalTag(args, i, line)
	}
	if tag == "comparator" {
		return sc.checkComparatorTag(args, i, line)
	}
	return 0, &CompileError{Line: line, Message: fmt.Sprintf("unknown tag :%s", tag)}
}

func (sc *Script) checkRelationalTag(args []Arg, i, line int) (int, error) {
	if err := sc.requireCap(line, "relational"); err != nil {
		return 0, err
	}
	if i+1 >= len(args) || args[i+1].Kind != ArgString || !validRelOp(args[i+1].Text) {
		return 0, &CompileError{Line: line, Message: "relational match requires gt|ge|lt|le|eq|ne"}
	}
	return 2, nil
}

func (sc *Script) checkComparatorTag(args []Arg, i, line int) (int, error) {
	if i+1 >= len(args) || args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: line, Message: ":comparator requires string"}
	}
	if err := sc.checkComparatorAllowed(line, args[i+1].Text); err != nil {
		return 0, err
	}
	return 2, nil
}

func (sc *Script) checkComparatorAllowed(line int, comp string) error {
	switch comp {
	case "i;octet", "i;ascii-casemap":
		return nil
	case "i;ascii-numeric":
		return sc.requireCap(line, "comparator-i;ascii-numeric")
	default:
		return &CompileError{Line: line, Message: fmt.Sprintf("unsupported comparator %q", comp)}
	}
}

func validRelOp(op string) bool {
	switch strings.ToLower(op) {
	case "gt", "ge", "lt", "le", "eq", "ne":
		return true
	default:
		return false
	}
}

func isStrOrList(a Arg) bool {
	return a.Kind == ArgString || a.Kind == ArgStringList
}
