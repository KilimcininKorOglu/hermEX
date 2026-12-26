package sieve

import (
	"fmt"
	"strings"
)

var testValidators = map[string]func(*Script, Test) error{
	"true":                     func(_ *Script, t Test) error { return expectNoTestArgs(t) },
	"false":                    func(_ *Script, t Test) error { return expectNoTestArgs(t) },
	"size":                     func(_ *Script, t Test) error { return validateSizeTest(t) },
	"exists":                   (*Script).validateExistsTest,
	"header":                   (*Script).validateHeaderTest,
	"address":                  (*Script).validateAddrOrEnvTest,
	"envelope":                 (*Script).validateAddrOrEnvTest,
	"string":                   (*Script).validateStringTest,
	"hasflag":                  (*Script).validateHasFlagTest,
	"date":                     func(sc *Script, t Test) error { return sc.validateDateTest(t, false) },
	"currentdate":              func(sc *Script, t Test) error { return sc.validateDateTest(t, true) },
	"mailboxexists":            func(sc *Script, t Test) error { return sc.validateSingleListTest(t, "mailbox") },
	"specialuse_exists":        (*Script).validateSpecialUseExistsTest,
	"body":                     (*Script).validateBodyTest,
	"duplicate":                (*Script).validateDuplicateTest,
	"spamtest":                 (*Script).validateSpamTest,
	"virustest":                (*Script).validateVirusTest,
	"environment":              (*Script).validateEnvironmentTest,
	"metadata":                 (*Script).validateMetadataTest,
	"metadataexists":           (*Script).validateMetadataExistsTest,
	"servermetadata":           (*Script).validateServerMetadataTest,
	"servermetadataexists":     (*Script).validateServerMetadataExistsTest,
	"valid_notify_method":      (*Script).validateValidNotifyMethod,
	"notify_method_capability": (*Script).validateNotifyMethodCapability,
	"valid_ext_list":           (*Script).validateValidExtList,
	"mailboxidexists":          (*Script).validateMailboxIDExists,
}

func (sc *Script) validateTest(t Test) error {
	switch t.Name {
	case "not":
		return sc.validateNotTest(t)
	case "allof", "anyof":
		return sc.validateTestList(t)
	}
	fn, ok := testValidators[t.Name]
	if !ok {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("unknown or unsupported test %q", t.Name)}
	}
	if err := fn(sc, t); err != nil {
		return err
	}
	if len(t.Args) > 0 {
		return validateCompileTimeRegexArgs(t.Line, t.Args, t.Args[len(t.Args)-1])
	}
	return nil
}

func (sc *Script) validateNotTest(t Test) error {
	if t.Child == nil {
		return &CompileError{Line: t.Line, Message: "not requires a test"}
	}
	return sc.validateTest(*t.Child)
}

func expectNoTestArgs(t Test) error {
	if len(t.Args) != 0 {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s takes no arguments", t.Name)}
	}
	return nil
}

func (sc *Script) validateTestList(t Test) error {
	if len(t.List) == 0 {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s requires at least one test", t.Name)}
	}
	for _, sub := range t.List {
		if err := sc.validateTest(sub); err != nil {
			return err
		}
	}
	return nil
}

func validateSizeTest(t Test) error {
	if len(t.Args) != 2 || t.Args[0].Kind != ArgTag || t.Args[1].Kind != ArgNumber {
		return &CompileError{Line: t.Line, Message: "size expects <:over|:under> <number>"}
	}
	if t.Args[0].Text != "over" && t.Args[0].Text != "under" {
		return &CompileError{Line: t.Line, Message: "size tag must be :over or :under"}
	}
	return nil
}

func (sc *Script) validateExistsTest(t Test) error {
	i := 0
	hasMIME, hasAnyChild := false, false
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		if err := sc.stepExistsTag(t, t.Args[i].Text, &hasMIME, &hasAnyChild); err != nil {
			return err
		}
		i++
	}
	if hasAnyChild && !hasMIME {
		return &CompileError{Line: t.Line, Message: ":anychild requires :mime"}
	}
	if i+1 != len(t.Args) || !isStrOrList(t.Args[i]) {
		return &CompileError{Line: t.Line, Message: "exists expects <header-names>"}
	}
	return nil
}

func (sc *Script) stepExistsTag(t Test, tag string, hasMIME, hasAnyChild *bool) error {
	switch tag {
	case "mime":
		*hasMIME = true
		return sc.requireCap(t.Line, "mime")
	case "anychild":
		*hasAnyChild = true
		return sc.requireCap(t.Line, "mime")
	default:
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("exists: unknown tag :%s", tag)}
	}
}

func (sc *Script) validateHeaderTest(t Test) error {
	i, err := sc.validateMIMEHeaderTags(t, true, false)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || !isStrOrList(t.Args[i]) || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "header expects <header-names> <keys>"}
	}
	return nil
}

func (sc *Script) validateAddrOrEnvTest(t Test) error {
	if t.Name == "envelope" {
		return sc.validateEnvelopeTest(t)
	}
	i, err := sc.validateMIMEHeaderTags(t, false, true)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || !isStrOrList(t.Args[i]) || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "address expects <fields> <keys>"}
	}
	return nil
}

func (sc *Script) validateEnvelopeTest(t Test) error {
	if err := sc.requireCap(t.Line, "envelope"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, true)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || !isStrOrList(t.Args[i]) || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "envelope expects <fields> <keys>"}
	}
	return nil
}

func (sc *Script) validateStringTest(t Test) error {
	if err := sc.requireCap(t.Line, "variables"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || !isStrOrList(t.Args[i]) || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "string expects <source> <keys>"}
	}
	return nil
}

func (sc *Script) validateHasFlagTest(t Test) error {
	if err := sc.requireCap(t.Line, "imap4flags"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	rem := len(t.Args) - i
	if rem == 1 && isStrOrList(t.Args[i]) {
		return nil
	}
	if rem == 2 && isStrOrList(t.Args[i]) && isStrOrList(t.Args[i+1]) {
		return sc.requireCap(t.Line, "variables")
	}
	return &CompileError{Line: t.Line, Message: "hasflag expects [<variable-list>] <flags>"}
}

func (sc *Script) validateDateTest(t Test, isCurrent bool) error {
	if err := sc.requireCap(t.Line, "date"); err != nil {
		return err
	}
	i, err := sc.scanDateTags(t, isCurrent)
	if err != nil {
		return err
	}
	wantPos := 3
	if isCurrent {
		wantPos = 2
	}
	if i+wantPos != len(t.Args) {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s has invalid positional arguments", t.Name)}
	}
	for k := 0; k < wantPos-1; k++ {
		if t.Args[i+k].Kind != ArgString {
			return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s expects string argument", t.Name)}
		}
	}
	if !isStrOrList(t.Args[len(t.Args)-1]) {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s expects key string list", t.Name)}
	}
	return nil
}

func (sc *Script) scanDateTags(t Test, isCurrent bool) (int, error) {
	seenZone := false
	seenIdx := false
	seenLast := false
	hasMatch := false
	hasComp := false
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		tag := t.Args[i].Text
		step, err := sc.handleOneDateTag(t, i, tag, isCurrent, &seenZone, &seenIdx, &seenLast, &hasMatch, &hasComp)
		if err != nil {
			return 0, err
		}
		i += step
	}
	if seenLast && !seenIdx {
		return 0, &CompileError{Line: t.Line, Message: ":last requires :index"}
	}
	return i, nil
}

func (sc *Script) handleOneDateTag(t Test, i int, tag string, isCurrent bool, seenZone, seenIdx, seenLast, hasMatch, hasComp *bool) (int, error) {
	if tag == "zone" || tag == "originalzone" {
		return validateDateZoneTag(t, i, tag, isCurrent, seenZone)
	}
	if !isCurrent && (tag == "index" || tag == "last") {
		return sc.handleIndexTag(t, i, tag, seenIdx, seenLast)
	}
	return sc.trackMatchAndComp(t.Args, i, tag, t.Line, hasMatch, hasComp)
}

func validateDateZoneTag(t Test, i int, tag string, isCurrent bool, seenZone *bool) (int, error) {
	if *seenZone {
		return 0, &CompileError{Line: t.Line, Message: "duplicate zone tag"}
	}
	*seenZone = true
	if tag == "originalzone" {
		if isCurrent {
			return 0, &CompileError{Line: t.Line, Message: "invalid :originalzone usage"}
		}
		return 1, nil
	}
	if i+1 >= len(t.Args) || t.Args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: t.Line, Message: ":zone requires offset string"}
	}
	if t.Args[i+1].IsConst {
		if _, ok := parseZoneOffset(t.Args[i+1].Text); !ok {
			return 0, &CompileError{Line: t.Line, Message: "invalid :zone offset"}
		}
	}
	return 2, nil
}

func (sc *Script) validateSingleListTest(t Test, reqCap string) error {
	if err := sc.requireCap(t.Line, reqCap); err != nil {
		return err
	}
	if len(t.Args) != 1 || !isStrOrList(t.Args[0]) {
		return &CompileError{Line: t.Line, Message: fmt.Sprintf("%s expects string list", t.Name)}
	}
	return nil
}

func (sc *Script) validateSpecialUseExistsTest(t Test) error {
	if err := sc.requireCap(t.Line, "special-use"); err != nil {
		return err
	}
	if len(t.Args) == 1 && isStrOrList(t.Args[0]) {
		return nil
	}
	if len(t.Args) == 2 && t.Args[0].Kind == ArgString && isStrOrList(t.Args[1]) {
		return nil
	}
	return &CompileError{Line: t.Line, Message: "specialuse_exists expects [<mailbox>] <special-use-attrs>"}
}

type commonTagsState struct {
	hasMatch bool
	hasComp  bool
	hasList  bool
	hasAddr  bool
	hasIdx   bool
	hasLast  bool
}

func (sc *Script) scanCommonTestTags(t Test, allowIndex, allowAddrPart bool) (int, commonTagsState, error) {
	var st commonTagsState
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		tag := t.Args[i].Text
		step, err := sc.processCommonTag(t, i, tag, allowIndex, allowAddrPart, &st)
		if err != nil {
			return 0, st, err
		}
		i += step
	}
	if st.hasLast && !st.hasIdx {
		return 0, st, &CompileError{Line: t.Line, Message: ":last requires :index"}
	}
	if st.hasList && st.hasComp {
		return 0, st, &CompileError{Line: t.Line, Message: ":list cannot be combined with :comparator"}
	}
	return i, st, nil
}

func (sc *Script) processCommonTag(t Test, i int, tag string, allowIndex, allowAddrPart bool, st *commonTagsState) (int, error) {
	if allowIndex && (tag == "index" || tag == "last") {
		return sc.handleIndexTag(t, i, tag, &st.hasIdx, &st.hasLast)
	}
	if allowAddrPart && isAddrPartTag(tag) {
		return sc.checkAddrPartTag(t.Line, tag, st)
	}
	if tag == "list" {
		st.hasList = true
	}
	return sc.trackMatchAndComp(t.Args, i, tag, t.Line, &st.hasMatch, &st.hasComp)
}

func (sc *Script) checkAddrPartTag(line int, tag string, st *commonTagsState) (int, error) {
	if st.hasAddr {
		return 0, &CompileError{Line: line, Message: "duplicate address-part tag"}
	}
	if (tag == "user" || tag == "detail") && sc.requireCap(line, "subaddress") != nil {
		return 0, &CompileError{Line: line, Message: `"subaddress" extension must be declared in require`}
	}
	st.hasAddr = true
	return 1, nil
}

func (sc *Script) handleIndexTag(t Test, i int, tag string, seenIdx, seenLast *bool) (int, error) {
	if err := sc.requireCap(t.Line, "index"); err != nil {
		return 0, err
	}
	if tag == "last" {
		if *seenLast {
			return 0, &CompileError{Line: t.Line, Message: "duplicate :last tag"}
		}
		*seenLast = true
		return 1, nil
	}
	if *seenIdx || i+1 >= len(t.Args) || t.Args[i+1].Kind != ArgNumber || t.Args[i+1].Num <= 0 {
		return 0, &CompileError{Line: t.Line, Message: ":index requires positive integer"}
	}
	*seenIdx = true
	return 2, nil
}

func (sc *Script) trackMatchAndComp(args []Arg, i int, tag string, line int, hasMatch, hasComp *bool) (int, error) {
	if tag == "comparator" {
		if *hasComp {
			return 0, &CompileError{Line: line, Message: "duplicate :comparator tag"}
		}
		*hasComp = true
		return sc.checkMatchOrCompTag(args, i, tag, line)
	}
	if *hasMatch {
		return 0, &CompileError{Line: line, Message: fmt.Sprintf("conflicting match-type tag :%s", tag)}
	}
	*hasMatch = true
	return sc.checkMatchOrCompTag(args, i, tag, line)
}

func isAddrPartTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "all", "localpart", "domain", "user", "detail":
		return true
	default:
		return false
	}
}
