package sieve

import (
	"fmt"
	"strings"
)

func (sc *Script) validateEnvironmentTest(t Test) error {
	if err := sc.requireCap(t.Line, "environment"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || t.Args[i].Kind != ArgString || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "environment expects <name> <key-list>"}
	}
	return nil
}

func (sc *Script) validateMetadataTest(t Test) error {
	if err := sc.requireCap(t.Line, "mboxmetadata"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	if i+3 != len(t.Args) || t.Args[i].Kind != ArgString || t.Args[i+1].Kind != ArgString || !isStrOrList(t.Args[i+2]) {
		return &CompileError{Line: t.Line, Message: "metadata expects <mailbox> <annotation-name> <key-list>"}
	}
	return nil
}

func (sc *Script) validateMetadataExistsTest(t Test) error {
	if err := sc.requireCap(t.Line, "mboxmetadata"); err != nil {
		return err
	}
	if len(t.Args) != 2 || t.Args[0].Kind != ArgString || !isStrOrList(t.Args[1]) {
		return &CompileError{Line: t.Line, Message: "metadataexists expects <mailbox> <annotation-names>"}
	}
	return nil
}

func (sc *Script) validateServerMetadataTest(t Test) error {
	if err := sc.requireCap(t.Line, "servermetadata"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	if i+2 != len(t.Args) || t.Args[i].Kind != ArgString || !isStrOrList(t.Args[i+1]) {
		return &CompileError{Line: t.Line, Message: "servermetadata expects <annotation-name> <key-list>"}
	}
	return nil
}

func (sc *Script) validateServerMetadataExistsTest(t Test) error {
	return sc.validateSingleListTest(t, "servermetadata")
}

func (st *evalState) evalEnvironmentTest(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	name, err := st.expand(args[i].Text)
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+1]))
	if err != nil {
		return false, err
	}
	val, known := st.resolveEnvironmentItem(name)
	if !known {
		if spec.matchType == "count" {
			return st.matchCountValue(spec, 0, keys)
		}
		return false, nil
	}
	return st.matchValues(spec, []string{val}, keys)
}

func (st *evalState) resolveEnvironmentItem(name string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(name))
	if st.in.Env != nil {
		if v, ok := st.in.Env[low]; ok {
			return v, true
		}
	}
	switch low {
	case "name":
		return "hermEX", true
	case "version":
		return "1.0", true
	case "location":
		if st.in.IMAPSieve {
			return "MS", true
		}
		return "MDA", true
	case "phase":
		if st.in.IMAPSieve {
			return "post", true
		}
		return "during", true
	default:
		return "", false
	}
}

func (st *evalState) evalMetadataTest(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	mailbox, err := st.expand(args[i].Text)
	if err != nil {
		return false, err
	}
	entry, err := st.expand(args[i+1].Text)
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+2]))
	if err != nil {
		return false, err
	}
	var vals []string
	if st.in.Metadata != nil {
		if val, found, merr := st.in.Metadata.GetMailboxMetadata(mailbox, entry); merr != nil {
			return false, merr
		} else if found {
			vals = []string{val}
		}
	}
	return st.matchValues(spec, vals, keys)
}

func (st *evalState) evalMetadataExistsTest(args []Arg) (bool, error) {
	if st.in.Metadata == nil {
		return false, nil
	}
	mailbox, err := st.expand(args[0].Text)
	if err != nil {
		return false, err
	}
	entries, err := st.expandList(argStrings(args[1]))
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		_, found, err := st.in.Metadata.GetMailboxMetadata(mailbox, e)
		if err != nil || !found {
			return false, err
		}
	}
	return true, nil
}

func (st *evalState) evalServerMetadataTest(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	entry, err := st.expand(args[i].Text)
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+1]))
	if err != nil {
		return false, err
	}
	var vals []string
	if st.in.Metadata != nil {
		if val, found, merr := st.in.Metadata.GetServerMetadata(entry); merr != nil {
			return false, merr
		} else if found {
			vals = []string{val}
		}
	}
	return st.matchValues(spec, vals, keys)
}

func (st *evalState) evalServerMetadataExistsTest(args []Arg) (bool, error) {
	if st.in.Metadata == nil {
		return false, nil
	}
	entries, err := st.expandList(argStrings(args[0]))
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		_, found, err := st.in.Metadata.GetServerMetadata(e)
		if err != nil || !found {
			return false, err
		}
	}
	return true, nil
}

// checkScriptAllowedForContext enforces RFC 6785 §3.6 / §4.6 and RFC 7352 §3.4
// prohibitions when evaluating inside IMAPSieve.
func checkScriptAllowedForContext(sc *Script, imapSieve bool) error {
	if !imapSieve || sc == nil {
		return nil
	}
	for _, forbidden := range []string{"reject", "ereject", "vacation", "vacation-seconds", "envelope", "duplicate"} {
		if sc.Requires[forbidden] {
			return fmt.Errorf("%q is not permitted in imapsieve context", forbidden)
		}
	}
	return nil
}
