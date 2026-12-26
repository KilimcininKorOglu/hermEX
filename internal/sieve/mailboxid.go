package sieve

import (
	"fmt"
	"strings"
)

// isValidMailboxObjectID validates RFC 8474 §3 / RFC 9042 OBJECTID syntax
// (1..255 ASCII letters, digits, hyphen, or underscore).
func isObjectIDChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '_'
}

func isValidMailboxObjectID(id string) bool {
	if len(id) == 0 || len(id) > 255 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !isObjectIDChar(id[i]) {
			return false
		}
	}
	return true
}

func (sc *Script) validateMailboxIDExists(t Test) error {
	return sc.validateSingleListTest(t, "mailboxid")
}

func (st *evalState) evalMailboxIDExists(args []Arg) (bool, error) {
	if st.in.MailboxIDs == nil {
		return false, nil
	}
	ids, err := st.expandList(argStrings(args[0]))
	if err != nil {
		return false, err
	}
	if len(ids) == 0 {
		return false, nil
	}
	for _, id := range ids {
		if !isValidMailboxObjectID(id) {
			return false, nil
		}
		_, ok, err := st.in.MailboxIDs.MailboxByID(id)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func (st *evalState) resolveMailboxIDTarget(fallback, objectID string) (string, bool, error) {
	if objectID == "" || st.in.MailboxIDs == nil || !isValidMailboxObjectID(objectID) {
		return fallback, false, nil
	}
	path, ok, err := st.in.MailboxIDs.MailboxByID(objectID)
	if err != nil {
		return "", false, err
	}
	if ok && path != "" {
		return path, true, nil
	}
	return fallback, false, nil
}

type fccTagState struct {
	hasFCC        bool
	hasMailboxID  bool
	hasSpecialUse bool
}

func (f *fccTagState) finalize(line int) error {
	if f.hasMailboxID && f.hasSpecialUse {
		return &CompileError{Line: line, Message: ":mailboxid and :specialuse cannot be combined"}
	}
	if !f.hasFCC && (f.hasMailboxID || f.hasSpecialUse) {
		return &CompileError{Line: line, Message: ":mailboxid/:specialuse requires :fcc"}
	}
	return nil
}

func (sc *Script) checkFCCTag(cmd Command, i int, tag string, state *fccTagState) (int, bool, error) {
	switch tag {
	case "fcc":
		return sc.checkFCCMainTag(cmd, i, state)
	case "mailboxid":
		return sc.checkFCCMailboxIDTag(cmd, i, state)
	case "specialuse":
		return sc.checkFCCSpecialUseTag(cmd, i, state)
	case "create":
		return 1, true, sc.requireCap(cmd.Line, "mailbox")
	case "flags":
		if err := sc.requireCap(cmd.Line, "imap4flags"); err != nil {
			return 0, true, err
		}
		if i+1 >= len(cmd.Args) || !isStrOrList(cmd.Args[i+1]) {
			return 0, true, &CompileError{Line: cmd.Line, Message: ":flags requires string list"}
		}
		return 2, true, nil
	default:
		return 0, false, nil
	}
}

func (sc *Script) checkFCCMainTag(cmd Command, i int, state *fccTagState) (int, bool, error) {
	if err := sc.requireCap(cmd.Line, "fcc"); err != nil {
		return 0, true, err
	}
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, true, &CompileError{Line: cmd.Line, Message: ":fcc requires mailbox string"}
	}
	state.hasFCC = true
	return 2, true, nil
}

func (sc *Script) checkFCCMailboxIDTag(cmd Command, i int, state *fccTagState) (int, bool, error) {
	if err := sc.requireCap(cmd.Line, "mailboxid"); err != nil {
		return 0, true, err
	}
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, true, &CompileError{Line: cmd.Line, Message: ":mailboxid requires objectid string"}
	}
	if cmd.Args[i+1].IsConst && !isValidMailboxObjectID(cmd.Args[i+1].Text) {
		return 0, true, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("invalid :mailboxid %q", cmd.Args[i+1].Text)}
	}
	state.hasMailboxID = true
	return 2, true, nil
}

func (sc *Script) checkFCCSpecialUseTag(cmd Command, i int, state *fccTagState) (int, bool, error) {
	if err := sc.requireCap(cmd.Line, "special-use"); err != nil {
		return 0, true, err
	}
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, true, &CompileError{Line: cmd.Line, Message: ":specialuse requires attribute string"}
	}
	state.hasSpecialUse = true
	return 2, true, nil
}

func (st *evalState) applyFCCTag(fcc *FCCAction, args []Arg, i int) (int, bool, error) {
	tag := args[i].Text
	switch tag {
	case "fcc":
		v, err := st.expand(args[i+1].Text)
		fcc.Mailbox = strings.TrimSpace(v)
		return 2, true, err
	case "mailboxid":
		v, err := st.expand(args[i+1].Text)
		fcc.MailboxID = strings.TrimSpace(v)
		return 2, true, err
	case "specialuse":
		v, err := st.expand(args[i+1].Text)
		fcc.SpecialUse = strings.TrimSpace(v)
		return 2, true, err
	case "create":
		fcc.Create = true
		return 1, true, nil
	case "flags":
		list, err := st.expandList(argStrings(args[i+1]))
		fcc.Flags = splitTagValues(list)
		return 2, true, err
	default:
		return 0, false, nil
	}
}
