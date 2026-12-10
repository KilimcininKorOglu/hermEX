package sieve

import (
	"fmt"
	"strings"
	"time"
)

func (sc *Script) validateDuplicateTest(t Test) error {
	if err := sc.requireCap(t.Line, "duplicate"); err != nil {
		return err
	}
	i, err := scanDuplicateTags(t)
	if err != nil {
		return err
	}
	if i != len(t.Args) {
		return &CompileError{Line: t.Line, Message: "duplicate accepts no positional arguments"}
	}
	return nil
}

func scanDuplicateTags(t Test) (int, error) {
	hasHandle, hasSource, hasSec, hasLast := false, false, false, false
	i := 0
	for i < len(t.Args) {
		if t.Args[i].Kind != ArgTag {
			return 0, &CompileError{Line: t.Line, Message: "duplicate accepts tagged arguments only"}
		}
		step, err := stepDuplicateTag(t, i, &hasHandle, &hasSource, &hasSec, &hasLast)
		if err != nil {
			return 0, err
		}
		i += step
	}
	return i, nil
}

func stepDuplicateTag(t Test, i int, hasHandle, hasSource, hasSec, hasLast *bool) (int, error) {
	tag := t.Args[i].Text
	switch tag {
	case "handle":
		return checkUniqueStrArg(t, i, tag, hasHandle)
	case "header", "uniqueid":
		return checkUniqueStrArg(t, i, ":header/:uniqueid", hasSource)
	case "seconds":
		return checkDupSecondsArg(t, i, hasSec)
	case "last":
		if *hasLast {
			return 0, &CompileError{Line: t.Line, Message: "duplicate: repeated :last tag"}
		}
		*hasLast = true
		return 1, nil
	default:
		return 0, &CompileError{Line: t.Line, Message: fmt.Sprintf("duplicate: unknown tag :%s", tag)}
	}
}

func checkUniqueStrArg(t Test, i int, label string, seen *bool) (int, error) {
	if *seen {
		return 0, &CompileError{Line: t.Line, Message: fmt.Sprintf("duplicate: conflicting or repeated %s", label)}
	}
	if i+1 >= len(t.Args) || t.Args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: t.Line, Message: fmt.Sprintf("duplicate :%s requires string argument", t.Args[i].Text)}
	}
	*seen = true
	return 2, nil
}

func checkDupSecondsArg(t Test, i int, seen *bool) (int, error) {
	if *seen {
		return 0, &CompileError{Line: t.Line, Message: "duplicate: repeated :seconds tag"}
	}
	if i+1 >= len(t.Args) || t.Args[i+1].Kind != ArgNumber || t.Args[i+1].Num < 0 {
		return 0, &CompileError{Line: t.Line, Message: "duplicate :seconds requires non-negative number"}
	}
	*seen = true
	return 2, nil
}

type duplicateOpts struct {
	handle    string
	header    string
	uniqueID  string
	hasUnique bool
	seconds   int64
	last      bool
}

func (st *evalState) evalDuplicateTest(args []Arg) (bool, error) {
	if st.in.IMAPSieve {
		return false, fmt.Errorf("duplicate test is not allowed in imapsieve")
	}
	opts, err := st.parseDuplicateRuntime(args)
	if err != nil {
		return false, err
	}
	uid, ok := st.resolveDuplicateKey(opts)
	if !ok {
		return false, nil
	}
	if opts.seconds == 0 {
		return false, nil
	}
	poolKey := opts.handle + "\x00" + uid
	if cached, seen := st.dupChecked[poolKey]; seen {
		return cached, nil
	}
	isDup, err := st.lookupDuplicateStore(opts.handle, uid)
	if err != nil {
		return false, err
	}
	st.dupChecked[poolKey] = isDup
	if !isDup || opts.last {
		exp := st.now.Add(time.Duration(opts.seconds) * time.Second)
		st.pendingDups[poolKey] = DuplicateRecord{
			Handle:       opts.handle,
			UniqueID:     uid,
			ExpiresAt:    exp,
			RefreshOnHit: opts.last,
		}
	}
	return isDup, nil
}

func (st *evalState) parseDuplicateRuntime(args []Arg) (duplicateOpts, error) {
	defSec := st.in.Options.DefaultDuplicateSeconds
	if defSec <= 0 {
		defSec = DefaultDuplicateSeconds
	}
	maxSec := st.in.Options.MaxDuplicateSeconds
	if maxSec <= 0 {
		maxSec = MaxDuplicateSeconds
	}
	opts := duplicateOpts{header: "Message-ID", seconds: int64(defSec)}
	for i := 0; i < len(args); {
		tag := args[i].Text
		switch tag {
		case "last":
			opts.last = true
			i++
		case "seconds":
			sec := min(args[i+1].Num, int64(maxSec))
			opts.seconds = sec
			i += 2
		default:
			if err := st.applyDupStringOpt(&opts, tag, args[i+1].Text); err != nil {
				return duplicateOpts{}, err
			}
			i += 2
		}
	}
	return opts, nil
}

func (st *evalState) applyDupStringOpt(opts *duplicateOpts, tag, raw string) error {
	v, err := st.expand(raw)
	if err != nil {
		return err
	}
	switch tag {
	case "handle":
		opts.handle = v
	case "header":
		opts.header = v
		opts.hasUnique = false
	case "uniqueid":
		opts.uniqueID = v
		opts.hasUnique = true
	}
	return nil
}

func (st *evalState) resolveDuplicateKey(opts duplicateOpts) (string, bool) {
	if opts.hasUnique {
		return opts.uniqueID, true
	}
	if !validHeaderFieldName(opts.header) {
		return "", false
	}
	vals := st.msg.matchingHeaders([]string{opts.header}, 1, false)
	if len(vals) == 0 {
		return "", false
	}
	unfolded := strings.Join(strings.Fields(vals[0]), " ")
	return strings.TrimSpace(unfolded), true
}

func (st *evalState) lookupDuplicateStore(handle, uid string) (bool, error) {
	if st.in.Duplicates == nil {
		return false, nil
	}
	return st.in.Duplicates.IsDuplicate(handle, uid, st.now)
}
