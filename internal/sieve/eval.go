package sieve

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type evalState struct {
	requires             map[string]bool
	vars                 map[string]string
	globalVars           map[string]string
	globalDeclared       map[string]bool
	includedOnce         map[string]bool
	includeStack         []string
	includeDepth         int
	dupChecked           map[string]bool
	pendingDups          map[string]DuplicateRecord
	matchVars            []string
	flags                string
	flagsDirty           bool
	msg                  parsedMessage
	mimeRoot             *mimeNode
	curPart              *mimeNode
	mimeDirty            bool
	breakPending         bool
	breakTarget          string
	protectedOrigHeaders bool
	in                   Input
	out                  Outcome
	stopped              bool
	returning            bool
	actions              int
	redirects            int
	maxActions           int
	maxRedirects         int
	vacated              bool
	hasActionFile        bool
	hasKeepOrDisc        bool
	hasReject            bool
	zone                 *time.Location
	now                  time.Time
}

// Evaluate executes a compiled Sieve script against in, falling back to an
// unmodified implicit keep whenever any runtime error occurs (RFC 5228 §2.10.6).
func Evaluate(sc *Script, in Input) Outcome {
	if err := checkScriptAllowedForContext(sc, in.IMAPSieve); err != nil {
		return Outcome{ImplicitKeep: true, RuntimeErr: err}
	}
	st := newEvalState(sc, in)
	if err := st.execBlock(sc.Commands); err != nil {
		return Outcome{ImplicitKeep: true, RuntimeErr: err}
	}
	return finalizeOutcome(st)
}

func finalizeOutcome(st *evalState) Outcome {
	if st.hasReject && (st.hasActionFile || st.hasKeepOrDisc || st.redirects > 0 || st.vacated) {
		return Outcome{
			ImplicitKeep: true,
			RuntimeErr:   fmt.Errorf("reject/ereject cannot be combined with other delivery actions"),
		}
	}
	if st.out.ImplicitKeep || st.out.ExplicitKeep {
		st.out.KeepFlags = parseFlagList(st.flags)
	}
	if st.flagsDirty {
		st.out.FlagsModified = true
		st.out.FinalFlags = parseFlagList(st.flags)
	}
	st.out.ModifiedRaw = serializeModifiedOutcome(st)
	st.out.DuplicateRecords = collectSortedDups(st.pendingDups)
	return st.out
}

func serializeModifiedOutcome(st *evalState) []byte {
	if st.mimeDirty && st.mimeRoot != nil {
		return serializeMIMENode(st.mimeRoot)
	}
	if st.msg.headerDirty {
		return st.msg.serialize()
	}
	return nil
}

func collectSortedDups(m map[string]DuplicateRecord) []DuplicateRecord {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]DuplicateRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func newEvalState(sc *Script, in Input) *evalState {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	zone := in.Zone
	if zone == nil {
		zone = time.UTC
	}
	maxAct := in.Options.MaxActions
	if maxAct <= 0 {
		maxAct = DefaultMaxActions
	}
	maxRedir := in.Options.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = DefaultMaxRedirects
	}
	reqs := map[string]bool{}
	if sc != nil {
		reqs = sc.Requires
	}
	return &evalState{
		requires:       reqs,
		vars:           map[string]string{},
		globalVars:     map[string]string{},
		globalDeclared: map[string]bool{},
		includedOnce:   map[string]bool{},
		dupChecked:     map[string]bool{},
		pendingDups:    map[string]DuplicateRecord{},
		msg:            parseRawMessage(in.Raw),
		in:             in,
		out:            Outcome{ImplicitKeep: true},
		maxActions:     maxAct,
		maxRedirects:   maxRedir,
		zone:           zone,
		now:            now.In(zone),
	}
}

func (st *evalState) execBlock(cmds []Command) error {
	taken := false
	for _, cmd := range cmds {
		if st.stopped || st.returning || st.breakPending {
			return nil
		}
		didTake, err := st.execConditional(cmd, taken)
		if err != nil {
			return err
		}
		if didTake >= 0 {
			taken = didTake > 0
			continue
		}
		taken = false
		if err := st.execCommand(cmd); err != nil {
			return err
		}
	}
	return nil
}

// execConditional returns -1 if cmd is not if/elsif/else, else 1/0 tracking
// whether an earlier branch in the chain matched.
func (st *evalState) execConditional(cmd Command, prevTaken bool) (int, error) {
	switch cmd.Name {
	case "if":
		return st.runBranch(cmd)
	case "elsif":
		if prevTaken {
			return 1, nil
		}
		return st.runBranch(cmd)
	case "else":
		if prevTaken {
			return 1, nil
		}
		if err := st.execBlock(cmd.Block); err != nil {
			return 0, err
		}
		return 1, nil
	default:
		return -1, nil
	}
}

func (st *evalState) runBranch(cmd Command) (int, error) {
	if cmd.Test == nil {
		return 0, nil
	}
	matched, err := st.evalTest(*cmd.Test)
	if err != nil {
		return 0, err
	}
	if !matched {
		return 0, nil
	}
	if err := st.execBlock(cmd.Block); err != nil {
		return 0, err
	}
	return 1, nil
}

var commandExecutors = map[string]func(*evalState, Command) error{
	"require":      func(*evalState, Command) error { return nil },
	"stop":         func(st *evalState, _ Command) error { st.stopped = true; return nil },
	"keep":         (*evalState).execKeep,
	"discard":      func(st *evalState, _ Command) error { return st.execDiscard() },
	"fileinto":     (*evalState).execFileInto,
	"redirect":     (*evalState).execRedirect,
	"reject":       (*evalState).execReject,
	"ereject":      (*evalState).execReject,
	"set":          (*evalState).execSet,
	"setflag":      (*evalState).execFlagCmd,
	"addflag":      (*evalState).execFlagCmd,
	"removeflag":   (*evalState).execFlagCmd,
	"vacation":     (*evalState).execVacation,
	"addheader":    (*evalState).execAddHeader,
	"deleteheader": (*evalState).execDeleteHeader,
	"return":       (*evalState).execReturn,
	"global":       (*evalState).execGlobal,
	"notify":       (*evalState).execNotify,
	"break":        (*evalState).execBreak,
	"replace":      (*evalState).execReplace,
	"enclose":      (*evalState).execEnclose,
	"extracttext":  (*evalState).execExtractText,
}

func (st *evalState) execCommand(cmd Command) error {
	if cmd.Name == "include" {
		return st.execInclude(cmd)
	}
	if cmd.Name == "foreverypart" {
		return st.execForEveryPart(cmd)
	}
	fn, ok := commandExecutors[cmd.Name]
	if !ok {
		return fmt.Errorf("unknown command %q", cmd.Name)
	}
	return fn(st, cmd)
}

func (st *evalState) countAction() error {
	st.actions++
	if st.actions > st.maxActions {
		return fmt.Errorf("action limit %d exceeded", st.maxActions)
	}
	return nil
}

func splitTagValues(list []string) []string {
	var raw []string
	for _, s := range list {
		raw = append(raw, strings.Fields(s)...)
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range raw {
		if validIMAPFlag(f) && !seen[strings.ToLower(f)] {
			seen[strings.ToLower(f)] = true
			out = append(out, f)
		}
	}
	return out
}

func validIMAPFlag(f string) bool {
	if f == "" || strings.EqualFold(f, `\Recent`) {
		return false
	}
	for i := 0; i < len(f); i++ {
		c := f[i]
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func parseFlagList(raw string) []string {
	return splitTagValues([]string{raw})
}
