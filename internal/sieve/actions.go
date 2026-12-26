package sieve

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

func (st *evalState) execKeep(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	st.out.ImplicitKeep = false
	st.out.ExplicitKeep = true
	st.hasKeepOrDisc = true
	flags, err := st.extractFlagOverride(cmd.Args)
	if err != nil {
		return err
	}
	if flags != nil {
		st.flags = strings.Join(flags, " ")
	}
	return nil
}

func (st *evalState) execDiscard() error {
	if err := st.countAction(); err != nil {
		return err
	}
	st.out.ImplicitKeep = false
	st.out.Discard = true
	st.hasKeepOrDisc = true
	return nil
}

func (st *evalState) extractFlagOverride(args []Arg) ([]string, error) {
	for i := 0; i+1 < len(args); i++ {
		if args[i].Kind == ArgTag && args[i].Text == "flags" {
			exp, err := st.expandList(argStrings(args[i+1]))
			if err != nil {
				return nil, err
			}
			return splitTagValues(exp), nil
		}
	}
	return nil, nil
}

type fileIntoOpts struct {
	isCopy     bool
	create     bool
	mailboxID  string
	specialUse string
	flags      []string
	hasFlags   bool
}

func (st *evalState) execFileInto(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	opts, mailboxArg, err := st.parseFileIntoRuntime(cmd.Args)
	if err != nil {
		return err
	}
	mailbox, err := st.expand(mailboxArg)
	if err != nil {
		return err
	}
	resolved, matchedID, err := st.resolveMailboxIDTarget(mailbox, opts.mailboxID)
	if err != nil {
		return err
	}
	if !matchedID {
		resolved, err = st.resolveSpecialUseTarget(mailbox, opts.specialUse)
		if err != nil {
			return err
		}
	}
	flags := parseFlagList(st.flags)
	if opts.hasFlags {
		flags = opts.flags
	}
	if !opts.isCopy {
		st.out.ImplicitKeep = false
		st.hasActionFile = true
	}
	st.appendOrUpdateFileInto(FileAction{
		Mailbox:    resolved,
		MailboxID:  opts.mailboxID,
		SpecialUse: opts.specialUse,
		Create:     opts.create && !matchedID,
		Flags:      flags,
		IsCopy:     opts.isCopy,
	})
	return nil
}

func (st *evalState) parseFileIntoRuntime(args []Arg) (fileIntoOpts, string, error) {
	var opts fileIntoOpts
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		tag := args[i].Text
		if tag == "copy" {
			opts.isCopy = true
			i++
			continue
		}
		if tag == "create" {
			opts.create = true
			i++
			continue
		}
		step, err := st.parseFileIntoArgTag(&opts, args, i, tag)
		if err != nil {
			return fileIntoOpts{}, "", err
		}
		i += step
	}
	return opts, args[i].Text, nil
}

func (st *evalState) parseFileIntoArgTag(opts *fileIntoOpts, args []Arg, i int, tag string) (int, error) {
	if tag == "flags" {
		exp, err := st.expandList(argStrings(args[i+1]))
		if err != nil {
			return 0, err
		}
		opts.flags = splitTagValues(exp)
		opts.hasFlags = true
		return 2, nil
	}
	if tag == "specialuse" {
		su, err := st.expand(args[i+1].Text)
		if err != nil {
			return 0, err
		}
		opts.specialUse = su
		return 2, nil
	}
	if tag == "mailboxid" {
		id, err := st.expand(args[i+1].Text)
		if err != nil {
			return 0, err
		}
		opts.mailboxID = id
		return 2, nil
	}
	return 1, nil
}

func (st *evalState) resolveSpecialUseTarget(fallback, attr string) (string, error) {
	if attr == "" || st.in.Mailboxes == nil {
		return fallback, nil
	}
	m, ok, err := st.in.Mailboxes.SpecialUseMailbox(attr)
	if err != nil {
		return "", err
	}
	if ok && m != "" {
		return m, nil
	}
	return fallback, nil
}

func (st *evalState) appendOrUpdateFileInto(fa FileAction) {
	for i := range st.out.FileInto {
		if strings.EqualFold(st.out.FileInto[i].Mailbox, fa.Mailbox) {
			st.out.FileInto[i].Flags = fa.Flags
			st.out.FileInto[i].Create = st.out.FileInto[i].Create || fa.Create
			st.out.FileInto[i].IsCopy = st.out.FileInto[i].IsCopy && fa.IsCopy
			return
		}
	}
	st.out.FileInto = append(st.out.FileInto, fa)
}

func parseRedirectArgs(args []Arg) (int, bool, bool) {
	isCopy, isList := false, false
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		switch args[i].Text {
		case "copy":
			isCopy = true
		case "list":
			isList = true
		}
		i++
	}
	return i, isCopy, isList
}

func (st *evalState) execRedirect(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	i, isCopy, isList := parseRedirectArgs(cmd.Args)
	rawAddr := cmd.Args[i].Text
	if isList {
		return st.execRedirectList(isCopy, rawAddr)
	}
	st.redirects++
	if st.redirects > st.maxRedirects {
		return fmt.Errorf("redirect limit %d exceeded", st.maxRedirects)
	}
	addr, err := st.expand(rawAddr)
	if err != nil {
		return err
	}
	if !validateSieveEmailAddr(addr) {
		return fmt.Errorf("invalid redirect target %q", addr)
	}
	if !isCopy {
		st.out.ImplicitKeep = false
	}
	st.out.Redirects = append(st.out.Redirects, RedirectAction{Address: addr, IsCopy: isCopy})
	return nil
}

func (st *evalState) execReject(cmd Command) error {
	if st.in.IMAPSieve {
		return fmt.Errorf("reject/ereject is not allowed in imapsieve")
	}
	if err := st.countAction(); err != nil {
		return err
	}
	if st.hasReject {
		return fmt.Errorf("multiple reject/ereject actions")
	}
	reason, err := st.expand(cmd.Args[0].Text)
	if err != nil {
		return err
	}
	st.hasReject = true
	st.out.ImplicitKeep = false
	st.out.Reject = reason
	st.out.IsEreject = cmd.Name == "ereject"
	return nil
}

func (st *evalState) execSet(cmd Command) error {
	i, mods, err := parseSetModsFromArgs(cmd)
	if err != nil {
		return err
	}
	rawName := cmd.Args[i].Text
	val, err := st.expand(cmd.Args[i+1].Text)
	if err != nil {
		return err
	}
	applied := applySetModifiers(val, mods)
	return st.writeNamedVar(rawName, applied)
}

func (st *evalState) writeNamedVar(rawName, val string) error {
	if ident, isGlobal := parseGlobalVarName(rawName); isGlobal {
		if !st.requires["include"] {
			return fmt.Errorf("global namespace requires include extension")
		}
		st.globalVars[ident] = val
		return nil
	}
	low := strings.ToLower(rawName)
	if st.globalDeclared[low] {
		st.globalVars[low] = val
		return nil
	}
	st.vars[low] = val
	return nil
}

func (st *evalState) execFlagCmd(cmd Command) error {
	varName := ""
	flagsArg := cmd.Args[0]
	if len(cmd.Args) == 2 {
		varName = strings.ToLower(cmd.Args[0].Text)
		flagsArg = cmd.Args[1]
	}
	exp, err := st.expandList(argStrings(flagsArg))
	if err != nil {
		return err
	}
	cur := st.flags
	if varName != "" {
		v, verr := st.readNamedVar(varName)
		if verr != nil {
			return verr
		}
		cur = v
	}
	updated := updateFlagsString(cmd.Name, parseFlagList(cur), splitTagValues(exp))
	joined := strings.Join(updated, " ")
	if varName != "" {
		return st.writeNamedVar(varName, joined)
	}
	st.flags = joined
	st.flagsDirty = true
	return nil
}

func updateFlagsString(op string, cur, incoming []string) []string {
	switch op {
	case "setflag":
		return incoming
	case "addflag":
		out := append([]string(nil), cur...)
		for _, f := range incoming {
			if !containsFold(out, f) {
				out = append(out, f)
			}
		}
		return out
	case "removeflag":
		var out []string
		for _, f := range cur {
			if !containsFold(incoming, f) {
				out = append(out, f)
			}
		}
		return out
	default:
		return cur
	}
}

func (st *evalState) execVacation(cmd Command) error {
	if st.in.IMAPSieve {
		return fmt.Errorf("vacation is not allowed in imapsieve")
	}
	if err := st.countAction(); err != nil {
		return err
	}
	if st.vacated {
		return fmt.Errorf("vacation can only run once per message")
	}
	st.vacated = true
	va, err := st.buildVacationAction(cmd.Args)
	if err != nil {
		return err
	}
	st.out.Vacation = &va
	return nil
}

func (st *evalState) buildVacationAction(args []Arg) (VacationAction, error) {
	va := VacationAction{Days: DefaultVacationDays, Seconds: DefaultVacationDays * 86400}
	var fcc FCCAction
	hasFCC := false
	rawSigParts := []string{}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, sigPart, usedFCC, err := st.stepVacationArg(&va, &fcc, args, i)
		if err != nil {
			return VacationAction{}, err
		}
		if usedFCC {
			hasFCC = true
		}
		if sigPart != "" {
			rawSigParts = append(rawSigParts, sigPart)
		}
		i += step
	}
	if err := st.finalizeVacationReason(&va, args[i].Text, rawSigParts); err != nil {
		return VacationAction{}, err
	}
	if hasFCC {
		va.FCC = &fcc
	}
	return va, nil
}

func (st *evalState) stepVacationArg(va *VacationAction, fcc *FCCAction, args []Arg, i int) (int, string, bool, error) {
	if step, matched, err := st.applyFCCTag(fcc, args, i); matched {
		return step, "", args[i].Text == "fcc", err
	}
	step, sigPart, err := st.applyVacationTag(va, args, i)
	return step, sigPart, false, err
}

func (st *evalState) finalizeVacationReason(va *VacationAction, rawReason string, rawSigParts []string) error {
	rawSigParts = append(rawSigParts, "r:"+rawReason)
	reason, err := st.expand(rawReason)
	if err != nil {
		return err
	}
	va.Reason = reason
	va.TemplateID = va.Handle
	if va.TemplateID == "" {
		va.TemplateID = strings.Join(rawSigParts, "\x00")
	}
	sum := sha256.Sum256([]byte(va.TemplateID))
	va.HandleKey = hex.EncodeToString(sum[:16])
	if va.Handle != "" {
		va.HandleKey = "h:" + hex.EncodeToString(sum[:16])
	}
	return nil
}

func (st *evalState) applyVacationTag(va *VacationAction, args []Arg, i int) (int, string, error) {
	switch args[i].Text {
	case "mime":
		va.MIME = true
		return 1, "m:1", nil
	case "days":
		d := clampVacationDays(int(args[i+1].Num))
		va.Days = d
		va.Seconds = d * 86400
		va.HasSeconds = false
		return 2, "", nil
	case "seconds":
		sec := clampVacationSeconds(int(args[i+1].Num), st.in.Options)
		va.Seconds = sec
		va.HasSeconds = true
		return 2, "", nil
	case "subject":
		v, err := st.expand(args[i+1].Text)
		va.Subject = v
		return 2, "s:" + args[i+1].Text, err
	case "from":
		v, err := st.expand(args[i+1].Text)
		va.From = v
		return 2, "f:" + args[i+1].Text, err
	case "handle":
		v, err := st.expand(args[i+1].Text)
		va.Handle = v
		return 2, "", err
	case "addresses":
		list, err := st.expandList(argStrings(args[i+1]))
		va.Addresses = list
		return 2, "", err
	default:
		return 1, "", nil
	}
}

func clampVacationSeconds(sec int, opts Options) int {
	minSec := opts.MinVacationSeconds
	if minSec <= 0 && !opts.AllowZeroVacationSec {
		minSec = DefaultMinVacationSeconds
	}
	maxSec := opts.MaxVacationSeconds
	if maxSec <= 0 {
		maxSec = DefaultMaxVacationSeconds
	}
	if sec < minSec {
		return minSec
	}
	if sec > maxSec {
		return maxSec
	}
	return sec
}

func clampVacationDays(d int) int {
	if d < MinVacationDays {
		return MinVacationDays
	}
	if d > MaxVacationDays {
		return MaxVacationDays
	}
	return d
}

func (st *evalState) execAddHeader(cmd Command) error {
	last := false
	idx := 0
	if cmd.Args[0].Kind == ArgTag && cmd.Args[0].Text == "last" {
		last = true
		idx = 1
	}
	name, err := st.expand(cmd.Args[idx].Text)
	if err != nil {
		return err
	}
	val, err := st.expand(cmd.Args[idx+1].Text)
	if err != nil {
		return err
	}
	if !validHeaderFieldName(name) || strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("invalid addheader field/value")
	}
	hf := headerField{name: name, val: val}
	if last {
		st.msg.headers = append(st.msg.headers, hf)
	} else {
		st.msg.headers = append([]headerField{hf}, st.msg.headers...)
	}
	st.msg.headerDirty = true
	return nil
}

type deleteHeaderOpts struct {
	index    int
	fromLast bool
	hasVals  bool
	spec     matchSpec
	patterns []string
}

func (st *evalState) execDeleteHeader(cmd Command) error {
	opts, fieldName, err := st.parseDeleteHeaderRuntime(cmd.Args)
	if err != nil {
		return err
	}
	if !validHeaderFieldName(fieldName) {
		return fmt.Errorf("invalid deleteheader field name %q", fieldName)
	}
	if isProtectedDeleteHeader(fieldName, st.protectedOrigHeaders) {
		return nil
	}
	matches := collectHeaderPositions(st.msg.headers, fieldName)
	toDrop := selectPositionsToDrop(matches, opts.index, opts.fromLast)
	kept := make([]headerField, 0, len(st.msg.headers))
	for pos, h := range st.msg.headers {
		if toDrop[pos] && headerMatchesDeletePatterns(h.val, opts) {
			st.msg.headerDirty = true
			continue
		}
		kept = append(kept, h)
	}
	st.msg.headers = kept
	return nil
}

func isProtectedDeleteHeader(fieldName string, protectOrig bool) bool {
	if strings.EqualFold(fieldName, "Received") || strings.EqualFold(fieldName, "Auto-Submitted") {
		return true
	}
	return protectOrig && (strings.EqualFold(fieldName, "Original-Subject") || strings.EqualFold(fieldName, "Original-From"))
}

func (st *evalState) parseDeleteHeaderRuntime(args []Arg) (deleteHeaderOpts, string, error) {
	opts := deleteHeaderOpts{spec: matchSpec{comparator: "i;ascii-casemap", matchType: "is"}}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyDeleteHeaderTag(&opts, args, i)
		if err != nil {
			return opts, "", err
		}
		i += step
	}
	name, err := st.expand(args[i].Text)
	if err != nil {
		return opts, "", err
	}
	if i+1 < len(args) {
		opts.hasVals = true
		opts.patterns, err = st.expandList(argStrings(args[i+1]))
		if err != nil {
			return opts, "", err
		}
	}
	return opts, name, nil
}

func (st *evalState) applyDeleteHeaderTag(opts *deleteHeaderOpts, args []Arg, i int) (int, error) {
	tag := args[i].Text
	switch tag {
	case "last":
		opts.fromLast = true
		return 1, nil
	case "index":
		opts.index = int(args[i+1].Num)
		return 2, nil
	default:
		return st.applyMatchTag(&opts.spec, args, i)
	}
}

func collectHeaderPositions(headers []headerField, fieldName string) []int {
	var pos []int
	for i, h := range headers {
		if strings.EqualFold(h.name, fieldName) {
			pos = append(pos, i)
		}
	}
	return pos
}

func selectPositionsToDrop(matches []int, index int, fromLast bool) map[int]bool {
	drop := map[int]bool{}
	if index <= 0 {
		for _, p := range matches {
			drop[p] = true
		}
		return drop
	}
	if index > len(matches) {
		return drop
	}
	target := matches[index-1]
	if fromLast {
		target = matches[len(matches)-index]
	}
	drop[target] = true
	return drop
}

func headerMatchesDeletePatterns(val string, opts deleteHeaderOpts) bool {
	if !opts.hasVals {
		return true
	}
	dec := strings.TrimSpace(decodeRFC2047(val))
	for _, pat := range opts.patterns {
		ok, caps, err := comparePair(opts.spec, dec, pat)
		if err == nil && ok && len(caps) >= 0 {
			return true
		}
	}
	return false
}
