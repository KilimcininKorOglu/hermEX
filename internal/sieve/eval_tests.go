package sieve

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var testEvaluators = map[string]func(*evalState, Test) (bool, error){
	"true":                     func(*evalState, Test) (bool, error) { return true, nil },
	"false":                    func(*evalState, Test) (bool, error) { return false, nil },
	"size":                     func(st *evalState, t Test) (bool, error) { return evalSize(len(st.in.Raw), t.Args), nil },
	"exists":                   func(st *evalState, t Test) (bool, error) { return st.evalExists(t.Args) },
	"header":                   func(st *evalState, t Test) (bool, error) { return st.evalHeader(t.Args) },
	"address":                  (*evalState).evalAddrOrEnv,
	"envelope":                 (*evalState).evalAddrOrEnv,
	"string":                   func(st *evalState, t Test) (bool, error) { return st.evalStringTest(t.Args) },
	"hasflag":                  func(st *evalState, t Test) (bool, error) { return st.evalHasFlag(t.Args) },
	"date":                     (*evalState).evalDateTest,
	"currentdate":              (*evalState).evalDateTest,
	"mailboxexists":            func(st *evalState, t Test) (bool, error) { return st.evalMailboxExists(t.Args) },
	"specialuse_exists":        func(st *evalState, t Test) (bool, error) { return st.evalSpecialUseExists(t.Args) },
	"body":                     func(st *evalState, t Test) (bool, error) { return st.evalBody(t.Args) },
	"duplicate":                func(st *evalState, t Test) (bool, error) { return st.evalDuplicateTest(t.Args) },
	"spamtest":                 func(st *evalState, t Test) (bool, error) { return st.evalSpamTest(t.Args) },
	"virustest":                func(st *evalState, t Test) (bool, error) { return st.evalVirusTest(t.Args) },
	"environment":              func(st *evalState, t Test) (bool, error) { return st.evalEnvironmentTest(t.Args) },
	"metadata":                 func(st *evalState, t Test) (bool, error) { return st.evalMetadataTest(t.Args) },
	"metadataexists":           func(st *evalState, t Test) (bool, error) { return st.evalMetadataExistsTest(t.Args) },
	"servermetadata":           func(st *evalState, t Test) (bool, error) { return st.evalServerMetadataTest(t.Args) },
	"servermetadataexists":     func(st *evalState, t Test) (bool, error) { return st.evalServerMetadataExistsTest(t.Args) },
	"valid_notify_method":      func(st *evalState, t Test) (bool, error) { return st.evalValidNotifyMethod(t.Args) },
	"notify_method_capability": func(st *evalState, t Test) (bool, error) { return st.evalNotifyMethodCapability(t.Args) },
	"valid_ext_list":           func(st *evalState, t Test) (bool, error) { return st.evalValidExtList(t.Args) },
	"mailboxidexists":          func(st *evalState, t Test) (bool, error) { return st.evalMailboxIDExists(t.Args) },
}

func (st *evalState) evalTest(t Test) (bool, error) {
	switch t.Name {
	case "not":
		ok, err := st.evalTest(*t.Child)
		return !ok, err
	case "allof":
		return st.evalAllOf(t.List)
	case "anyof":
		return st.evalAnyOf(t.List)
	}
	fn, ok := testEvaluators[t.Name]
	if !ok {
		return false, fmt.Errorf("unknown test %q", t.Name)
	}
	return fn(st, t)
}

func (st *evalState) evalAllOf(list []Test) (bool, error) {
	for _, sub := range list {
		ok, err := st.evalTest(sub)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func (st *evalState) evalAnyOf(list []Test) (bool, error) {
	for _, sub := range list {
		ok, err := st.evalTest(sub)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func evalSize(msgBytes int, args []Arg) bool {
	limit := int(args[1].Num)
	if args[0].Text == "over" {
		return msgBytes > limit
	}
	return msgBytes < limit
}

func (st *evalState) evalExists(args []Arg) (bool, error) {
	return st.evalMIMEExists(args)
}

func (st *evalState) applyMatchTag(spec *matchSpec, args []Arg, i int) (int, error) {
	switch args[i].Text {
	case "is", "contains", "matches", "regex", "list":
		spec.matchType = args[i].Text
		return 1, nil
	case "value", "count":
		spec.matchType = args[i].Text
		op, err := st.expand(args[i+1].Text)
		spec.relOp = strings.ToLower(op)
		return 2, err
	case "comparator":
		comp, err := st.expand(args[i+1].Text)
		spec.comparator = strings.ToLower(comp)
		return 2, err
	default:
		return 1, nil
	}
}

func (st *evalState) evalHeader(args []Arg) (bool, error) {
	opts, i, err := st.parseMIMETestRuntime(args)
	if err != nil {
		return false, err
	}
	names, err := st.expandList(argStrings(args[i]))
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+1]))
	if err != nil {
		return false, err
	}
	var vals []string
	if opts.useMIME {
		vals = collectMIMEHeaderValues(st.targetMIMENodes(true, opts.anyChild), names, opts)
	} else {
		vals = st.msg.matchingHeaders(names, opts.idx, opts.fromLast)
	}
	return st.matchValues(opts.spec, vals, keys)
}

func (st *evalState) evalAddrOrEnv(t Test) (bool, error) {
	if t.Name == "envelope" && st.in.IMAPSieve {
		return false, fmt.Errorf("envelope test is not allowed in imapsieve")
	}
	opts, i, err := st.parseMIMETestRuntime(t.Args)
	if err != nil {
		return false, err
	}
	fields, err := st.expandList(argStrings(t.Args[i]))
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(t.Args[i+1]))
	if err != nil {
		return false, err
	}
	vals, err := st.resolveAddrOrEnvVals(t.Name == "envelope", opts, fields)
	if err != nil {
		return false, err
	}
	return st.matchValues(opts.spec, vals, keys)
}

func (st *evalState) resolveAddrOrEnvVals(isEnv bool, opts mimeTestOpts, fields []string) ([]string, error) {
	if !isEnv && opts.useMIME {
		nodes := st.targetMIMENodes(true, opts.anyChild)
		return extractMIMEAddressValues(nodes, fields, opts.idx, opts.fromLast, opts.addrPart, st.in.Options.PlusAddressing), nil
	}
	return st.collectAddressValues(isEnv, fields, opts.idx, opts.fromLast, opts.addrPart)
}

func (st *evalState) collectAddressValues(isEnv bool, fields []string, idx int, fromLast bool, addrPart string) ([]string, error) {
	rawAddrs, err := st.rawAddrsForTest(isEnv, fields, idx, fromLast)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range rawAddrs {
		if a == "" {
			if addrPart == "" || addrPart == "all" {
				out = append(out, "")
			}
			continue
		}
		if part, ok := extractAddressPart(a, addrPart, st.in.Options.PlusAddressing); ok {
			out = append(out, part)
		}
	}
	return out, nil
}

func (st *evalState) rawAddrsForTest(isEnv bool, fields []string, idx int, fromLast bool) ([]string, error) {
	if isEnv {
		return st.envelopeAddrs(fields)
	}
	validFields := make([]string, 0, len(fields))
	for _, f := range fields {
		if addressHeadersAllowed[strings.ToLower(f)] {
			validFields = append(validFields, f)
		}
	}
	return extractAddresses(st.msg.matchingHeaders(validFields, idx, fromLast)), nil
}

func (st *evalState) envelopeAddrs(fields []string) ([]string, error) {
	var raw []string
	for _, f := range fields {
		switch strings.ToLower(f) {
		case "from":
			raw = append(raw, st.in.EnvelopeFrom)
		case "to":
			raw = append(raw, st.in.EnvelopeTo)
		default:
			return nil, fmt.Errorf("unknown envelope part %q", f)
		}
	}
	return raw, nil
}

func (st *evalState) evalStringTest(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	lefts, err := st.expandList(argStrings(args[i]))
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+1]))
	if err != nil {
		return false, err
	}
	return st.matchValues(spec, lefts, keys)
}

func (st *evalState) evalHasFlag(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	flagLists := []string{st.flags}
	keyArg := args[i]
	if i+1 < len(args) {
		varNames, err := st.expandList(argStrings(args[i]))
		if err != nil {
			return false, err
		}
		flagLists = make([]string, 0, len(varNames))
		for _, vn := range varNames {
			v, verr := st.readNamedVar(vn)
			if verr != nil {
				return false, verr
			}
			flagLists = append(flagLists, v)
		}
		keyArg = args[i+1]
	}
	keys, err := st.expandList(argStrings(keyArg))
	if err != nil {
		return false, err
	}
	return st.matchFlagLists(spec, flagLists, keys)
}

func (st *evalState) matchFlagLists(spec matchSpec, lists, keys []string) (bool, error) {
	if spec.matchType == "count" {
		total := 0
		for _, l := range lists {
			total += len(parseFlagList(l))
		}
		return st.matchCountValue(spec, total, keys)
	}
	expandedKeys := splitTagValues(keys)
	for _, rawList := range lists {
		if ok, err := st.matchOneFlagList(spec, parseFlagList(rawList), expandedKeys); err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

func (st *evalState) matchOneFlagList(spec matchSpec, flags, keys []string) (bool, error) {
	for _, flg := range flags {
		for _, k := range keys {
			ok, caps, err := comparePair(spec, flg, k)
			if err != nil {
				return false, err
			}
			if ok {
				if (spec.matchType == "matches" || spec.matchType == "regex") && st.requires["variables"] {
					st.matchVars = caps
				}
				return true, nil
			}
		}
	}
	return false, nil
}

func (st *evalState) evalDateTest(t Test) (bool, error) {
	isCurrent := t.Name == "currentdate"
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	idx, fromLast, origZone, zoneStr := 0, false, false, ""
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		step, err := st.applyDateTag(&spec, &idx, &fromLast, &origZone, &zoneStr, t.Args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	return st.runDateMatch(isCurrent, spec, idx, fromLast, origZone, zoneStr, t.Args[i:])
}

func (st *evalState) applyDateTag(spec *matchSpec, idx *int, fromLast, origZone *bool, zoneStr *string, args []Arg, i int) (int, error) {
	switch args[i].Text {
	case "originalzone":
		*origZone = true
		return 1, nil
	case "zone":
		z, err := st.expand(args[i+1].Text)
		*zoneStr = z
		return 2, err
	default:
		return st.applyTestTag(spec, idx, fromLast, nil, args, i)
	}
}

func (st *evalState) runDateMatch(isCurrent bool, spec matchSpec, idx int, fromLast, origZone bool, zoneStr string, posArgs []Arg) (bool, error) {
	tm, partArgIdx, ok, err := st.resolveDateSubject(isCurrent, idx, fromLast, posArgs)
	if err != nil {
		return false, err
	}
	part, err := st.expand(posArgs[partArgIdx].Text)
	if err != nil {
		return false, err
	}
	var vals []string
	if ok {
		shifted, zerr := applyDateZone(tm, origZone, zoneStr, st.zone)
		if zerr != nil {
			return false, zerr
		}
		if formatted, fok := formatDatePart(shifted, part); fok {
			vals = []string{formatted}
		}
	}
	keys, err := st.expandList(argStrings(posArgs[partArgIdx+1]))
	if err != nil {
		return false, err
	}
	return st.matchValues(spec, vals, keys)
}

func (st *evalState) resolveDateSubject(isCurrent bool, idx int, fromLast bool, posArgs []Arg) (time.Time, int, bool, error) {
	if isCurrent {
		return st.now, 0, true, nil
	}
	hdrName, err := st.expand(posArgs[0].Text)
	if err != nil {
		return time.Time{}, 0, false, err
	}
	rawHdrs := st.msg.matchingHeaders([]string{hdrName}, idx, fromLast)
	if len(rawHdrs) == 0 {
		return time.Time{}, 1, false, nil
	}
	tm, ok := extractHeaderDate(rawHdrs[0])
	return tm, 1, ok, nil
}

func applyDateZone(tm time.Time, origZone bool, zoneStr string, defZone *time.Location) (time.Time, error) {
	if zoneStr != "" {
		loc, ok := parseZoneOffset(zoneStr)
		if !ok {
			return time.Time{}, fmt.Errorf("invalid :zone %q", zoneStr)
		}
		return tm.In(loc), nil
	}
	if origZone {
		return tm, nil
	}
	return tm.In(defZone), nil
}

func (st *evalState) evalMailboxExists(args []Arg) (bool, error) {
	if st.in.Mailboxes == nil {
		return false, nil
	}
	names, err := st.expandList(argStrings(args[0]))
	if err != nil {
		return false, err
	}
	for _, n := range names {
		ok, err := st.in.Mailboxes.MailboxExists(n)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func (st *evalState) evalSpecialUseExists(args []Arg) (bool, error) {
	if st.in.Mailboxes == nil {
		return false, nil
	}
	mailbox := ""
	attrArg := args[0]
	if len(args) == 2 {
		var err error
		if mailbox, err = st.expand(args[0].Text); err != nil {
			return false, err
		}
		attrArg = args[1]
	}
	attrs, err := st.expandList(argStrings(attrArg))
	if err != nil {
		return false, err
	}
	for _, attr := range attrs {
		if ok, err := st.checkOneSpecialUse(mailbox, attr); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func (st *evalState) checkOneSpecialUse(mailbox, attr string) (bool, error) {
	if mailbox != "" {
		return st.in.Mailboxes.HasSpecialUse(mailbox, attr)
	}
	_, ok, err := st.in.Mailboxes.SpecialUseMailbox(attr)
	return ok, err
}

func (st *evalState) applyTestTag(spec *matchSpec, idx *int, fromLast *bool, addrPart *string, args []Arg, i int) (int, error) {
	tag := args[i].Text
	if tag == "last" {
		*fromLast = true
		return 1, nil
	}
	if tag == "index" {
		*idx = int(args[i+1].Num)
		return 2, nil
	}
	if addrPart != nil && isAddrPartTag(tag) {
		*addrPart = tag
		return 1, nil
	}
	return st.applyMatchTag(spec, args, i)
}

func (st *evalState) matchValues(spec matchSpec, vals, keys []string) (bool, error) {
	if spec.matchType == "list" {
		return st.matchExtListValues(vals, keys)
	}
	if spec.matchType == "count" {
		return st.matchCountValue(spec, len(vals), keys)
	}
	for _, v := range vals {
		for _, k := range keys {
			ok, caps, err := comparePair(spec, v, k)
			if err != nil {
				return false, err
			}
			if ok {
				if (spec.matchType == "matches" || spec.matchType == "regex") && st.requires["variables"] {
					st.matchVars = caps
				}
				return true, nil
			}
		}
	}
	return false, nil
}

func (st *evalState) matchCountValue(spec matchSpec, count int, keys []string) (bool, error) {
	cStr := strconv.Itoa(count)
	rel := matchSpec{comparator: spec.comparator, matchType: "value", relOp: spec.relOp}
	for _, k := range keys {
		ok, caps, err := comparePair(rel, cStr, k)
		if err != nil {
			return false, err
		}
		if ok && len(caps) >= 0 {
			return true, nil
		}
	}
	return false, nil
}
