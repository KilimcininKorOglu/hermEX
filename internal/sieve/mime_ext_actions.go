package sieve

import (
	"fmt"
	stdmime "mime"
	"strings"
	"time"
)

type mimeTestOpts struct {
	useMIME     bool
	anyChild    bool
	partKind    string // "", "type", "subtype", "contenttype", "param"
	paramNames  []string
	idx         int
	fromLast    bool
	addrPart    string
	spec        matchSpec
	hasPartKind bool
}

func (sc *Script) validateMIMEHeaderTags(t Test, allowPartKind, allowAddrPart bool) (int, error) {
	var st commonTagsState
	hasMIME, hasAnyChild, hasPart := false, false, false
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		tag := t.Args[i].Text
		step, handled, err := sc.checkOneMIMETag(t, i, tag, allowPartKind, &hasMIME, &hasAnyChild, &hasPart)
		if err != nil {
			return 0, err
		}
		if handled {
			i += step
			continue
		}
		step, err = sc.processCommonTag(t, i, tag, !allowPartKind || !hasMIME, allowAddrPart, &st)
		if err != nil {
			return 0, err
		}
		i += step
	}
	if err := finalizeMIMEHeaderTags(t.Line, hasMIME, hasAnyChild, hasPart, st); err != nil {
		return 0, err
	}
	return i, nil
}

func finalizeMIMEHeaderTags(line int, hasMIME, hasAnyChild, hasPart bool, st commonTagsState) error {
	if hasAnyChild && !hasMIME {
		return &CompileError{Line: line, Message: ":anychild requires :mime"}
	}
	if hasPart && !hasMIME {
		return &CompileError{Line: line, Message: "MIME part selector requires :mime"}
	}
	if st.hasLast && !st.hasIdx {
		return &CompileError{Line: line, Message: ":last requires :index"}
	}
	if st.hasList && st.hasComp {
		return &CompileError{Line: line, Message: ":list cannot be combined with :comparator"}
	}
	return nil
}

func (sc *Script) checkOneMIMETag(t Test, i int, tag string, allowPartKind bool, hasMIME, hasAnyChild, hasPart *bool) (int, bool, error) {
	switch tag {
	case "mime":
		*hasMIME = true
		return 1, true, sc.requireCap(t.Line, "mime")
	case "anychild":
		*hasAnyChild = true
		return 1, true, sc.requireCap(t.Line, "mime")
	case "type", "subtype", "contenttype", "param":
		return sc.checkMIMEPartSelector(t, i, tag, allowPartKind, hasPart)
	default:
		return 0, false, nil
	}
}

func (sc *Script) checkMIMEPartSelector(t Test, i int, tag string, allowPartKind bool, hasPart *bool) (int, bool, error) {
	if !allowPartKind {
		return 0, true, &CompileError{Line: t.Line, Message: fmt.Sprintf(":%s is only valid on header test", tag)}
	}
	if err := sc.requireCap(t.Line, "mime"); err != nil {
		return 0, true, err
	}
	if *hasPart {
		return 0, true, &CompileError{Line: t.Line, Message: "duplicate MIME selector tag"}
	}
	*hasPart = true
	if tag == "param" {
		if i+1 >= len(t.Args) || !isStrOrList(t.Args[i+1]) {
			return 0, true, &CompileError{Line: t.Line, Message: ":param requires string list"}
		}
		return 2, true, nil
	}
	return 1, true, nil
}

func (st *evalState) parseMIMETestRuntime(args []Arg) (mimeTestOpts, int, error) {
	opts := mimeTestOpts{
		addrPart: "all",
		spec:     matchSpec{comparator: "i;ascii-casemap", matchType: "is"},
	}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		tag := args[i].Text
		step, err := st.applyOneMIMETag(&opts, args, i, tag)
		if err != nil {
			return opts, 0, err
		}
		i += step
	}
	return opts, i, nil
}

func (st *evalState) applyOneMIMETag(opts *mimeTestOpts, args []Arg, i int, tag string) (int, error) {
	switch tag {
	case "mime":
		opts.useMIME = true
		return 1, nil
	case "anychild":
		opts.anyChild = true
		return 1, nil
	case "type", "subtype", "contenttype":
		opts.partKind = tag
		opts.hasPartKind = true
		return 1, nil
	case "param":
		names, err := st.expandList(argStrings(args[i+1]))
		opts.partKind = "param"
		opts.paramNames = names
		opts.hasPartKind = true
		return 2, err
	case "list":
		opts.spec.matchType = "list"
		return 1, nil
	default:
		return st.applyTestTag(&opts.spec, &opts.idx, &opts.fromLast, &opts.addrPart, args, i)
	}
}

func (st *evalState) targetMIMENodes(useMIME, anyChild bool) []*mimeNode {
	if !useMIME {
		return nil
	}
	start := st.currentMIMENode()
	if !anyChild {
		return []*mimeNode{start}
	}
	var nodes []*mimeNode
	start.walkDescendants(func(n *mimeNode) {
		nodes = append(nodes, n)
	})
	return nodes
}

func collectMIMEHeaderValues(nodes []*mimeNode, names []string, opts mimeTestOpts) []string {
	var out []string
	for _, n := range nodes {
		for _, h := range n.headers {
			if !containsFold(names, h.name) {
				continue
			}
			if !opts.hasPartKind {
				out = append(out, decodeRFC2047(h.val))
				continue
			}
			out = append(out, extractMIMEHeaderPartValues(h.name, h.val, opts)...)
		}
	}
	if opts.idx > 0 {
		return selectByIndex(out, opts.idx, opts.fromLast)
	}
	return out
}

func extractMIMEHeaderPartValues(name, val string, opts mimeTestOpts) []string {
	mt, params, err := stdmime.ParseMediaType(val)
	if err != nil {
		return nil
	}
	lowName := strings.ToLower(name)
	if opts.partKind == "param" {
		return extractMIMEParams(params, opts.paramNames)
	}
	if lowName == "content-disposition" {
		if opts.partKind == "subtype" {
			return []string{""}
		}
		return []string{strings.ToLower(mt)}
	}
	if lowName != "content-type" {
		return []string{""}
	}
	maj, min, hasSlash := strings.Cut(strings.ToLower(mt), "/")
	if !hasSlash {
		return []string{strings.ToLower(mt)}
	}
	switch opts.partKind {
	case "type":
		return []string{maj}
	case "subtype":
		return []string{min}
	default:
		return []string{strings.ToLower(mt)}
	}
}

func extractMIMEParams(params map[string]string, wanted []string) []string {
	var out []string
	for _, w := range wanted {
		for k, v := range params {
			if strings.EqualFold(k, w) {
				out = append(out, v)
			}
		}
	}
	return out
}

func (st *evalState) evalMIMEExists(args []Arg) (bool, error) {
	opts, i, err := st.parseMIMETestRuntime(args)
	if err != nil {
		return false, err
	}
	names, err := st.expandList(argStrings(args[i]))
	if err != nil {
		return false, err
	}
	if !opts.useMIME {
		for _, name := range names {
			if len(st.msg.matchingHeaders([]string{name}, 0, false)) == 0 {
				return false, nil
			}
		}
		return true, nil
	}
	nodes := st.targetMIMENodes(true, opts.anyChild)
	for _, name := range names {
		if len(collectMIMEHeaderValues(nodes, []string{name}, mimeTestOpts{})) == 0 {
			return false, nil
		}
	}
	return true, nil
}

func (sc *Script) validateReplace(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "replace"); err != nil {
		return err
	}
	hasMIME, hasSubjOrFrom := false, false
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		step, err := checkReplaceTag(cmd, i, tag, &hasMIME, &hasSubjOrFrom)
		if err != nil {
			return err
		}
		i += step
	}
	if hasMIME && hasSubjOrFrom {
		return &CompileError{Line: cmd.Line, Message: "replace :mime cannot be combined with :subject or :from"}
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "replace requires one replacement string"}
	}
	return nil
}

func checkReplaceTag(cmd Command, i int, tag string, hasMIME, hasSubjOrFrom *bool) (int, error) {
	switch tag {
	case "mime":
		*hasMIME = true
		return 1, nil
	case "subject", "from":
		if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("replace :%s requires string", tag)}
		}
		if tag == "from" && cmd.Args[i+1].IsConst && !validateSieveEmailAddr(cmd.Args[i+1].Text) {
			return 0, &CompileError{Line: cmd.Line, Message: "replace :from is not a valid email address"}
		}
		*hasSubjOrFrom = true
		return 2, nil
	default:
		return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("replace: unknown tag :%s", tag)}
	}
}

func (st *evalState) execReplace(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	isMIME, subj, from, rawText, err := st.parseReplaceRuntime(cmd.Args)
	if err != nil {
		return err
	}
	target := st.currentMIMENode()
	if st.curPart != nil {
		return st.replacePartNode(target, isMIME, rawText)
	}
	return st.replaceWholeMessage(target, isMIME, subj, from, rawText)
}

func (st *evalState) parseReplaceRuntime(args []Arg) (isMIME bool, subj, from, text string, err error) {
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		tag := args[i].Text
		if tag == "mime" {
			isMIME = true
			i++
			continue
		}
		v, verr := st.expand(args[i+1].Text)
		if verr != nil {
			return false, "", "", "", verr
		}
		switch tag {
		case "subject":
			subj = v
		case "from":
			from = v
		}
		i += 2
	}
	text, err = st.expand(args[i].Text)
	return isMIME, subj, from, text, err
}

func (st *evalState) replacePartNode(target *mimeNode, isMIME bool, rawText string) error {
	if isMIME {
		hdrB, bodyB, hasBody, hasCRLF := splitHeaderAndBody([]byte(rawText))
		target.hasCRLF = hasCRLF
		target.replaceWith(parseHeaderFields(string(hdrB)), bodyB)
		target.hasBody = hasBody
	} else {
		hdrs := []headerField{
			{name: "Content-Type", val: "text/plain; charset=utf-8"},
			{name: "Content-Transfer-Encoding", val: "8bit"},
		}
		target.replaceWith(hdrs, []byte(rawText))
	}
	st.mimeDirty = true
	return nil
}

func (st *evalState) replaceWholeMessage(target *mimeNode, isMIME bool, subj, from, rawText string) error {
	if from != "" && !validateSieveEmailAddr(from) {
		return fmt.Errorf("invalid replace :from %q", from)
	}
	kept := preserveNonMIMEHeaders(target.headers, subj, from, &st.protectedOrigHeaders)
	if isMIME {
		hdrB, bodyB, hasBody, hasCRLF := splitHeaderAndBody([]byte(rawText))
		target.hasCRLF = hasCRLF
		kept = append(kept, parseHeaderFields(string(hdrB))...)
		target.replaceWith(kept, bodyB)
		target.hasBody = hasBody
	} else {
		kept = append(kept,
			headerField{name: "MIME-Version", val: "1.0"},
			headerField{name: "Content-Type", val: "text/plain; charset=utf-8"},
		)
		target.replaceWith(kept, []byte(rawText))
	}
	st.syncMsgFromRoot()
	st.mimeDirty = true
	return nil
}

func preserveNonMIMEHeaders(orig []headerField, newSubj, newFrom string, protected *bool) []headerField {
	var out []headerField
	for _, h := range orig {
		low := strings.ToLower(h.name)
		if strings.HasPrefix(low, "content-") || low == "mime-version" {
			continue
		}
		if newSubj != "" && low == "subject" {
			out = append(out, headerField{name: "Original-Subject", val: h.val})
			*protected = true
			continue
		}
		if newFrom != "" && low == "from" {
			out = append(out, headerField{name: "Original-From", val: h.val})
			*protected = true
			continue
		}
		out = append(out, h)
	}
	if newSubj != "" {
		out = append(out, headerField{name: "Subject", val: stdmime.QEncoding.Encode("utf-8", newSubj)})
	}
	if newFrom != "" {
		out = append(out, headerField{name: "From", val: newFrom})
	}
	return out
}

func (sc *Script) validateEnclose(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "enclose"); err != nil {
		return err
	}
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		if err := checkEncloseTag(cmd, i); err != nil {
			return err
		}
		i += 2
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "enclose requires one wrapper text string"}
	}
	return nil
}

func checkEncloseTag(cmd Command, i int) error {
	tag := cmd.Args[i].Text
	if tag != "subject" && tag != "headers" {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("enclose: unknown tag :%s", tag)}
	}
	if i+1 >= len(cmd.Args) {
		return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("enclose :%s requires argument", tag)}
	}
	if tag == "subject" && cmd.Args[i+1].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "enclose :subject requires string"}
	}
	if tag == "headers" && !isStrOrList(cmd.Args[i+1]) {
		return &CompileError{Line: cmd.Line, Message: "enclose :headers requires string list"}
	}
	return nil
}

func (st *evalState) execEnclose(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	subj, copyHdrs, wrapperText, err := st.parseEncloseRuntime(cmd.Args)
	if err != nil {
		return err
	}
	origBytes := serializeMIMENode(st.ensureMIMETree())
	boundary := fmt.Sprintf("hermex-enclose-%d", st.now.UnixNano())
	newHdrs := buildEncloseHeaders(st.ensureMIMETree().headers, subj, copyHdrs, boundary, st.in.EnvelopeTo, st.now)
	body := make([]byte, 0, len(wrapperText)+len(origBytes)+192)
	body = append(body, "--"...)
	body = append(body, boundary...)
	body = append(body, "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"...)
	body = append(body, wrapperText...)
	body = append(body, "\r\n--"...)
	body = append(body, boundary...)
	body = append(body, "\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment\r\n\r\n"...)
	body = append(body, origBytes...)
	body = append(body, "\r\n--"...)
	body = append(body, boundary...)
	body = append(body, "--\r\n"...)
	st.mimeRoot = buildMIMENode(newHdrs, body, true, true, 0, nil)
	st.curPart = nil
	st.syncMsgFromRoot()
	st.mimeDirty = true
	return nil
}

func (st *evalState) parseEncloseRuntime(args []Arg) (subj string, hdrNames []string, text string, err error) {
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		if args[i].Text == "subject" {
			subj, err = st.expand(args[i+1].Text)
		} else {
			hdrNames, err = st.expandList(argStrings(args[i+1]))
		}
		if err != nil {
			return "", nil, "", err
		}
		i += 2
	}
	text, err = st.expand(args[i].Text)
	return subj, hdrNames, text, err
}

func buildEncloseHeaders(orig []headerField, subj string, copyHdrs []string, boundary, owner string, now time.Time) []headerField {
	out, hasDate, hasFrom, hasSubj := copySelectedEncloseHeaders(orig, copyHdrs)
	return appendEncloseMetaHeaders(out, orig, subj, hasDate, hasFrom, hasSubj, boundary, owner, now)
}

func copySelectedEncloseHeaders(orig []headerField, copyHdrs []string) (out []headerField, hasDate, hasFrom, hasSubj bool) {
	if len(copyHdrs) == 0 {
		return nil, false, false, false
	}
	for _, h := range orig {
		if containsFold(copyHdrs, h.name) {
			out = append(out, h)
			hasDate = hasDate || strings.EqualFold(h.name, "Date")
			hasFrom = hasFrom || strings.EqualFold(h.name, "From")
			hasSubj = hasSubj || strings.EqualFold(h.name, "Subject")
		}
	}
	return out, hasDate, hasFrom, hasSubj
}

func appendEncloseMetaHeaders(out, orig []headerField, subj string, hasDate, hasFrom, hasSubj bool, boundary, owner string, now time.Time) []headerField {
	if subj != "" {
		out = append(out, headerField{name: "Subject", val: stdmime.QEncoding.Encode("utf-8", subj)})
	} else if !hasSubj {
		if old := nodeHeaderFirst(orig, "Subject"); old != "" {
			out = append(out, headerField{name: "Subject", val: old})
		}
	}
	if !hasDate {
		out = append(out, headerField{name: "Date", val: now.Format(time.RFC1123Z)})
	}
	if !hasFrom && owner != "" {
		out = append(out, headerField{name: "From", val: owner})
	}
	return append(out,
		headerField{name: "MIME-Version", val: "1.0"},
		headerField{name: "Content-Type", val: fmt.Sprintf(`multipart/mixed; boundary="%s"`, boundary)},
	)
}

func (sc *Script) validateExtractText(cmd Command) error {
	if err := sc.checkExtractTextBaseCaps(cmd.Line); err != nil {
		return err
	}
	i, mods, err := sc.scanExtractTextTags(cmd)
	if err != nil {
		return err
	}
	if err := sc.checkSetModifierCaps(cmd.Line, mods); err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString || !cmd.Args[i].IsConst || !isValidSetTarget(cmd.Args[i].Text, sc.Requires["include"]) {
		return &CompileError{Line: cmd.Line, Message: "extracttext requires one valid variable name"}
	}
	return nil
}

func (sc *Script) checkExtractTextBaseCaps(line int) error {
	for _, capName := range []string{"extracttext", "variables", "foreverypart"} {
		if err := sc.requireCap(line, capName); err != nil {
			return err
		}
	}
	if sc.loopDepth == 0 {
		return &CompileError{Line: line, Message: "extracttext requires enclosing foreverypart"}
	}
	return nil
}

func (sc *Script) scanExtractTextTags(cmd Command) (int, setModifiers, error) {
	var m setModifiers
	hasFirst := false
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		if tag == "first" {
			if hasFirst || i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgNumber || cmd.Args[i+1].Num < 0 {
				return 0, m, &CompileError{Line: cmd.Line, Message: "extracttext :first requires non-negative integer"}
			}
			hasFirst = true
			i += 2
			continue
		}
		if err := applyModTag(&m, tag, cmd.Line); err != nil {
			return 0, m, err
		}
		i++
	}
	return i, m, nil
}

func (st *evalState) syncMsgFromRoot() {
	if st.mimeRoot == nil {
		return
	}
	st.msg = parsedMessage{
		headers:     append([]headerField(nil), st.mimeRoot.headers...),
		body:        append([]byte(nil), st.mimeRoot.body...),
		hasBody:     st.mimeRoot.hasBody,
		hasCRLF:     st.mimeRoot.hasCRLF,
		headerDirty: true,
	}
}

func extractMIMEAddressValues(nodes []*mimeNode, fields []string, idx int, fromLast bool, addrPart string, plusEnabled bool) []string {
	var rawVals []string
	for _, n := range nodes {
		for _, h := range n.headers {
			if containsFold(fields, h.name) {
				rawVals = append(rawVals, decodeRFC2047(h.val))
			}
		}
	}
	if idx > 0 {
		rawVals = selectByIndex(rawVals, idx, fromLast)
	}
	addrs := extractAddresses(rawVals)
	var out []string
	for _, a := range addrs {
		if a == "" {
			continue
		}
		if part, ok := extractAddressPart(a, addrPart, plusEnabled); ok {
			out = append(out, part)
		}
	}
	return out
}
