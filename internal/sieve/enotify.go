package sieve

import (
	"fmt"
	"net/url"
	"strings"
)

// encodeURL percent-encodes every octet outside the RFC 3986 unreserved set
// (ALPHA / DIGIT / "-" / "." / "_" / "~") for RFC 5435 §6 :encodeurl.
func encodeURL(s string) string {
	const hexChars = "0123456789ABCDEF"
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isURLUnreserved(c) {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hexChars[c>>4], hexChars[c&0x0F])
	}
	return string(out)
}

func isURLUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
}

// ValidateNotifyMethodURI checks RFC 5435 / RFC 5436 method syntax for mailto:,
// https:// (when webhookAllowed is true), and internal push: URIs.
func ValidateNotifyMethodURI(raw string, webhookAllowed bool) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00 \t") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "mailto":
		return scheme, validateMailtoURI(u)
	case "https":
		return scheme, webhookAllowed && u.Host != ""
	case "push":
		target := strings.TrimSpace(u.Opaque)
		if target == "" {
			target = strings.TrimPrefix(u.Path, "/")
		}
		return scheme, validPushTarget(target)
	default:
		return scheme, false
	}
}

func validateMailtoURI(u *url.URL) bool {
	rcptPart := strings.TrimSpace(u.Opaque)
	if rcptPart != "" {
		parts := strings.Split(rcptPart, ",")
		for _, p := range parts {
			if !validateSieveEmailAddr(strings.TrimSpace(p)) {
				return false
			}
		}
		return true
	}
	qTo := strings.TrimSpace(u.Query().Get("to"))
	if qTo == "" {
		return false
	}
	for _, p := range strings.Split(qTo, ",") {
		if !validateSieveEmailAddr(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}

func isPushTargetChar(c byte) bool {
	return isAlphaNumByte(c) || c == '-' || c == '_' || c == '.' || c == ':'
}

func validPushTarget(target string) bool {
	if target == "" || len(target) > 128 {
		return false
	}
	for i := 0; i < len(target); i++ {
		if !isPushTargetChar(target[i]) {
			return false
		}
	}
	return true
}

func validNotifyOption(raw string) bool {
	name, _, ok := strings.Cut(raw, "=")
	if !ok || name == "" {
		return false
	}
	if !isAlphaNumByte(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isAlphaNumByte(c) && c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	return !strings.ContainsAny(raw, "\r\n\x00")
}

func isAlphaNumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func (sc *Script) validateNotify(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "enotify"); err != nil {
		return err
	}
	i, err := sc.scanNotifyTags(cmd)
	if err != nil {
		return err
	}
	if i != len(cmd.Args)-1 || cmd.Args[i].Kind != ArgString {
		return &CompileError{Line: cmd.Line, Message: "notify requires one method URI string"}
	}
	return nil
}

func (sc *Script) scanNotifyTags(cmd Command) (int, error) {
	seen := map[string]bool{}
	var fcc fccTagState
	i := 0
	for i < len(cmd.Args) && cmd.Args[i].Kind == ArgTag {
		tag := cmd.Args[i].Text
		if seen[tag] {
			return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("notify: duplicate :%s tag", tag)}
		}
		seen[tag] = true
		step, err := sc.checkNotifyTag(cmd, i, tag, &fcc)
		if err != nil {
			return 0, err
		}
		i += step
	}
	return i, fcc.finalize(cmd.Line)
}

func (sc *Script) checkNotifyTag(cmd Command, i int, tag string, fcc *fccTagState) (int, error) {
	if step, handled, err := sc.checkFCCTag(cmd, i, tag, fcc); handled {
		return step, err
	}
	switch tag {
	case "from":
		return checkNotifyFromTag(cmd, i)
	case "importance":
		return checkNotifyImportanceTag(cmd, i)
	case "options":
		return checkNotifyOptionsTag(cmd, i)
	case "message":
		if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
			return 0, &CompileError{Line: cmd.Line, Message: "notify :message requires string"}
		}
		return 2, nil
	default:
		return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("notify: unknown tag :%s", tag)}
	}
}

func checkNotifyFromTag(cmd Command, i int) (int, error) {
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: cmd.Line, Message: "notify :from requires string"}
	}
	if cmd.Args[i+1].IsConst && !validateSieveEmailAddr(cmd.Args[i+1].Text) {
		return 0, &CompileError{Line: cmd.Line, Message: "notify :from is not a valid email address"}
	}
	return 2, nil
}

func checkNotifyImportanceTag(cmd Command, i int) (int, error) {
	if i+1 >= len(cmd.Args) || cmd.Args[i+1].Kind != ArgString {
		return 0, &CompileError{Line: cmd.Line, Message: "notify :importance requires \"1\", \"2\", or \"3\""}
	}
	if cmd.Args[i+1].IsConst {
		v := strings.TrimSpace(cmd.Args[i+1].Text)
		if v != "1" && v != "2" && v != "3" {
			return 0, &CompileError{Line: cmd.Line, Message: "notify :importance must be \"1\", \"2\", or \"3\""}
		}
	}
	return 2, nil
}

func checkNotifyOptionsTag(cmd Command, i int) (int, error) {
	if i+1 >= len(cmd.Args) || !isStrOrList(cmd.Args[i+1]) {
		return 0, &CompileError{Line: cmd.Line, Message: "notify :options requires string list"}
	}
	if cmd.Args[i+1].IsConst {
		for _, opt := range argStrings(cmd.Args[i+1]) {
			if !validNotifyOption(opt) {
				return 0, &CompileError{Line: cmd.Line, Message: fmt.Sprintf("notify: invalid option %q", opt)}
			}
		}
	}
	return 2, nil
}

func (sc *Script) validateValidNotifyMethod(t Test) error {
	return sc.validateSingleListTest(t, "enotify")
}

func (sc *Script) validateNotifyMethodCapability(t Test) error {
	if err := sc.requireCap(t.Line, "enotify"); err != nil {
		return err
	}
	i, _, err := sc.scanCommonTestTags(t, false, false)
	if err != nil {
		return err
	}
	if i+3 != len(t.Args) || t.Args[i].Kind != ArgString || t.Args[i+1].Kind != ArgString || !isStrOrList(t.Args[i+2]) {
		return &CompileError{Line: t.Line, Message: "notify_method_capability expects <uri> <capability> <key-list>"}
	}
	return nil
}

func (st *evalState) evalValidNotifyMethod(args []Arg) (bool, error) {
	uris, err := st.expandList(argStrings(args[0]))
	if err != nil {
		return false, err
	}
	if len(uris) == 0 {
		return false, nil
	}
	for _, u := range uris {
		if _, ok := ValidateNotifyMethodURI(u, st.in.Options.ENotifyWebhookEnabled); !ok {
			return false, nil
		}
	}
	return true, nil
}

func (st *evalState) evalNotifyMethodCapability(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	uri, err := st.expand(args[i].Text)
	if err != nil {
		return false, err
	}
	capName, err := st.expand(args[i+1].Text)
	if err != nil {
		return false, err
	}
	keys, err := st.expandList(argStrings(args[i+2]))
	if err != nil {
		return false, err
	}
	scheme, ok := ValidateNotifyMethodURI(uri, st.in.Options.ENotifyWebhookEnabled)
	if !ok {
		// RFC 5435 §5: invalid or unsupported URI fails unconditionally without error.
		return false, nil
	}
	val, known := st.resolveNotifyCapability(uri, scheme, strings.ToLower(strings.TrimSpace(capName)))
	if !known {
		return false, nil
	}
	return st.matchValues(spec, []string{val}, keys)
}

func (st *evalState) resolveNotifyCapability(uri, scheme, capName string) (string, bool) {
	if st.in.NotifyCaps != nil {
		if v, ok := st.in.NotifyCaps.NotifyMethodCapability(uri, capName); ok {
			return v, true
		}
	}
	switch capName {
	case "online":
		if scheme == "push" {
			return "maybe", true
		}
		return "maybe", true
	case "fcc":
		return "yes", true
	default:
		return "", false
	}
}

func (st *evalState) execNotify(cmd Command) error {
	if err := st.countAction(); err != nil {
		return err
	}
	maxN := st.in.Options.MaxENotifyActions
	if maxN <= 0 {
		maxN = DefaultMaxENotifyActions
	}
	if len(st.out.Notifications) >= maxN {
		return fmt.Errorf("notify limit %d exceeded", maxN)
	}
	na, err := st.buildNotifyAction(cmd.Args)
	if err != nil {
		return err
	}
	// RFC 5435 §7: notify MUST NOT cancel implicit keep.
	st.out.Notifications = append(st.out.Notifications, na)
	return nil
}

func (st *evalState) buildNotifyAction(args []Arg) (NotifyAction, error) {
	na := NotifyAction{Importance: "2"}
	var fcc FCCAction
	hasFCC := false
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, usedFCC, err := st.applyNotifyOrFCCTag(&na, &fcc, args, i)
		if err != nil {
			return NotifyAction{}, err
		}
		if usedFCC {
			hasFCC = true
		}
		i += step
	}
	method, err := st.expand(args[i].Text)
	if err != nil {
		return NotifyAction{}, err
	}
	scheme, ok := ValidateNotifyMethodURI(method, st.in.Options.ENotifyWebhookEnabled)
	if !ok {
		return NotifyAction{}, fmt.Errorf("unsupported or invalid notify method %q", method)
	}
	na.Method = method
	na.Scheme = scheme
	if hasFCC {
		na.FCC = &fcc
	}
	return na, nil
}

func (st *evalState) applyNotifyOrFCCTag(na *NotifyAction, fcc *FCCAction, args []Arg, i int) (int, bool, error) {
	if step, matched, err := st.applyFCCTag(fcc, args, i); matched {
		return step, args[i].Text == "fcc", err
	}
	tag := args[i].Text
	if tag == "options" {
		opts, err := st.expandList(argStrings(args[i+1]))
		if err != nil {
			return 0, false, err
		}
		for _, o := range opts {
			if !validNotifyOption(o) {
				return 0, false, fmt.Errorf("invalid notify option %q", o)
			}
		}
		na.Options = opts
		return 2, false, nil
	}
	return st.applyNotifyStringTag(na, tag, args[i+1].Text)
}

func (st *evalState) applyNotifyStringTag(na *NotifyAction, tag, raw string) (int, bool, error) {
	val, err := st.expand(raw)
	if err != nil {
		return 0, false, err
	}
	switch tag {
	case "from":
		if !validateSieveEmailAddr(val) {
			return 0, false, fmt.Errorf("invalid notify :from %q", val)
		}
		na.From = val
	case "importance":
		if val != "1" && val != "2" && val != "3" {
			return 0, false, fmt.Errorf("invalid notify :importance %q", val)
		}
		na.Importance = val
	case "message":
		na.Message = val
	}
	return 2, false, nil
}
