// Package milter provides Sendmail/Postfix Milter v6 client and server bridges
// built on github.com/d--j/go-milter.
package milter

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	gomilter "github.com/d--j/go-milter"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	// VerdictContinue lets processing proceed to the next filter or delivery.
	VerdictContinue = "continue"
	// VerdictAccept accepts the message without running remaining rules in the filter.
	VerdictAccept = "accept"
	// VerdictDiscard silently drops the message with a 2xx SMTP reply.
	VerdictDiscard = "discard"
	// VerdictReject permanently refuses the message with a 5xx SMTP reply.
	VerdictReject = "reject"
	// VerdictTempfail temporarily defers the message with a 4xx SMTP reply.
	VerdictTempfail = "tempfail"
)

// ClientFilter describes one active external Milter endpoint.
type ClientFilter struct {
	ID              int64
	Name            string
	Network         string
	Address         string
	Priority        int
	Timeout         time.Duration
	FailMode        string
	ApplyInbound    bool
	ApplySubmission bool
	AllowedActions  gomilter.OptAction
}

// EvalInput holds the SMTP transaction metadata and raw RFC 5322 message bytes.
type EvalInput struct {
	Hostname   string
	ClientIP   net.IP
	ClientPort uint16
	HELO       string
	TLSVersion string
	TLSCipher  string
	AuthUser   string
	AuthType   string
	MailFrom   string
	Recipients []string
	Raw        []byte
}

// EvalResult holds the aggregate decision and message mutations after running Milter filters.
type EvalResult struct {
	Verdict          string
	SMTPCode         uint16
	SMTPReply        string
	Raw              []byte
	AddRecipients    []string
	DelRecipients    []string
	ChangeFrom       string
	Quarantined      bool
	QuarantineReason string
	FilterName       string
}

// Runner evaluates configured external Milter filters sequentially by priority.
type Runner struct {
	filters atomic.Pointer[[]ClientFilter]
	logger  *logging.Logger
}

// NewRunner builds a Milter client runner with an optional central logger.
func NewRunner(logger *logging.Logger) *Runner {
	r := &Runner{logger: logger}
	empty := []ClientFilter{}
	r.filters.Store(&empty)
	return r
}

// SetFilters converts directory records into active ClientFilters sorted by priority.
func (r *Runner) SetFilters(rows []directory.MilterFilter) {
	active := make([]ClientFilter, 0, len(rows))
	for i := range rows {
		row := rows[i]
		if !row.Enabled {
			continue
		}
		timeout := time.Duration(row.TimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		active = append(active, ClientFilter{
			ID:              row.ID,
			Name:            row.Name,
			Network:         row.Network,
			Address:         row.Address,
			Priority:        row.Priority,
			Timeout:         timeout,
			FailMode:        row.FailMode,
			ApplyInbound:    row.ApplyInbound,
			ApplySubmission: row.ApplySubmission,
			AllowedActions:  actionMaskForNames(row.AllowedActions),
		})
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Priority != active[j].Priority {
			return active[i].Priority < active[j].Priority
		}
		return active[i].ID < active[j].ID
	})
	r.filters.Store(&active)
}

// HasFilters reports whether any enabled filter matches isSubmission.
func (r *Runner) HasFilters(isSubmission bool) bool {
	if r == nil {
		return false
	}
	p := r.filters.Load()
	if p == nil {
		return false
	}
	for i := range *p {
		if filterApplies((*p)[i], isSubmission) {
			return true
		}
	}
	return false
}

func filterApplies(f ClientFilter, isSubmission bool) bool {
	if isSubmission {
		return f.ApplySubmission
	}
	return f.ApplyInbound
}

// actionMaskForNames maps directory action names to Milter OptAction flags.
func actionMaskForNames(names []string) gomilter.OptAction {
	var mask gomilter.OptAction
	for _, raw := range names {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "add_header":
			mask |= gomilter.OptAddHeader
		case "ins_header":
			mask |= gomilter.OptAddHeader
		case "chg_header":
			mask |= gomilter.OptChangeHeader
		case "chg_body":
			mask |= gomilter.OptChangeBody
		case "add_rcpt":
			mask |= gomilter.OptAddRcpt | gomilter.OptAddRcptWithArgs
		case "del_rcpt":
			mask |= gomilter.OptRemoveRcpt
		case "quarantine":
			mask |= gomilter.OptQuarantine
		case "chg_from":
			mask |= gomilter.OptChangeFrom
		}
	}
	return mask
}

// RunMessage evaluates all enabled matching filters in priority order.
func (r *Runner) RunMessage(isSubmission bool, in EvalInput) EvalResult {
	res := EvalResult{Verdict: VerdictContinue, Raw: in.Raw}
	if r == nil {
		return res
	}
	p := r.filters.Load()
	if p == nil || len(*p) == 0 {
		return res
	}
	return r.evalFilterList(*p, isSubmission, in, res)
}

func (r *Runner) evalFilterList(filters []ClientFilter, isSubmission bool, cur EvalInput, res EvalResult) EvalResult {
	for i := range filters {
		f := filters[i]
		if !filterApplies(f, isSubmission) {
			continue
		}
		fRes, err := runOneFilter(f, cur, r.logger)
		if err != nil {
			r.logFilterError(f, err)
			if stop, failRes := applyFailMode(f, cur.Raw); stop {
				return mergeFilterResult(res, failRes)
			}
			continue
		}
		res = mergeFilterResult(res, fRes)
		cur.Raw = res.Raw
		if stopsPipeline(res) {
			return res
		}
	}
	return res
}

func stopsPipeline(res EvalResult) bool {
	return res.Verdict == VerdictReject || res.Verdict == VerdictTempfail || res.Verdict == VerdictDiscard || res.Quarantined
}

func (r *Runner) logFilterError(f ClientFilter, err error) {
	if r.logger == nil {
		return
	}
	r.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      "milter.client.fail",
		Fields:    logging.Fields{"filter": f.Name, "fail_mode": f.FailMode, "addr": f.Address},
		Err:       err.Error(),
	})
}

func applyFailMode(f ClientFilter, raw []byte) (bool, EvalResult) {
	switch f.FailMode {
	case directory.MilterFailClosed:
		return true, EvalResult{
			Verdict:    VerdictReject,
			SMTPCode:   554,
			SMTPReply:  "5.7.1 milter check failed",
			Raw:        raw,
			FilterName: f.Name,
		}
	case directory.MilterFailTempfail:
		return true, EvalResult{
			Verdict:    VerdictTempfail,
			SMTPCode:   451,
			SMTPReply:  "4.7.1 milter temporarily unavailable",
			Raw:        raw,
			FilterName: f.Name,
		}
	default:
		return false, EvalResult{Verdict: VerdictContinue, Raw: raw}
	}
}

func mergeFilterResult(base, next EvalResult) EvalResult {
	base.Raw = next.Raw
	base.AddRecipients = append(base.AddRecipients, next.AddRecipients...)
	base.DelRecipients = append(base.DelRecipients, next.DelRecipients...)
	if next.ChangeFrom != "" {
		base.ChangeFrom = next.ChangeFrom
	}
	if next.Quarantined {
		base.Quarantined = true
		base.QuarantineReason = next.QuarantineReason
	}
	if next.Verdict != VerdictContinue {
		base.Verdict = next.Verdict
		base.SMTPCode = next.SMTPCode
		base.SMTPReply = next.SMTPReply
		base.FilterName = next.FilterName
	}
	return base
}

const allNegotiatedActions = gomilter.OptAddHeader |
	gomilter.OptChangeHeader |
	gomilter.OptChangeBody |
	gomilter.OptAddRcpt |
	gomilter.OptAddRcptWithArgs |
	gomilter.OptRemoveRcpt |
	gomilter.OptQuarantine |
	gomilter.OptChangeFrom

func runOneFilter(f ClientFilter, in EvalInput, logger *logging.Logger) (EvalResult, error) {
	cl := gomilter.NewClient(f.Network, f.Address,
		gomilter.WithDialer(&net.Dialer{Timeout: f.Timeout}),
		gomilter.WithReadTimeout(f.Timeout),
		gomilter.WithWriteTimeout(f.Timeout),
		gomilter.WithActions(allNegotiatedActions),
	)
	macros := buildClientMacros(in)
	sess, err := cl.Session(macros)
	if err != nil {
		return EvalResult{}, err
	}
	defer func() {
		if cErr := sess.Close(); cErr != nil && logger != nil {
			logger.Emit(logging.Event{
				Level: logging.LevelDebug, Subsystem: logging.MTA, Name: "milter.client.close_fail", Err: cErr.Error(),
			})
		}
	}()
	return driveFilterSession(f, sess, in)
}

func buildClientMacros(in EvalInput) *gomilter.MacroBag {
	m := gomilter.NewMacroBag()
	if in.Hostname != "" {
		m.Set(gomilter.MacroMTAFQDN, in.Hostname)
		m.Set(gomilter.MacroDaemonName, in.Hostname)
	}
	if in.ClientIP != nil {
		m.Set(gomilter.MacroClientAddr, in.ClientIP.String())
	}
	if in.TLSVersion != "" {
		m.Set(gomilter.MacroTlsVersion, in.TLSVersion)
	}
	if in.TLSCipher != "" {
		m.Set(gomilter.MacroCipher, in.TLSCipher)
	}
	if in.AuthUser != "" {
		m.Set(gomilter.MacroAuthAuthen, in.AuthUser)
		m.Set(gomilter.MacroAuthType, in.AuthType)
	}
	m.Set(gomilter.MacroMailAddr, in.MailFrom)
	if dom := mailDomain(in.MailFrom); dom != "" {
		m.Set(gomilter.MacroMailHost, dom)
	}
	return m
}

func driveFilterSession(f ClientFilter, sess *gomilter.ClientSession, in EvalInput) (EvalResult, error) {
	res := EvalResult{Verdict: VerdictContinue, Raw: in.Raw, FilterName: f.Name}
	if stop, err := runEnvelopeStages(sess, in, &res); stop || err != nil {
		return res, err
	}
	headers, body := splitMessage(in.Raw)
	if stop, err := runHeaderAndBodyStages(sess, headers, body, &res); stop || err != nil {
		return res, err
	}
	modActs, act, err := sess.End()
	if err != nil {
		return res, err
	}
	headers, body = applyModifyActions(&res, headers, body, modActs, f.AllowedActions)
	res.Raw = joinMessage(headers, body)
	applyDecisionAction(act, &res)
	return res, nil
}

func runEnvelopeStages(sess *gomilter.ClientSession, in EvalInput, res *EvalResult) (bool, error) {
	family, addr := connFamilyAndAddr(in.ClientIP)
	helo := in.HELO
	if helo == "" {
		helo = in.Hostname
	}
	if act, err := sess.Conn(helo, family, in.ClientPort, addr); err != nil || applyDecisionAction(act, res) {
		return true, err
	}
	if act, err := sess.Helo(helo); err != nil || applyDecisionAction(act, res) {
		return true, err
	}
	if act, err := sess.Mail(in.MailFrom, ""); err != nil || applyDecisionAction(act, res) {
		return true, err
	}
	return runRcptStages(sess, in.Recipients, res)
}

func runRcptStages(sess *gomilter.ClientSession, rcpts []string, res *EvalResult) (bool, error) {
	for _, rcpt := range rcpts {
		act, err := sess.Rcpt(rcpt, "")
		if err != nil {
			return true, err
		}
		if act != nil && act.Type == gomilter.ActionSkip {
			break
		}
		if applyDecisionAction(act, res) {
			return true, nil
		}
	}
	act, err := sess.DataStart()
	if err != nil {
		return true, err
	}
	return applyDecisionAction(act, res), nil
}

func runHeaderAndBodyStages(sess *gomilter.ClientSession, headers []headerEntry, body []byte, res *EvalResult) (bool, error) {
	for _, h := range headers {
		act, err := sess.HeaderField(h.name, h.value, nil)
		if err != nil {
			return true, err
		}
		if act != nil && act.Type == gomilter.ActionSkip {
			break
		}
		if applyDecisionAction(act, res) {
			return true, nil
		}
	}
	if act, err := sess.HeaderEnd(); err != nil || applyDecisionAction(act, res) {
		return true, err
	}
	return streamBodyChunks(sess, body, res)
}

func streamBodyChunks(sess *gomilter.ClientSession, body []byte, res *EvalResult) (bool, error) {
	const chunkSize = int(gomilter.DataSize64K)
	r := bytes.NewReader(body)
	buf := make([]byte, chunkSize)
	for r.Len() > 0 {
		n, err := r.Read(buf)
		if n > 0 {
			act, cerr := sess.BodyChunk(buf[:n])
			if cerr != nil {
				return true, cerr
			}
			if act != nil && act.Type == gomilter.ActionSkip {
				return false, nil
			}
			if applyDecisionAction(act, res) {
				return true, nil
			}
		}
		if err != nil {
			return true, err
		}
	}
	return false, nil
}

func applyDecisionAction(act *gomilter.Action, res *EvalResult) bool {
	if act == nil {
		return false
	}
	switch act.Type {
	case gomilter.ActionAccept:
		res.Verdict = VerdictAccept
		return true
	case gomilter.ActionDiscard:
		res.Verdict = VerdictDiscard
		return true
	case gomilter.ActionReject:
		res.Verdict = VerdictReject
		res.SMTPCode = 550
		res.SMTPReply = normalizeReplyText(act.SMTPReply, "5.7.1 message rejected by milter")
		return true
	case gomilter.ActionTempFail:
		res.Verdict = VerdictTempfail
		res.SMTPCode = 451
		res.SMTPReply = normalizeReplyText(act.SMTPReply, "4.7.1 message deferred by milter")
		return true
	case gomilter.ActionRejectWithCode:
		res.SMTPCode = act.SMTPCode
		res.SMTPReply = normalizeReplyText(act.SMTPReply, "message rejected by milter")
		if act.SMTPCode >= 400 && act.SMTPCode < 500 {
			res.Verdict = VerdictTempfail
		} else {
			res.Verdict = VerdictReject
		}
		return true
	default:
		return false
	}
}

func normalizeReplyText(raw, fallback string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return fallback
	}
	if len(t) > 4 && t[3] == ' ' && t[0] >= '4' && t[0] <= '5' {
		t = strings.TrimSpace(t[4:])
	}
	if t == "" {
		return fallback
	}
	return t
}

func connFamilyAndAddr(ip net.IP) (gomilter.ProtoFamily, string) {
	if ip == nil {
		return gomilter.FamilyUnknown, ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		return gomilter.FamilyInet, ip4.String()
	}
	return gomilter.FamilyInet6, ip.String()
}

func mailDomain(addr string) string {
	_, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(dom))
}

// ParseListenAddr parses a Milter listen address ("host:port" or "unix:///path").
func ParseListenAddr(raw string) (network, addr string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", nil
	}
	if strings.HasPrefix(trimmed, "unix://") {
		sockPath := strings.TrimPrefix(trimmed, "unix://")
		if !strings.HasPrefix(sockPath, "/") || strings.Contains(sockPath, "..") {
			return "", "", fmt.Errorf("milter: invalid unix listen path %q", raw)
		}
		return directory.MilterNetUnix, sockPath, nil
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("milter: invalid listen address %q: %w", raw, err)
	}
	return directory.MilterNetTCP, net.JoinHostPort(host, port), nil
}
