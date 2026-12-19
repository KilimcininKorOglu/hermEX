// Package mailflow runs a read-only, end-to-end dry-run simulation of how a
// message traverses hermEX policies, filters, routing, and egress selection.
package mailflow

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"hermex/internal/antispam"
)

const (
	// MaxRawBytes caps uploaded or pasted raw .eml messages for dry-run simulation.
	MaxRawBytes = 2 << 20
	// MaxRecipients caps simulated envelope recipients per run.
	MaxRecipients = 25
	// MaxAttachments caps synthetic attachments per run.
	MaxAttachments = 10
)

// SyntheticAttachment represents an optional attachment for synthetic simulation messages.
type SyntheticAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	Content     string `json:"content,omitempty"`
}

// SimulateRequest describes either a raw RFC 5322 .eml payload or synthetic fields.
type SimulateRequest struct {
	Raw             string                `json:"raw,omitempty"`
	From            string                `json:"from,omitempty"`
	FromHeader      string                `json:"from_header,omitempty"`
	Recipients      []string              `json:"recipients,omitempty"`
	Cc              []string              `json:"cc,omitempty"`
	Subject         string                `json:"subject,omitempty"`
	Body            string                `json:"body,omitempty"`
	Headers         map[string]string     `json:"headers,omitempty"`
	Attachments     []SyntheticAttachment `json:"attachments,omitempty"`
	ClientIP        string                `json:"client_ip,omitempty"`
	HeloName        string                `json:"helo_name,omitempty"`
	AuthUser        string                `json:"auth_user,omitempty"`
	Direction       string                `json:"direction,omitempty"`
	RunDNSChecks    bool                  `json:"run_dns_checks,omitempty"`
	SimulatedSPF    string                `json:"simulated_spf,omitempty"`
	SimulatedDKIM   string                `json:"simulated_dkim,omitempty"`
	SimulatedDMARC  string                `json:"simulated_dmarc,omitempty"`
	SimulatedPolicy string                `json:"simulated_dmarc_policy,omitempty"`
	SimulatedDNSBL  bool                  `json:"simulated_dnsbl_hit,omitempty"`
	SimulatedURIBL  bool                  `json:"simulated_uribl_hit,omitempty"`
}

// StepResult captures one pipeline stage in chronological order.
type StepResult struct {
	Stage    string         `json:"stage"`
	Status   string         `json:"status"`
	Summary  string         `json:"summary"`
	Details  map[string]any `json:"details,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
}

// RecipientOutcome summarizes final routing and filtering per envelope recipient.
type RecipientOutcome struct {
	Address       string   `json:"address"`
	RouteKind     string   `json:"route_kind"`
	ResolvedTo    []string `json:"resolved_to,omitempty"`
	AliasFrom     string   `json:"alias_from,omitempty"`
	DynamicGroup  bool     `json:"dynamic_group,omitempty"`
	SpamScore     int      `json:"spam_score"`
	SpamThreshold int      `json:"spam_threshold"`
	SpamVerdict   bool     `json:"spam_verdict"`
	RuleMode      string   `json:"rule_mode,omitempty"`
	SieveScript   string   `json:"sieve_script,omitempty"`
	SieveActions  []string `json:"sieve_actions,omitempty"`
	InboxRulesHit int      `json:"inbox_rules_hit,omitempty"`
	FinalFolder   string   `json:"final_folder,omitempty"`
	Action        string   `json:"action"`
	Notes         []string `json:"notes,omitempty"`
}

// AntispamSummary exposes detailed signal values produced by the antispam stage.
type AntispamSummary struct {
	Mode          string   `json:"mode"`
	Score         int      `json:"score"`
	Threshold     int      `json:"threshold"`
	Spam          bool     `json:"spam"`
	AccessMatched bool     `json:"access_matched,omitempty"`
	AccessAction  string   `json:"access_action,omitempty"`
	SPF           string   `json:"spf"`
	DKIM          string   `json:"dkim"`
	DMARC         string   `json:"dmarc"`
	DMARCPolicy   string   `json:"dmarc_policy,omitempty"`
	DMARCReject   bool     `json:"dmarc_reject,omitempty"`
	BayesLoaded   bool     `json:"bayes_loaded"`
	BayesProb     float64  `json:"bayes_prob"`
	SASource      string   `json:"sa_source,omitempty"`
	SAScore       float64  `json:"sa_score"`
	SAHits        []string `json:"sa_hits,omitempty"`
	DNSBL         []string `json:"dnsbl,omitempty"`
	URIBL         []string `json:"uribl,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
}

// EgressIPCandidate describes one outbound IP considered during dry-run selection.
type EgressIPCandidate struct {
	IP           string `json:"ip"`
	HeloName     string `json:"helo_name,omitempty"`
	PTRHost      string `json:"ptr_host,omitempty"`
	Paused       bool   `json:"paused,omitempty"`
	WarmupActive bool   `json:"warmup_active,omitempty"`
	WarmupDay    int    `json:"warmup_day,omitempty"`
	DailyCap     int    `json:"daily_cap,omitempty"`
	HourlyCap    int    `json:"hourly_cap,omitempty"`
}

// EgressSummary reports gateway, split-domain, and IP pool routing without consuming quotas.
type EgressSummary struct {
	Domain      string              `json:"domain"`
	Mode        string              `json:"mode"`
	GatewayHost string              `json:"gateway_host,omitempty"`
	GatewayPort int                 `json:"gateway_port,omitempty"`
	Encryption  string              `json:"encryption,omitempty"`
	PoolName    string              `json:"pool_name,omitempty"`
	Candidates  []EgressIPCandidate `json:"candidates,omitempty"`
	Notes       []string            `json:"notes,omitempty"`
}

// SimulateResponse is the complete structured output returned to UI, REST, CLI, and MCP.
type SimulateResponse struct {
	DryRun         bool               `json:"dry_run"`
	Direction      string             `json:"direction"`
	Sender         string             `json:"sender"`
	AuthUser       string             `json:"auth_user,omitempty"`
	Recipients     []string           `json:"recipients"`
	FinalAction    string             `json:"final_action"`
	MessageSize    int                `json:"message_size"`
	Antispam       AntispamSummary    `json:"antispam"`
	Steps          []StepResult       `json:"steps"`
	Outcomes       []RecipientOutcome `json:"outcomes"`
	Egress         []EgressSummary    `json:"egress,omitempty"`
	AddedHeaders   []string           `json:"added_headers,omitempty"`
	JournalTargets []string           `json:"journal_targets,omitempty"`
	Warnings       []string           `json:"warnings,omitempty"`
}

// PreparedMessage holds the normalized envelope and raw RFC 5322 bytes for simulation.
type PreparedMessage struct {
	Sender     string
	FromHeader string
	FromDomain string
	Recipients []string
	Raw        []byte
	Direction  string
	HeloName   string
	AuthUser   string
}

// PrepareMessage validates req, rejects hostile bounds or values, and builds raw bytes
// when the caller provided synthetic fields instead of an .eml payload.
func PrepareMessage(req SimulateRequest, now time.Time) (PreparedMessage, error) {
	if len(req.Raw) > MaxRawBytes {
		return PreparedMessage{}, fmt.Errorf("mailflow: raw message exceeds %d bytes", MaxRawBytes)
	}
	if len(req.Attachments) > MaxAttachments {
		return PreparedMessage{}, fmt.Errorf("mailflow: attachments exceed %d items", MaxAttachments)
	}
	if err := validateDirectionAndOverrides(req); err != nil {
		return PreparedMessage{}, err
	}
	raw, err := materializeRawMessage(req, now)
	if err != nil {
		return PreparedMessage{}, err
	}
	sender, fromHdr, rcpts := deriveEnvelope(req, raw)
	if len(rcpts) == 0 {
		return PreparedMessage{}, errors.New("mailflow: at least one recipient is required")
	}
	if len(rcpts) > MaxRecipients {
		return PreparedMessage{}, fmt.Errorf("mailflow: recipients exceed %d", MaxRecipients)
	}
	return PreparedMessage{
		Sender:     sender,
		FromHeader: fromHdr,
		FromDomain: addrDomain(firstNonEmpty(bareAddr(fromHdr), sender)),
		Recipients: rcpts,
		Raw:        raw,
		Direction:  normalizeDir(req.Direction),
		HeloName:   stripCRLF(strings.TrimSpace(req.HeloName)),
		AuthUser:   strings.ToLower(strings.TrimSpace(stripCRLF(req.AuthUser))),
	}, nil
}

func validateDirectionAndOverrides(req SimulateRequest) error {
	if !validSimDirection(normalizeDir(req.Direction)) {
		return fmt.Errorf("mailflow: invalid direction %q", req.Direction)
	}
	for _, pair := range []struct{ label, val string }{
		{"simulated_spf", req.SimulatedSPF},
		{"simulated_dkim", req.SimulatedDKIM},
		{"simulated_dmarc", req.SimulatedDMARC},
	} {
		if !validAuthOverride(pair.val) {
			return fmt.Errorf("mailflow: invalid %s value %q", pair.label, pair.val)
		}
	}
	if !validSimDMARCPolicy(req.SimulatedPolicy) {
		return fmt.Errorf("mailflow: invalid simulated_dmarc_policy %q", req.SimulatedPolicy)
	}
	return nil
}

func validSimDirection(dir string) bool {
	switch dir {
	case "auto", "inbound", "outbound", "internal":
		return true
	default:
		return false
	}
}

func validSimDMARCPolicy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "quarantine", "reject":
		return true
	default:
		return false
	}
}

func validAuthOverride(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", string(antispam.AuthPass), string(antispam.AuthFail), string(antispam.AuthSoftFail),
		string(antispam.AuthNeutral), string(antispam.AuthNone), string(antispam.AuthError):
		return true
	default:
		return false
	}
}

func normalizeDir(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if d == "" {
		return "auto"
	}
	return d
}

func materializeRawMessage(req SimulateRequest, now time.Time) ([]byte, error) {
	if strings.TrimSpace(req.Raw) != "" {
		return normalizeLineEndings(req.Raw), nil
	}
	var buf bytes.Buffer
	writeSyntheticHeaders(&buf, req, now)
	if len(req.Attachments) == 0 {
		if _, err := buf.WriteString("Content-Type: text/plain; charset=utf-8\r\n\r\n" + req.Body); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	if err := writeSyntheticMultipart(&buf, req); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeSyntheticHeaders(buf *bytes.Buffer, req SimulateRequest, now time.Time) {
	fromHdr := stripCRLF(strings.TrimSpace(firstNonEmpty(req.FromHeader, req.From)))
	rcpts := cleanAddrs(req.Recipients)
	cc := cleanAddrs(req.Cc)
	lines := []string{
		"From: " + fromHdr,
		"To: " + strings.Join(rcpts, ", "),
		"Subject: " + stripCRLF(strings.TrimSpace(req.Subject)),
		"Date: " + now.UTC().Format(time.RFC1123Z),
		"Message-ID: <dry-run-" + fmt.Sprintf("%d", now.UnixNano()) + "@mailflow.local>",
		"MIME-Version: 1.0",
	}
	if len(cc) > 0 {
		lines = append(lines, "Cc: "+strings.Join(cc, ", "))
	}
	for k, v := range req.Headers {
		key := stripCRLF(strings.TrimSpace(k))
		if key != "" && !strings.ContainsAny(key, " :") {
			lines = append(lines, key+": "+stripCRLF(v))
		}
	}
	for i := range lines {
		writeStringChecked(buf, lines[i]+"\r\n")
	}
}

func writeSyntheticMultipart(buf *bytes.Buffer, req SimulateRequest) error {
	mw := multipart.NewWriter(buf)
	writeStringChecked(buf, "Content-Type: multipart/mixed; boundary=\""+mw.Boundary()+"\"\r\n\r\n")
	textHdr := make(textproto.MIMEHeader)
	textHdr.Set("Content-Type", "text/plain; charset=utf-8")
	part, err := mw.CreatePart(textHdr)
	if err != nil {
		return err
	}
	if _, err := part.Write([]byte(req.Body)); err != nil {
		return err
	}
	for i := range req.Attachments {
		if err := writeOneAttachment(mw, req.Attachments[i]); err != nil {
			return err
		}
	}
	return mw.Close()
}

func writeOneAttachment(mw *multipart.Writer, att SyntheticAttachment) error {
	name := stripCRLF(strings.TrimSpace(att.Filename))
	if name == "" {
		name = "attachment.bin"
	}
	ct := stripCRLF(strings.TrimSpace(att.ContentType))
	if ct == "" {
		ct = "application/octet-stream"
	}
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Type", ct)
	hdr.Set("Content-Transfer-Encoding", "base64")
	hdr.Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	part, err := mw.CreatePart(hdr)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(att.Content))
	_, err = part.Write([]byte(encoded))
	return err
}

func deriveEnvelope(req SimulateRequest, raw []byte) (sender, fromHdr string, rcpts []string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err == nil {
		fromHdr = strings.TrimSpace(msg.Header.Get("From"))
		sender = bareAddr(firstNonEmpty(req.From, fromHdr))
		rcpts = cleanAddrs(req.Recipients)
		if len(rcpts) == 0 {
			rcpts = extractHeaderAddrs(msg.Header, "To", "Cc")
		}
		return sender, firstNonEmpty(req.FromHeader, fromHdr, sender), rcpts
	}
	sender = bareAddr(firstNonEmpty(req.From, req.FromHeader))
	return sender, firstNonEmpty(req.FromHeader, req.From, sender), cleanAddrs(req.Recipients)
}

func extractHeaderAddrs(hdr mail.Header, keys ...string) []string {
	var out []string
	seen := map[string]bool{}
	for i := range keys {
		list, err := hdr.AddressList(keys[i])
		if err != nil {
			continue
		}
		for j := range list {
			addr := strings.ToLower(strings.TrimSpace(list[j].Address))
			if addr != "" && !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	return out
}

func normalizeLineEndings(raw string) []byte {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	return []byte(strings.ReplaceAll(s, "\n", "\r\n"))
}

func writeStringChecked(buf *bytes.Buffer, s string) {
	if _, err := buf.WriteString(s); err != nil {
		return
	}
}

func stripCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "")
}

func bareAddr(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if a, err := mail.ParseAddress(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(a.Address))
	}
	return strings.ToLower(strings.Trim(trimmed, "<> "))
}

func addrDomain(addr string) string {
	a := bareAddr(addr)
	if i := strings.LastIndexByte(a, '@'); i >= 0 && i+1 < len(a) {
		return a[i+1:]
	}
	return ""
}

func cleanAddrs(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for i := range in {
		a := bareAddr(in[i])
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if strings.TrimSpace(vals[i]) != "" {
			return vals[i]
		}
	}
	return ""
}
