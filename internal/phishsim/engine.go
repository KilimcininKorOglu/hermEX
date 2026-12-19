package phishsim

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"hermex/internal/directory"
)

const (
	// SimulationHeader carries the per-target opaque token for Webmail Report Phishing correlation.
	SimulationHeader = "X-Hermex-Simulation"
	// MaxTargets bounds recipient count resolved for a single simulation launch.
	MaxTargets = directory.MaxPhishingSimTargets
)

// Store is the directory surface required to launch a phishing simulation campaign.
type Store interface {
	GetPhishingSimTemplate(id int64) (directory.PhishingSimTemplate, bool, error)
	GetPhishingSimCampaign(id int64) (directory.PhishingSimCampaign, bool, error)
	MarkPhishingSimCampaignStatus(id int64, status string, startedAt, completedAt int64, total, sent, failed int) error
	InsertPhishingSimTargets(campaignID int64, targets []directory.PhishingSimTarget) ([]directory.PhishingSimTarget, error)
	MarkPhishingSimTargetDelivery(targetID int64, messageID string, delivered bool, errText string, nowUnix int64) error
	ListActiveDomainUsersForSim(domainID int64) ([]string, error)
	ListActiveOrgUsersForSim(orgID int64) ([]string, error)
	BrowseMListMembers(listAddr string) ([]string, bool, error)
	UserID(login string) (id int64, ok bool, err error)
}

// DeliverFunc delivers one simulated RFC 5322 email directly to the recipient mailbox.
type DeliverFunc func(ctx context.Context, recipient string, raw []byte) error

// Deps groups runtime dependencies for campaign target resolution and launching.
type Deps struct {
	Store       Store
	Deliver     DeliverFunc
	DefaultHost string
	Now         func() time.Time
}

// LaunchResult summarizes delivery outcomes after launching one campaign.
type LaunchResult struct {
	CampaignID   int64 `json:"campaign_id"`
	TotalTargets int   `json:"total_targets"`
	SentCount    int   `json:"sent_count"`
	FailedCount  int   `json:"failed_count"`
}

// GenerateToken mints a 32-byte cryptographically random hex tracking token.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// IsValidToken reports whether token matches the exact 64-character lowercase hex shape.
func IsValidToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		if !isDigit && !isHexLower {
			return false
		}
	}
	return true
}

// ResolveTargets expands a campaign target selector and strictly intersects it with
// active mailbox users belonging to the campaign's org or domain scope.
func ResolveTargets(st Store, camp directory.PhishingSimCampaign) ([]string, error) {
	allowedList, err := scopeActiveUsers(st, camp.ScopeType, camp.ScopeID)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string]struct{}, len(allowedList))
	for i := range allowedList {
		allowed[strings.ToLower(strings.TrimSpace(allowedList[i]))] = struct{}{}
	}
	if camp.TargetType == directory.PhishingSimTargetDomain {
		return capSlice(allowedList, MaxTargets), nil
	}
	candidates, err := candidateTargets(st, camp)
	if err != nil {
		return nil, err
	}
	return filterScopedTargets(candidates, allowed), nil
}

func scopeActiveUsers(st Store, scopeType string, scopeID int64) ([]string, error) {
	switch scopeType {
	case directory.PhishingSimScopeDomain:
		return st.ListActiveDomainUsersForSim(scopeID)
	case directory.PhishingSimScopeOrg:
		return st.ListActiveOrgUsersForSim(scopeID)
	default:
		return nil, fmt.Errorf("phishsim: unsupported scope %q", scopeType)
	}
}

func candidateTargets(st Store, camp directory.PhishingSimCampaign) ([]string, error) {
	if camp.TargetType == directory.PhishingSimTargetUsers {
		return camp.TargetUsers, nil
	}
	if camp.TargetType != directory.PhishingSimTargetGroup {
		return nil, fmt.Errorf("phishsim: unsupported target type %q", camp.TargetType)
	}
	members, found, err := st.BrowseMListMembers(camp.TargetValue)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("phishsim: distribution group %q not found", camp.TargetValue)
	}
	return members, nil
}

func filterScopedTargets(candidates []string, allowed map[string]struct{}) []string {
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for i := range candidates {
		addr := strings.ToLower(strings.TrimSpace(candidates[i]))
		if addr == "" {
			continue
		}
		if _, ok := allowed[addr]; !ok {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
		if len(out) >= MaxTargets {
			break
		}
	}
	return out
}

func capSlice(in []string, maxLen int) []string {
	if len(in) <= maxLen {
		return in
	}
	return in[:maxLen]
}

// ResolveBaseURL chooses the campaign base URL or falls back to https://<defaultHost>.
func ResolveBaseURL(campBase, defaultHost string) (string, error) {
	raw := strings.TrimRight(strings.TrimSpace(campBase), "/")
	if raw == "" {
		host := strings.TrimSpace(defaultHost)
		if host == "" {
			host = "localhost"
		}
		raw = "https://" + host
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", errors.New("phishsim: invalid base URL")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// BuildSimulationEmail constructs one RFC 5322 multipart/alternative message with
// an opaque tracking link and X-Hermex-Simulation header.
func BuildSimulationEmail(tmpl directory.PhishingSimTemplate, camp directory.PhishingSimCampaign, token, recipient, baseURL, host string, now time.Time) (raw []byte, msgID string, err error) {
	if !IsValidToken(token) {
		return nil, "", errors.New("phishsim: invalid tracking token")
	}
	link := strings.TrimRight(baseURL, "/") + "/phishsim/" + token
	msgHost := cleanHeader(host)
	if msgHost == "" {
		msgHost = "localhost"
	}
	msgID, err = buildMessageID(camp.ID, msgHost)
	if err != nil {
		return nil, "", err
	}
	boundary, err := buildBoundary()
	if err != nil {
		return nil, "", err
	}
	raw, err = formatMIME(tmpl, recipient, link, msgID, token, boundary, now)
	return raw, msgID, err
}

func buildMessageID(campID int64, host string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return fmt.Sprintf("<phishsim-%d-%s@%s>", campID, hex.EncodeToString(b), host), nil
}

func buildBoundary() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "hermex-sim-" + hex.EncodeToString(b), nil
}

func formatMIME(tmpl directory.PhishingSimTemplate, recipient, link, msgID, token, boundary string, now time.Time) ([]byte, error) {
	fromHdr := formatFromHeader(tmpl.SenderName, tmpl.SenderEmail)
	subj := cleanHeader(tmpl.Subject)
	textPart := replacePlaceholders(tmpl.TextBody, recipient, link, false)
	htmlPart := replacePlaceholders(tmpl.HTMLBody, recipient, link, true)
	if strings.TrimSpace(textPart) == "" {
		textPart = "Please review: " + link
	}
	if strings.TrimSpace(htmlPart) == "" {
		htmlPart = `<p><a href="` + html.EscapeString(link) + `">` + html.EscapeString(subj) + `</a></p>`
	}
	var buf bytes.Buffer
	if err := writeMIMEHeaders(&buf, fromHdr, cleanHeader(recipient), subj, msgID, token, boundary, now); err != nil {
		return nil, err
	}
	if err := writeMIMEBodies(&buf, boundary, textPart, htmlPart); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeMIMEHeaders(buf *bytes.Buffer, fromHdr, rcpt, subj, msgID, token, boundary string, now time.Time) error {
	lines := []string{
		"From: " + fromHdr,
		"To: " + rcpt,
		"Subject: " + subj,
		"Date: " + now.UTC().Format(time.RFC1123Z),
		"Message-ID: " + msgID,
		SimulationHeader + ": " + token,
		"Auto-Submitted: auto-generated",
		"MIME-Version: 1.0",
		`Content-Type: multipart/alternative; boundary="` + boundary + `"`,
		"",
	}
	for i := range lines {
		if err := writeBufStr(buf, lines[i]+"\r\n"); err != nil {
			return err
		}
	}
	return nil
}

func writeMIMEBodies(buf *bytes.Buffer, boundary, textPart, htmlPart string) error {
	parts := []string{
		"--" + boundary + "\r\n",
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
		normalizeCRLF(textPart) + "\r\n",
		"--" + boundary + "\r\n",
		"Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
		normalizeCRLF(htmlPart) + "\r\n",
		"--" + boundary + "--\r\n",
	}
	for i := range parts {
		if err := writeBufStr(buf, parts[i]); err != nil {
			return err
		}
	}
	return nil
}

func formatFromHeader(name, addr string) string {
	cleanAddr := cleanHeader(addr)
	cleanName := cleanHeader(name)
	if cleanName == "" {
		return cleanAddr
	}
	return (&mail.Address{Name: cleanName, Address: cleanAddr}).String()
}

func replacePlaceholders(body, recipient, link string, escapeHTML bool) string {
	rVal := recipient
	lVal := link
	if escapeHTML {
		rVal = html.EscapeString(recipient)
		lVal = html.EscapeString(link)
	}
	out := strings.ReplaceAll(body, "{{RECIPIENT}}", rVal)
	return strings.ReplaceAll(out, "{{LINK}}", lVal)
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func cleanHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func writeBufStr(buf *bytes.Buffer, s string) error {
	n, err := buf.WriteString(s)
	if err != nil {
		return err
	}
	if n != len(s) {
		return errors.New("phishsim: short buffer write")
	}
	return nil
}

// LaunchCampaign resolves targets, inserts tracking rows, delivers simulation emails
// directly into recipient Inboxes, and records delivery totals on the campaign.
func LaunchCampaign(ctx context.Context, deps Deps, campID int64) (LaunchResult, error) {
	if deps.Store == nil {
		return LaunchResult{}, errors.New("phishsim: store is required")
	}
	camp, tmpl, baseURL, now, err := loadLaunchInputs(deps, campID)
	if err != nil {
		return LaunchResult{}, err
	}
	recipients, err := ResolveTargets(deps.Store, camp)
	if err != nil {
		return LaunchResult{}, err
	}
	targets, err := buildTargetRows(deps.Store, recipients)
	if err != nil {
		return LaunchResult{}, err
	}
	inserted, err := deps.Store.InsertPhishingSimTargets(camp.ID, targets)
	if err != nil {
		return LaunchResult{}, err
	}
	sent, failed := deliverTargets(ctx, deps, tmpl, camp, inserted, baseURL, now)
	if err := deps.Store.MarkPhishingSimCampaignStatus(camp.ID, directory.PhishingSimStatusRunning, now.Unix(), 0, len(inserted), sent, failed); err != nil {
		return LaunchResult{}, err
	}
	return LaunchResult{CampaignID: camp.ID, TotalTargets: len(inserted), SentCount: sent, FailedCount: failed}, nil
}

func loadLaunchInputs(deps Deps, campID int64) (directory.PhishingSimCampaign, directory.PhishingSimTemplate, string, time.Time, error) {
	camp, found, err := deps.Store.GetPhishingSimCampaign(campID)
	if err != nil {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, err
	}
	if !found {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, errors.New("phishsim: campaign not found")
	}
	if camp.Status != directory.PhishingSimStatusDraft && camp.Status != directory.PhishingSimStatusScheduled {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, fmt.Errorf("phishsim: campaign status %q cannot be launched", camp.Status)
	}
	return loadLaunchTemplateAndURL(deps, camp)
}

func loadLaunchTemplateAndURL(deps Deps, camp directory.PhishingSimCampaign) (directory.PhishingSimCampaign, directory.PhishingSimTemplate, string, time.Time, error) {
	tmpl, found, err := deps.Store.GetPhishingSimTemplate(camp.TemplateID)
	if err != nil {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, err
	}
	if !found {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, errors.New("phishsim: template not found")
	}
	baseURL, uErr := ResolveBaseURL(camp.BaseURL, deps.DefaultHost)
	if uErr != nil {
		return directory.PhishingSimCampaign{}, directory.PhishingSimTemplate{}, "", time.Time{}, uErr
	}
	now := time.Now().UTC()
	if deps.Now != nil {
		now = deps.Now().UTC()
	}
	return camp, tmpl, baseURL, now, nil
}

func buildTargetRows(st Store, recipients []string) ([]directory.PhishingSimTarget, error) {
	out := make([]directory.PhishingSimTarget, 0, len(recipients))
	for i := range recipients {
		tok, err := GenerateToken()
		if err != nil {
			return nil, err
		}
		uid, ok, uErr := st.UserID(recipients[i])
		if uErr != nil || !ok {
			uid = 0
		}
		out = append(out, directory.PhishingSimTarget{RecipientEmail: recipients[i], UserID: uid, Token: tok})
	}
	return out, nil
}

func deliverTargets(ctx context.Context, deps Deps, tmpl directory.PhishingSimTemplate, camp directory.PhishingSimCampaign, targets []directory.PhishingSimTarget, baseURL string, now time.Time) (sent, failed int) {
	host := deps.DefaultHost
	if host == "" {
		host = "localhost"
	}
	for i := range targets {
		if ctx.Err() != nil {
			failed += len(targets) - i
			break
		}
		ok := deliverOneTarget(ctx, deps, tmpl, camp, targets[i], baseURL, host, now)
		if ok {
			sent++
		} else {
			failed++
		}
	}
	return sent, failed
}

func deliverOneTarget(ctx context.Context, deps Deps, tmpl directory.PhishingSimTemplate, camp directory.PhishingSimCampaign, target directory.PhishingSimTarget, baseURL, host string, now time.Time) bool {
	if deps.Deliver == nil {
		recordTargetDelivery(deps.Store, target.ID, "", false, "deliverer unavailable", now)
		return false
	}
	raw, msgID, err := BuildSimulationEmail(tmpl, camp, target.Token, target.RecipientEmail, baseURL, host, now)
	if err != nil {
		recordTargetDelivery(deps.Store, target.ID, "", false, err.Error(), now)
		return false
	}
	if dErr := deps.Deliver(ctx, target.RecipientEmail, raw); dErr != nil {
		recordTargetDelivery(deps.Store, target.ID, msgID, false, dErr.Error(), now)
		return false
	}
	recordTargetDelivery(deps.Store, target.ID, msgID, true, "", now)
	return true
}

func recordTargetDelivery(st Store, targetID int64, msgID string, ok bool, errText string, now time.Time) {
	if rErr := st.MarkPhishingSimTargetDelivery(targetID, msgID, ok, errText, now.Unix()); rErr != nil {
		return
	}
}
