package mta

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
	"hermex/internal/ssrfguard"
)

// OnSievePushNotify receives RFC 5435 push: notifications when wired by the daemon.
var OnSievePushNotify func(owner, target, importance, message, subject string, at time.Time)

type sieveExtListResolver interface {
	ResolveSieveExtList(domain, name string) (directory.SieveExtList, bool, error)
}

type sieveGALResolver interface {
	SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error)
}

type sieveMListResolver interface {
	BrowseMListMembers(listAddr string) ([]string, bool, error)
}

type sieveSenderRuleResolver interface {
	ListSenderRules() ([]directory.SenderRule, error)
}

type sieveMailboxIDLookup struct {
	st *objectstore.Store
}

// NewSieveMailboxIDLookup adapts an objectstore.Store to sieve.MailboxIDLookup (RFC 9042).
func NewSieveMailboxIDLookup(st *objectstore.Store) sieve.MailboxIDLookup {
	return sieveMailboxIDLookup{st: st}
}

func (l sieveMailboxIDLookup) MailboxByID(objectID string) (string, bool, error) {
	if l.st == nil {
		return "", false, nil
	}
	_, path, ok, err := l.st.ResolveMailboxByObjectID(objectID)
	return path, ok, err
}

type sieveExtListLookup struct {
	st       *objectstore.Store
	accounts any
	owner    string
	domain   string
}

// NewSieveExtListLookup adapts mailbox Contacts, GAL, mailing lists, sender rules,
// and MariaDB sieve_ext_lists to sieve.ExtListLookup (RFC 6134).
func NewSieveExtListLookup(st *objectstore.Store, accounts any, owner, domain string) sieve.ExtListLookup {
	return sieveExtListLookup{st: st, accounts: accounts, owner: owner, domain: strings.ToLower(strings.TrimSpace(domain))}
}

func (l sieveExtListLookup) extListDir() any {
	if ctx := sieveCtx.Load(); ctx != nil && ctx.dir != nil {
		return ctx.dir
	}
	return l.accounts
}

func (l sieveExtListLookup) ValidExtList(listURI string) (bool, error) {
	kind, key := classifyExtListURI(listURI)
	switch kind {
	case "addrbook_default", "addrbook_company", "sender_allow", "sender_block":
		return true, nil
	case "mlist":
		return l.hasMList(key)
	case "extlist":
		return l.hasDBExtList(key)
	default:
		return false, nil
	}
}

func (l sieveExtListLookup) hasMList(name string) (bool, error) {
	addr := qualifyListAddr(name, l.domain)
	if r, ok := l.extListDir().(sieveMListResolver); ok {
		_, found, err := r.BrowseMListMembers(addr)
		return found, err
	}
	if r, ok := l.accounts.(sieveMListResolver); ok {
		_, found, err := r.BrowseMListMembers(addr)
		return found, err
	}
	return false, nil
}

func (l sieveExtListLookup) hasDBExtList(name string) (bool, error) {
	if r, ok := l.extListDir().(sieveExtListResolver); ok {
		_, found, err := r.ResolveSieveExtList(l.domain, name)
		return found, err
	}
	if r, ok := l.accounts.(sieveExtListResolver); ok {
		_, found, err := r.ResolveSieveExtList(l.domain, name)
		return found, err
	}
	return false, nil
}

func (l sieveExtListLookup) ListContains(listURI, value string) (bool, error) {
	kind, listKey := classifyExtListURI(listURI)
	want := strings.ToLower(strings.TrimSpace(value))
	if kind == "" || want == "" {
		return false, nil
	}
	if kind == "addrbook_default" && l.st != nil {
		return l.st.ContactHasAddress(want)
	}
	members, err := l.ListMembers(listURI)
	if err != nil {
		return false, err
	}
	return matchClassifiedExtListMembers(kind, listKey, members, want), nil
}

func matchClassifiedExtListMembers(kind, listKey string, members []string, want string) bool {
	if kind == "sender_allow" || kind == "sender_block" {
		return matchSenderPatternList(members, want)
	}
	if listKey == "" && kind != "addrbook_company" && kind != "addrbook_default" {
		return false
	}
	for _, m := range members {
		if strings.EqualFold(strings.TrimSpace(m), want) {
			return true
		}
	}
	return false
}

func matchSenderPatternList(patterns []string, addr string) bool {
	dom := domainPart(addr)
	for _, p := range patterns {
		if p == addr || (dom != "" && p == dom) {
			return true
		}
	}
	return false
}

func (l sieveExtListLookup) ListMembers(listURI string) ([]string, error) {
	kind, key := classifyExtListURI(listURI)
	switch kind {
	case "addrbook_default":
		if l.st == nil {
			return nil, nil
		}
		return l.st.ContactEmails()
	case "addrbook_company":
		return l.companyGALEmails()
	case "mlist":
		return l.mlistEmails(key)
	case "sender_allow":
		return l.senderRulePatterns(directory.SenderAllow)
	case "sender_block":
		return l.senderRulePatterns(directory.SenderBlock)
	case "extlist":
		return l.dbExtListMembers(key)
	default:
		return nil, fmt.Errorf("unsupported external list %q", listURI)
	}
}

func (l sieveExtListLookup) companyGALEmails() ([]string, error) {
	r, ok := l.extListDir().(sieveGALResolver)
	if !ok {
		r, ok = l.accounts.(sieveGALResolver)
	}
	if !ok {
		return nil, nil
	}
	entries, err := r.SearchGAL(l.owner, "", 500, 0)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for i := range entries {
		if addr := strings.ToLower(strings.TrimSpace(entries[i].Address)); addr != "" {
			out = append(out, addr)
		}
	}
	return out, nil
}

func (l sieveExtListLookup) mlistEmails(name string) ([]string, error) {
	addr := qualifyListAddr(name, l.domain)
	r, ok := l.extListDir().(sieveMListResolver)
	if !ok {
		r, ok = l.accounts.(sieveMListResolver)
	}
	if !ok {
		return nil, nil
	}
	members, found, err := r.BrowseMListMembers(addr)
	if err != nil || !found {
		return nil, err
	}
	return members, nil
}

func (l sieveExtListLookup) senderRulePatterns(action string) ([]string, error) {
	r, ok := l.extListDir().(sieveSenderRuleResolver)
	if !ok {
		r, ok = l.accounts.(sieveSenderRuleResolver)
	}
	if !ok {
		return nil, nil
	}
	rules, err := r.ListSenderRules()
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range rules {
		if strings.EqualFold(rules[i].Action, action) {
			out = append(out, strings.ToLower(strings.TrimSpace(rules[i].Pattern)))
		}
	}
	return out, nil
}

func (l sieveExtListLookup) dbExtListMembers(name string) ([]string, error) {
	r, ok := l.extListDir().(sieveExtListResolver)
	if !ok {
		r, ok = l.accounts.(sieveExtListResolver)
	}
	if !ok {
		return nil, nil
	}
	rec, found, err := r.ResolveSieveExtList(l.domain, name)
	if err != nil || !found {
		return nil, err
	}
	return rec.Members, nil
}

func classifyExtListURI(raw string) (string, string) {
	norm, ok := sieve.NormalizeExtListURI(raw)
	if !ok {
		return "", ""
	}
	low := strings.ToLower(norm)
	switch {
	case low == "urn:ietf:params:sieve:addrbook:default" || low == "urn:ietf:params:sieve:addrbook:personal":
		return "addrbook_default", ""
	case low == "urn:ietf:params:sieve:addrbook:company":
		return "addrbook_company", ""
	case strings.HasPrefix(low, "tag:hermex:mlist:"):
		return "mlist", norm[len("tag:hermex:mlist:"):]
	case low == "tag:hermex:list:allow":
		return "sender_allow", ""
	case low == "tag:hermex:list:block":
		return "sender_block", ""
	case strings.HasPrefix(low, "tag:hermex:extlist:"):
		return "extlist", norm[len("tag:hermex:extlist:"):]
	case strings.HasPrefix(low, "urn:hermex:extlist:"):
		return "extlist", norm[len("urn:hermex:extlist:"):]
	default:
		return "", ""
	}
}

func qualifyListAddr(name, domain string) string {
	trimmed := strings.ToLower(strings.TrimSpace(name))
	if strings.Contains(trimmed, "@") || domain == "" {
		return trimmed
	}
	return trimmed + "@" + domain
}

// FileSieveFCC stores a copy of a generated vacation or notification message into
// the requested RFC 8580 / RFC 9042 :fcc mailbox (fail-open logging on errors).
func FileSieveFCC(st *objectstore.Store, fcc *sieve.FCCAction, raw []byte, received time.Time, owner string) {
	if st == nil || fcc == nil || len(raw) == 0 {
		return
	}
	fid, ok, err := resolveSieveFCCTarget(st, fcc)
	if err != nil || !ok {
		logPassFailure("sieve.fcc.resolve", owner, logging.Fields{"mailbox": fcc.Mailbox, "mailboxid": fcc.MailboxID}, err)
		return
	}
	if _, aerr := st.AppendMessage(fid, raw, received, sieveFlagsToMask(fcc.Flags)); aerr != nil {
		logPassFailure("sieve.fcc.append", owner, logging.Fields{"mailbox": fcc.Mailbox}, aerr)
	}
}

func resolveSieveFCCTarget(st *objectstore.Store, fcc *sieve.FCCAction) (int64, bool, error) {
	if fcc.MailboxID != "" {
		if fid, _, found, err := st.ResolveMailboxByObjectID(fcc.MailboxID); err != nil {
			return 0, false, err
		} else if found {
			return fid, true, nil
		}
	}
	if fcc.SpecialUse != "" {
		if fid, ok := objectstore.SpecialUseFolderID(fcc.SpecialUse); ok {
			return fid, true, nil
		}
	}
	if fcc.Mailbox == "" {
		return 0, false, nil
	}
	if fcc.Create {
		fid, err := st.EnsureFolderPath(fcc.Mailbox)
		return fid, err == nil, err
	}
	return st.ResolveFolderPath(fcc.Mailbox)
}

// DispatchSieveNotifications delivers RFC 5435 enotify actions (mailto:, ssrfguard
// https:// webhook, and internal push:) fail-open without blocking mail delivery.
func DispatchSieveNotifications(accounts directory.Accounts, st *objectstore.Store, notes []sieve.NotifyAction, msg *mail.Message, owner string, received time.Time, webhookEnabled, webhookAllowInternal bool) {
	if len(notes) == 0 {
		return
	}
	origSubj := ""
	origFrom := ""
	origMsgID := ""
	if msg != nil {
		origSubj = msg.Header.Get("Subject")
		origFrom = msg.Header.Get("From")
		origMsgID = msg.Header.Get("Message-ID")
	}
	for i := range notes {
		dispatchOneSieveNotification(accounts, st, notes[i], owner, origFrom, origSubj, origMsgID, received, webhookEnabled, webhookAllowInternal)
	}
}

func dispatchOneSieveNotification(accounts directory.Accounts, st *objectstore.Store, na sieve.NotifyAction, owner, origFrom, origSubj, origMsgID string, received time.Time, webhookEnabled, webhookAllowInternal bool) {
	body := na.Message
	if strings.TrimSpace(body) == "" {
		body = fmt.Sprintf("From: %s\nSubject: %s", origFrom, origSubj)
	}
	switch na.Scheme {
	case "mailto":
		dispatchMailtoNotify(accounts, st, na, owner, origSubj, origMsgID, body, received)
	case "https":
		if webhookEnabled {
			dispatchWebhookNotify(na, owner, origSubj, body, received, webhookAllowInternal)
		}
	case "push":
		if OnSievePushNotify != nil {
			target := strings.TrimPrefix(strings.TrimPrefix(na.Method, "push:"), "//")
			OnSievePushNotify(owner, target, na.Importance, body, origSubj, received)
		}
	}
}

func dispatchMailtoNotify(accounts directory.Accounts, st *objectstore.Store, na sieve.NotifyAction, owner, origSubj, origMsgID, body string, received time.Time) {
	rcpts, hdrSubj, err := parseMailtoNotifyURI(na.Method)
	if err != nil || len(rcpts) == 0 {
		logPassFailure("sieve.enotify.mailto_parse", owner, nil, err)
		return
	}
	from := owner
	if strings.TrimSpace(na.From) != "" {
		from = na.From
	}
	subj := hdrSubj
	if subj == "" {
		subj = "[Notify] " + origSubj
	}
	raw, berr := buildAutoReply(from, strings.Join(rcpts, ", "), subj, body, origMsgID, received)
	if berr != nil {
		logPassFailure("sieve.enotify.build", owner, nil, berr)
		return
	}
	raw = append([]byte(forwardMarkerHeader+": "+owner+"\r\nX-Priority-Importance: "+na.Importance+"\r\n"), raw...)
	FileSieveFCC(st, na.FCC, raw, received, owner)
	unresolved, derr := Deliver(accounts, from, rcpts, raw, received)
	if derr != nil {
		logPassFailure("sieve.enotify.deliver", owner, nil, derr)
		return
	}
	if rerr := relayAutomated(accounts, from, unresolved, raw); rerr != nil {
		logPassFailure("sieve.enotify.relay", owner, nil, rerr)
	}
}

func parseMailtoNotifyURI(raw string) ([]string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, "", err
	}
	q := u.Query()
	src := strings.TrimSpace(u.Opaque)
	if src == "" {
		src = strings.TrimSpace(q.Get("to"))
	}
	var rcpts []string
	for _, p := range strings.Split(src, ",") {
		addr := bareAddress(strings.TrimSpace(p))
		if addr != "" {
			rcpts = append(rcpts, addr)
		}
	}
	return rcpts, strings.TrimSpace(q.Get("subject")), nil
}

func dispatchWebhookNotify(na sieve.NotifyAction, owner, origSubj, body string, received time.Time, allowInternal bool) {
	if err := ssrfguard.ValidateURL(na.Method, allowInternal); err != nil {
		logPassFailure("sieve.enotify.webhook_ssrf", owner, nil, err)
		return
	}
	payload, err := json.Marshal(map[string]any{
		"source":     "sieve-enotify",
		"owner":      owner,
		"subject":    origSubj,
		"importance": na.Importance,
		"message":    body,
		"options":    na.Options,
		"timestamp":  received.UTC().Format(time.RFC3339),
	})
	if err != nil {
		logPassFailure("sieve.enotify.webhook_marshal", owner, nil, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssrfguard.PostTimeout)
	defer cancel()
	req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, na.Method, bytes.NewReader(payload))
	if rerr != nil {
		logPassFailure("sieve.enotify.webhook_req", owner, nil, rerr)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hermex-Sieve-Notify", "1")
	resp, derr := ssrfguard.Client(allowInternal).Do(req)
	if derr != nil {
		logPassFailure("sieve.enotify.webhook_send", owner, nil, derr)
		return
	}
	drainCloseNotifyResp(resp)
}

func drainCloseNotifyResp(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
		logPassFailure("sieve.enotify.webhook_drain", "", nil, err)
	}
	if err := resp.Body.Close(); err != nil {
		logPassFailure("sieve.enotify.webhook_close", "", nil, err)
	}
}
