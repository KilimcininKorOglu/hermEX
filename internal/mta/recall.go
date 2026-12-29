package mta

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/podbridge"
)

const (
	// RecallMessageClass is the MAPI message class Outlook sends for message recall requests.
	RecallMessageClass = "IPM.Outlook.Recall"
	// RecallReportClass is the MAPI message class for server-generated recall outcome reports.
	RecallReportClass = "IPM.Recall.Report"
)

// RecallResult describes the outcome of attempting to recall one recipient copy.
type RecallResult struct {
	Recipient string `json:"recipient"`
	Status    string `json:"status"`
}

// RecallOptions configures bridge, hold resolution, and logging for ExecuteRecall.
type RecallOptions struct {
	Bridge          *podbridge.Client
	UseGlobalBridge bool
	HoldCheck       func(addr, maildir string) (bool, error)
	LogError        func(stage, addr string, err error)
}

type mailboxHoldChecker interface {
	IsMailboxUnderLitigationHold(addr string, now time.Time) (bool, error)
}

type maildirHoldChecker interface {
	IsMaildirUnderLitigationHold(maildir string, now time.Time) (bool, error)
}

// IsRecallClass reports whether class strictly names an Outlook recall request
// (excluding report classes such as IPM.Outlook.Recall.Report).
func IsRecallClass(class string) bool {
	return strings.EqualFold(strings.TrimSpace(class), RecallMessageClass)
}

// ExtractRecallTargetID reads the target internet Message-ID from MAPI recall
// properties (PidTagOriginalMessageId, then PidTagInReplyToId) or, when raw RFC
// 5322 bytes are provided, from Original-Message-ID or In-Reply-To headers.
func ExtractRecallTargetID(props mapi.PropertyValues, raw []byte) string {
	for _, tag := range []mapi.PropTag{mapi.PrOriginalMessageID, mapi.PrInReplyToID} {
		if id := recallStringProp(props, tag); id != "" {
			return id
		}
	}
	if len(raw) == 0 {
		return ""
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	for _, hdr := range []string{"Original-Message-ID", "In-Reply-To"} {
		if id := strings.TrimSpace(msg.Header.Get(hdr)); id != "" {
			return id
		}
	}
	return ""
}

func recallStringProp(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.GetAnyCharset(tag)
	if !ok {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		return ""
	}
	return strings.TrimSpace(s)
}

// ExecuteRecall retracts unread same-organization copies matching messageID and
// sender across local and remote pods using one shared authorization and hold path.
func ExecuteRecall(accounts directory.Accounts, sender, messageID string, recipients []string, opts RecallOptions) ([]RecallResult, int) {
	dedup := dedupeRecallRecipients(recipients)
	results := make([]RecallResult, 0, len(dedup))
	if strings.TrimSpace(messageID) == "" || accounts == nil {
		return results, 0
	}
	bridge := opts.Bridge
	if bridge == nil && opts.UseGlobalBridge {
		bridge = podBridgeHook.Load()
	}
	recalled := 0
	for _, addr := range dedup {
		status := recallOneRecipient(accounts, bridge, addr, messageID, sender, opts)
		if status == objectstore.RecallStatusRecalled {
			recalled++
		}
		results = append(results, RecallResult{Recipient: addr, Status: status})
	}
	return results, recalled
}

func dedupeRecallRecipients(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, addr)
	}
	return out
}

func recallOneRecipient(accounts directory.Accounts, bridge *podbridge.Client, addr, messageID, sender string, opts RecallOptions) string {
	path, ok := accounts.Resolve(addr)
	if !ok {
		return objectstore.RecallStatusUnavailable
	}
	reach, err := directory.MayReach(accounts, sender, addr)
	if err != nil {
		emitRecallErr(opts, "reach", addr, err)
	}
	if err != nil || !reach {
		return objectstore.RecallStatusUnavailable
	}
	if bridge != nil {
		if nodeID, remote := bridge.ResolveUserRemote(addr); remote {
			return recallRemoteRecipient(bridge, nodeID, addr, messageID, sender, opts)
		}
	}
	return recallLocalRecipient(accounts, path, addr, messageID, sender, opts)
}

func recallRemoteRecipient(bridge *podbridge.Client, nodeID int, addr, messageID, sender string, opts RecallOptions) string {
	status, err := bridge.RecallMessage(context.Background(), nodeID, podbridge.RecallReq{
		Target: addr, MessageID: messageID, Sender: sender,
	})
	if err != nil {
		emitRecallErr(opts, "remote", addr, err)
		return objectstore.RecallStatusUnavailable
	}
	return status
}

func recallLocalRecipient(accounts directory.Accounts, path, addr, messageID, sender string, opts RecallOptions) string {
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		emitRecallErr(opts, "open", addr, err)
		return objectstore.RecallStatusUnavailable
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			emitRecallErr(opts, "close", addr, cErr)
		}
	}()
	hooks := objectstore.RecallHooks{
		HoldCheck: func() (bool, error) {
			return checkRecallHold(accounts, addr, st.Dir(), opts.HoldCheck)
		},
		LogError: func(stage string, id int64, lErr error) {
			if id < 0 {
				return
			}
			emitRecallErr(opts, stage, addr, lErr)
		},
	}
	return objectstore.RecallFromInbox(st, messageID, sender, hooks)
}

func checkRecallHold(accounts directory.Accounts, addr, maildir string, custom func(addr, maildir string) (bool, error)) (bool, error) {
	if custom != nil {
		return custom(addr, maildir)
	}
	now := time.Now()
	if c, ok := accounts.(mailboxHoldChecker); ok && addr != "" {
		return c.IsMailboxUnderLitigationHold(addr, now)
	}
	if c, ok := accounts.(maildirHoldChecker); ok && maildir != "" {
		return c.IsMaildirUnderLitigationHold(maildir, now)
	}
	return false, nil
}

func emitRecallErr(opts RecallOptions, stage, addr string, err error) {
	if opts.LogError != nil && err != nil {
		opts.LogError(stage, addr, err)
	}
}

// BuildAndFileRecallReport renders an IPM.Recall.Report via oxcmail.Export and
// files it unread into st's Inbox with PrMessageClass and PrOriginalMessageID set.
func BuildAndFileRecallReport(st *objectstore.Store, sender, origSubject, targetMsgID string, results []RecallResult, recalled int, now time.Time) error {
	if st == nil || strings.TrimSpace(sender) == "" {
		return nil
	}
	raw, err := renderRecallReportMIME(sender, origSubject, targetMsgID, results, recalled, now)
	if err != nil {
		return err
	}
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, now, 0)
	if err != nil {
		return err
	}
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: RecallReportClass},
		{Tag: mapi.PrOriginalMessageID, Value: strings.TrimSpace(targetMsgID)},
	}
	if err := st.ModifyMessageProperties(info.ID, props); err != nil {
		return err
	}
	_, err = st.ReindexMessage(info.ID)
	return err
}

func renderRecallReportMIME(sender, origSubject, targetMsgID string, results []RecallResult, recalled int, now time.Time) ([]byte, error) {
	domain := domainPart(sender)
	if domain == "" {
		domain = "localhost"
	}
	fromAddr := "postmaster@" + domain
	subject := "Message Recall Report: " + cleanRecallSubject(origSubject)
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, RecallReportClass)
	props.Set(mapi.PrOriginalMessageID, strings.TrimSpace(targetMsgID))
	props.Set(mapi.PrInternetMessageID, mintRecallReportID(domain))
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(now))
	props.Set(mapi.PrSentRepresentingSmtpAddress, fromAddr)
	props.Set(mapi.PrSentRepresentingEmailAddress, fromAddr)
	props.Set(mapi.PrSentRepresentingAddrType, "SMTP")
	props.Set(mapi.PrSenderSmtpAddress, fromAddr)
	props.Set(mapi.PrSenderEmailAddress, fromAddr)
	props.Set(mapi.PrSenderAddrType, "SMTP")
	oxcmail.SetSubject(&props, subject)
	props.Set(mapi.PrBody, formatRecallReportBody(targetMsgID, results, recalled))

	var recip mapi.PropertyValues
	recip.Set(mapi.PrRecipientType, int32(mapi.RecipTo))
	recip.Set(mapi.PrAddrType, "SMTP")
	recip.Set(mapi.PrEmailAddress, sender)
	recip.Set(mapi.PrSmtpAddress, sender)
	return oxcmail.Export(&oxcmail.Message{Props: props, Recipients: []mapi.PropertyValues{recip}}, oxcmail.Options{})
}

func cleanRecallSubject(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "recall:") {
		trimmed = strings.TrimSpace(trimmed[7:])
	}
	if trimmed == "" {
		return "(no subject)"
	}
	return trimmed
}

func formatRecallReportBody(targetMsgID string, results []RecallResult, recalled int) string {
	lines := make([]string, 0, len(results)+3)
	lines = append(lines,
		fmt.Sprintf("Message recall completed (%d of %d recalled).", recalled, len(results)),
		fmt.Sprintf("Original Message-ID: %s", strings.TrimSpace(targetMsgID)),
		"",
	)
	for _, r := range results {
		lines = append(lines, fmt.Sprintf("- %s: %s", r.Recipient, r.Status))
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

func mintRecallReportID(domain string) string {
	buf := make([]byte, 12)
	if n, err := rand.Read(buf); err != nil || n != len(buf) {
		return fmt.Sprintf("<recall-%d@%s>", time.Now().UnixNano(), domain)
	}
	return "<recall-" + hex.EncodeToString(buf) + "@" + domain + ">"
}
