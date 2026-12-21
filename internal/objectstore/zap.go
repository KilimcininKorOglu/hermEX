package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

const (
	// ZAPActionQuarantine saves raw EML for central quarantine and soft-deletes the mailbox copy.
	ZAPActionQuarantine = "quarantine"
	// ZAPActionSoftDelete moves the mailbox copy to Recoverable Items (is_deleted=1).
	ZAPActionSoftDelete = "soft_delete"
	// ZAPActionMoveToJunk moves the mailbox copy to the user's Junk Email folder.
	ZAPActionMoveToJunk = "move_to_junk"
)

// ZAPScanOpts specifies match criteria, lookback window, and remediation action for ExecuteZAP.
type ZAPScanOpts struct {
	Action         string
	DryRun         bool
	MessageIDs     []string
	Senders        []string
	URLs           []string
	AttachmentSHA  []string
	MessageSHA256  []string
	UseClamAV      bool
	LookbackSince  time.Time
	IncludeDeleted bool
}

// ZAPAVResult reports the outcome of a ClamAV scan callback invoked on one message.
type ZAPAVResult struct {
	Infected  bool
	VirusName string
}

// ZAPAVScanFunc scans raw RFC 5322 message bytes with an antivirus engine.
type ZAPAVScanFunc func(raw []byte) (ZAPAVResult, error)

// ZAPMatchedItem describes one message matched (and optionally remediated) by ExecuteZAP.
type ZAPMatchedItem struct {
	OrigFolderID   int64
	OrigFolderPath string
	MessageID      int64
	NewMessageID   int64
	InternetMsgID  string
	Sender         string
	Subject        string
	MatchReason    string
	ActionTaken    string
	RawEML         []byte
	SizeBytes      int64
	ErrText        string
}

// ZAPScanResult aggregates counts and matched items for one mailbox store pass.
type ZAPScanResult struct {
	MessagesScanned int
	MessagesMatched int
	MessagesPurged  int
	MessagesFailed  int
	Items           []ZAPMatchedItem
}

var zapURLPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'()]+`)

func zapExcludedFolder(fid int64, includeDeleted bool) bool {
	switch fid {
	case int64(mapi.PrivateFIDSentItems),
		int64(mapi.PrivateFIDOutbox),
		int64(mapi.PrivateFIDDraft),
		int64(mapi.PrivateFIDCalendar),
		int64(mapi.PrivateFIDJournal),
		int64(mapi.PrivateFIDNotes),
		int64(mapi.PrivateFIDTasks),
		int64(mapi.PrivateFIDContacts),
		int64(mapi.PrivateFIDQuickContacts),
		int64(mapi.PrivateFIDIMContactList),
		int64(mapi.PrivateFIDGALContacts),
		int64(mapi.PrivateFIDLocalFreebusy),
		int64(mapi.PrivateFIDRecipientCache),
		int64(mapi.PrivateFIDDeferredAction),
		int64(mapi.PrivateFIDSpoolerQueue),
		int64(mapi.PrivateFIDShortcuts),
		int64(mapi.PrivateFIDFinder),
		int64(mapi.PrivateFIDViews),
		int64(mapi.PrivateFIDCommonViews),
		int64(mapi.PrivateFIDSchedule),
		int64(mapi.PrivateFIDSyncIssues),
		int64(mapi.PrivateFIDConflicts),
		int64(mapi.PrivateFIDLocalFailures),
		int64(mapi.PrivateFIDServerFailures),
		int64(mapi.PrivateFIDConversationActionSettings):
		return true
	case int64(mapi.PrivateFIDDeletedItems):
		return !includeDeleted
	default:
		return false
	}
}

func isZAPEligibleClass(props mapi.PropertyValues) bool {
	cls, ok := stringProp(props, mapi.PrMessageClass)
	if !ok || strings.TrimSpace(cls) == "" {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cls)), "ipm.note")
}

func normalizeMsgID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "<")
	trimmed = strings.TrimSuffix(trimmed, ">")
	return strings.ToLower(strings.TrimSpace(trimmed))
}

func normalizeZAPScanOpts(opts ZAPScanOpts) ZAPScanOpts {
	opts.Action = strings.ToLower(strings.TrimSpace(opts.Action))
	if opts.Action == "" {
		opts.Action = ZAPActionQuarantine
	}
	for i := range opts.MessageIDs {
		opts.MessageIDs[i] = normalizeMsgID(opts.MessageIDs[i])
	}
	for i := range opts.Senders {
		opts.Senders[i] = strings.ToLower(strings.TrimSpace(opts.Senders[i]))
	}
	for i := range opts.URLs {
		opts.URLs[i] = strings.ToLower(strings.TrimSpace(opts.URLs[i]))
	}
	for i := range opts.AttachmentSHA {
		opts.AttachmentSHA[i] = strings.ToLower(strings.TrimSpace(opts.AttachmentSHA[i]))
	}
	for i := range opts.MessageSHA256 {
		opts.MessageSHA256[i] = strings.ToLower(strings.TrimSpace(opts.MessageSHA256[i]))
	}
	return opts
}

// ExecuteZAP scans live mail items in the store against opts (both read and unread,
// excluding Sent/Drafts/PIM) and applies the configured remediation action.
func (s *Store) ExecuteZAP(ctx context.Context, opts ZAPScanOpts, avScan ZAPAVScanFunc) (ZAPScanResult, error) {
	opts = normalizeZAPScanOpts(opts)
	var out ZAPScanResult
	folderMap, err := s.folderPathLookup()
	if err != nil {
		return out, err
	}
	rows, err := s.listRowsByStates([]int{DeletedStateLive})
	if err != nil {
		return out, err
	}
	for i := range rows {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if s.skipZAPRow(rows[i], opts) {
			continue
		}
		s.processZAPRow(rows[i], opts, folderMap, avScan, &out)
	}
	return out, nil
}

func (s *Store) skipZAPRow(row ediscRawRow, opts ZAPScanOpts) bool {
	if zapExcludedFolder(row.folderID, opts.IncludeDeleted) {
		return true
	}
	if s.isConfigurationFolder(row.folderID) {
		return true
	}
	return opts.Action == ZAPActionMoveToJunk && row.folderID == int64(mapi.PrivateFIDJunk)
}

func (s *Store) isConfigurationFolder(fid int64) bool {
	props, err := s.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return false
	}
	cls, ok := stringProp(props, mapi.PrContainerClass)
	return ok && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cls)), "IPF.CONFIGURATION")
}

func (s *Store) processZAPRow(row ediscRawRow, opts ZAPScanOpts, folderMap map[int64]string, avScan ZAPAVScanFunc, out *ZAPScanResult) {
	msg, err := s.OpenMessage(row.id)
	if err != nil || !isZAPEligibleClass(msg.Props) {
		return
	}
	recv := deliveryTime(msg.Props)
	if !opts.LookbackSince.IsZero() && !recv.IsZero() && recv.Before(opts.LookbackSince) {
		return
	}
	out.MessagesScanned++
	reason, raw := s.matchZAPMessage(msg, opts, avScan)
	if reason == "" {
		return
	}
	out.MessagesMatched++
	item := buildZAPMatchedItem(row, folderMap, msg, reason, raw, opts.Action)
	if !opts.DryRun {
		s.applyZAPAction(&item, opts.Action, out)
	}
	out.Items = append(out.Items, item)
}

func buildZAPMatchedItem(row ediscRawRow, folderMap map[int64]string, msg *oxcmail.Message, reason string, raw []byte, action string) ZAPMatchedItem {
	midHdr, hasMID := stringProp(msg.Props, mapi.PrInternetMessageID)
	if !hasMID {
		midHdr = ""
	}
	sender, hasSender := stringProp(msg.Props, mapi.PrSenderSmtpAddress)
	if !hasSender {
		sender = ""
	}
	subj, hasSubj := stringProp(msg.Props, mapi.PrSubject)
	if !hasSubj {
		subj = ""
	}
	item := ZAPMatchedItem{
		OrigFolderID:   row.folderID,
		OrigFolderPath: resolveDisplayFolderPath(row.folderID, row.state, folderMap),
		MessageID:      row.id,
		InternetMsgID:  strings.TrimSpace(midHdr),
		Sender:         strings.ToLower(strings.TrimSpace(sender)),
		Subject:        subj,
		MatchReason:    reason,
		ActionTaken:    action,
		SizeBytes:      int64(len(raw)),
	}
	if action == ZAPActionQuarantine {
		item.RawEML = raw
	}
	return item
}

func (s *Store) applyZAPAction(item *ZAPMatchedItem, action string, out *ZAPScanResult) {
	var err error
	switch action {
	case ZAPActionQuarantine, ZAPActionSoftDelete:
		err = s.SoftDeleteObject(item.MessageID)
	case ZAPActionMoveToJunk:
		var newID int64
		newID, err = s.moveZAPMessageToJunk(item.OrigFolderID, item.MessageID)
		item.NewMessageID = newID
	default:
		err = fmt.Errorf("objectstore: unsupported ZAP action %q", action)
	}
	if err != nil {
		item.ErrText = err.Error()
		out.MessagesFailed++
		return
	}
	out.MessagesPurged++
}

func (s *Store) moveZAPMessageToJunk(origFolderID, messageID int64) (int64, error) {
	var fid int64
	var uid uint32
	if err := s.idxdb.QueryRow(`SELECT folder_id, uid FROM messages WHERE message_id=?`, messageID).Scan(&fid, &uid); err != nil {
		return 0, err
	}
	src := origFolderID
	if fid > 0 {
		src = fid
	}
	info, err := s.MoveMessage(src, uid, int64(mapi.PrivateFIDJunk))
	if err != nil {
		return 0, err
	}
	return info.ID, nil
}

// RollbackZAPItem reverses a previously applied ZAP remediation action on a message.
func (s *Store) RollbackZAPItem(origFolderID, messageID, newMessageID int64, action string) error {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ZAPActionQuarantine, ZAPActionSoftDelete:
		info, err := s.RecoverMessage(origFolderID, messageID)
		if err != nil || info.ID == 0 {
			return err
		}
		return nil
	case ZAPActionMoveToJunk:
		targetID := newMessageID
		if targetID <= 0 {
			return ErrNotFound
		}
		var fid int64
		var uid uint32
		if err := s.idxdb.QueryRow(`SELECT folder_id, uid FROM messages WHERE message_id=?`, targetID).Scan(&fid, &uid); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		info, err := s.MoveMessage(fid, uid, origFolderID)
		if err != nil || info.ID == 0 {
			return err
		}
		return nil
	default:
		return fmt.Errorf("objectstore: unsupported ZAP rollback action %q", action)
	}
}

func (s *Store) matchZAPMessage(msg *oxcmail.Message, opts ZAPScanOpts, avScan ZAPAVScanFunc) (string, []byte) {
	if reason := matchZAPNonRaw(msg, opts); reason != "" {
		raw, err := oxcmail.Export(msg, s.ExportOptions())
		if err != nil {
			return reason, nil
		}
		return reason, raw
	}
	if !needsZAPRawScan(opts, avScan) {
		return "", nil
	}
	raw, err := oxcmail.Export(msg, s.ExportOptions())
	if err != nil {
		return "", nil
	}
	if reason := matchZAPRawContent(raw, opts, avScan); reason != "" {
		return reason, raw
	}
	return "", nil
}

func matchZAPNonRaw(msg *oxcmail.Message, opts ZAPScanOpts) string {
	if reason := matchZAPMetadata(msg, opts); reason != "" {
		return reason
	}
	return matchZAPAttachments(msg, opts.AttachmentSHA)
}

func needsZAPRawScan(opts ZAPScanOpts, avScan ZAPAVScanFunc) bool {
	return len(opts.MessageSHA256) > 0 || len(opts.URLs) > 0 || (opts.UseClamAV && avScan != nil)
}

func matchZAPMetadata(msg *oxcmail.Message, opts ZAPScanOpts) string {
	if len(opts.MessageIDs) > 0 {
		if midHdr, ok := stringProp(msg.Props, mapi.PrInternetMessageID); ok {
			if norm := normalizeMsgID(midHdr); norm != "" && slices.Contains(opts.MessageIDs, norm) {
				return "message_id:" + norm
			}
		}
	}
	if len(opts.Senders) > 0 {
		if sender, ok := stringProp(msg.Props, mapi.PrSenderSmtpAddress); ok {
			low := strings.ToLower(strings.TrimSpace(sender))
			if matchesZAPSender(low, opts.Senders) {
				return "sender:" + low
			}
		}
	}
	return ""
}

func matchesZAPSender(sender string, patterns []string) bool {
	if sender == "" {
		return false
	}
	dom := ""
	if at := strings.LastIndexByte(sender, '@'); at >= 0 && at+1 < len(sender) {
		dom = sender[at+1:]
	}
	for i := range patterns {
		p := patterns[i]
		if p == "" {
			continue
		}
		if strings.Contains(p, "@") {
			if sender == p {
				return true
			}
			continue
		}
		if dom == p || strings.HasSuffix(dom, "."+p) {
			return true
		}
	}
	return false
}

func matchZAPAttachments(msg *oxcmail.Message, wantHashes []string) string {
	if len(wantHashes) == 0 {
		return ""
	}
	for i := range msg.Attachments {
		raw, ok := msg.Attachments[i].Props.Get(mapi.PrAttachDataBin)
		if !ok {
			continue
		}
		data, isBytes := raw.([]byte)
		if !isBytes || len(data) == 0 {
			continue
		}
		sum := sha256.Sum256(data)
		hexSum := hex.EncodeToString(sum[:])
		if slices.Contains(wantHashes, hexSum) {
			return "attachment_sha256:" + hexSum[:16]
		}
	}
	return ""
}

func matchZAPRawContent(raw []byte, opts ZAPScanOpts, avScan ZAPAVScanFunc) string {
	if len(opts.MessageSHA256) > 0 {
		sum := sha256.Sum256(raw)
		hexSum := hex.EncodeToString(sum[:])
		if slices.Contains(opts.MessageSHA256, hexSum) {
			return "message_sha256:" + hexSum[:16]
		}
	}
	if len(opts.URLs) > 0 {
		if hit := matchZAPURLs(raw, opts.URLs); hit != "" {
			return "url:" + hit
		}
	}
	if opts.UseClamAV && avScan != nil {
		res, err := avScan(raw)
		if err == nil && res.Infected {
			return "clamav:" + res.VirusName
		}
	}
	return ""
}

func matchZAPURLs(raw []byte, targets []string) string {
	low := strings.ToLower(string(raw))
	found := zapURLPattern.FindAllString(low, 64)
	for i := range targets {
		pat := targets[i]
		if pat == "" {
			continue
		}
		if matchOneURLPattern(pat, found, low) {
			return pat
		}
	}
	return ""
}

func matchOneURLPattern(pat string, foundURLs []string, rawLower string) bool {
	if strings.Contains(pat, "://") || strings.Contains(pat, "/") {
		return strings.Contains(rawLower, pat)
	}
	for i := range foundURLs {
		u, err := url.Parse(foundURLs[i])
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == pat || strings.HasSuffix(host, "."+pat) {
			return true
		}
	}
	return false
}

// ExtractAttachmentSHA256s parses an RFC 5322 message and returns unique lowercase
// SHA-256 hex digests for all attachment parts (used when launching ZAP from phishing reports).
func ExtractAttachmentSHA256s(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	ct := msg.Header.Get("Content-Type")
	mediaType, params, pErr := mime.ParseMediaType(ct)
	if pErr != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil
	}
	var out []string
	collectMultipartSHA256(msg.Body, boundary, &out, 0)
	return out
}

func collectMultipartSHA256(body io.Reader, boundary string, out *[]string, depth int) {
	if depth > 4 {
		return
	}
	mr := multipart.NewReader(body, boundary)
	for {
		part, err := mr.NextPart()
		if err != nil {
			return
		}
		handleMultipartSHA256Part(part, out, depth)
	}
}

func handleMultipartSHA256Part(part *multipart.Part, out *[]string, depth int) {
	defer func() {
		if cErr := part.Close(); cErr != nil {
			return
		}
	}()
	ct := part.Header.Get("Content-Type")
	mt, params, pErr := mime.ParseMediaType(ct)
	if pErr == nil && strings.HasPrefix(strings.ToLower(mt), "multipart/") && params["boundary"] != "" {
		collectMultipartSHA256(part, params["boundary"], out, depth+1)
		return
	}
	if part.FileName() == "" && !strings.HasPrefix(strings.ToLower(part.Header.Get("Content-Disposition")), "attachment") {
		return
	}
	data, rErr := io.ReadAll(io.LimitReader(part, 32<<20))
	if rErr != nil || len(data) == 0 {
		return
	}
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	if !slices.Contains(*out, hexSum) {
		*out = append(*out, hexSum)
	}
}
