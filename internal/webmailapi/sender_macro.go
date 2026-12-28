package webmailapi

import (
	"fmt"
	"net/http"
	"net/mail"
	"sort"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/unsubscribe"
)

const (
	maxSenderMacroMessages = 500
	maxSenderEmailLen      = 254

	macroArchiveAll              = "archive_all"
	macroArchiveBlock            = "archive_block"
	macroArchiveUnsubscribe      = "archive_unsubscribe"
	macroArchiveBlockUnsubscribe = "archive_block_unsubscribe"
	macroDeleteBlock             = "delete_block"
)

type senderMacroRequest struct {
	SenderEmail string `json:"senderEmail"`
	MessageID   string `json:"messageId,omitempty"`
	Action      string `json:"action"`
	DryRun      bool   `json:"dryRun,omitempty"`
}

type senderMacroResponse struct {
	OK                bool     `json:"ok"`
	DryRun            bool     `json:"dryRun"`
	Action            string   `json:"action"`
	SenderEmail       string   `json:"senderEmail"`
	MatchedCount      int      `json:"matchedCount"`
	Capped            bool     `json:"capped,omitempty"`
	ArchivedCount     int      `json:"archivedCount,omitempty"`
	DeletedCount      int      `json:"deletedCount,omitempty"`
	SenderBlocked     bool     `json:"senderBlocked,omitempty"`
	BlockSupported    bool     `json:"blockSupported,omitempty"`
	HasUnsubscribe    bool     `json:"hasUnsubscribe"`
	UnsubscribeStatus string   `json:"unsubscribeStatus,omitempty"`
	UnsubscribeMethod string   `json:"unsubscribeMethod,omitempty"`
	UnsubscribeWebURL string   `json:"unsubscribeWebUrl,omitempty"`
	AffectedFolders   []string `json:"affectedFolders"`
}

type senderMacroMatch struct {
	folderID   int64
	folderName string
	uid        uint32
	msg        objectstore.MessageInfo
}

type senderMacroScan struct {
	matches []senderMacroMatch
	folders []string
	capped  bool
}

type macroUnsubTarget struct {
	grp    *subscriptionGroup
	method string
}

func validSenderMacroAction(action string) bool {
	switch action {
	case macroArchiveAll, macroArchiveBlock, macroArchiveUnsubscribe, macroArchiveBlockUnsubscribe, macroDeleteBlock:
		return true
	default:
		return false
	}
}

func macroWantsBlock(action string) bool {
	return action == macroArchiveBlock || action == macroArchiveBlockUnsubscribe || action == macroDeleteBlock
}

func macroWantsUnsubscribe(action string) bool {
	return action == macroArchiveUnsubscribe || action == macroArchiveBlockUnsubscribe
}

func macroTargetFolder(action string) int64 {
	if action == macroDeleteBlock {
		return int64(mapi.PrivateFIDDeletedItems)
	}
	return int64(mapi.PrivateFIDArchive)
}

func (s *Server) handleSenderMacro(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	req, sender, err := parseSenderMacroRequest(r, st)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scan, scanErr := collectSenderMacroMatches(st, sender, maxSenderMacroMessages)
	if scanErr != nil {
		logError("sender-macro-scan", scanErr, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not scan messages"})
		return
	}
	policy := s.effectiveUnsubscribeSettings()
	unsub := s.inspectMacroUnsubscribe(st, policy, sender, req.MessageID, scan.matches)
	resp := newSenderMacroResponse(req, sender, scan, unsub)
	if req.DryRun {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	s.executeSenderMacro(r, c, st, policy, unsub, scan.matches, &resp)
	writeJSON(w, http.StatusOK, resp)
}

func parseSenderMacroRequest(r *http.Request, st *objectstore.Store) (senderMacroRequest, string, error) {
	var req senderMacroRequest
	if err := decodeJSON(r, &req); err != nil {
		return req, "", fmt.Errorf("bad request")
	}
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if !validSenderMacroAction(req.Action) {
		return req, "", fmt.Errorf("unsupported sender macro action")
	}
	sender, err := resolveMacroSender(st, req.SenderEmail, req.MessageID)
	if err != nil {
		return req, "", err
	}
	return req, sender, nil
}

func resolveMacroSender(st *objectstore.Store, rawSender, msgID string) (string, error) {
	trimmed := strings.TrimSpace(rawSender)
	if trimmed != "" {
		return normalizeMacroSenderEmail(trimmed)
	}
	if strings.TrimSpace(msgID) == "" {
		return "", fmt.Errorf("senderEmail is required")
	}
	folder, uid, ok := parseMessageID(msgID)
	if !ok {
		return "", fmt.Errorf("invalid messageId")
	}
	fid, found := resolveFolder(st, folder)
	if !found {
		return "", fmt.Errorf("message folder not found")
	}
	raw, err := st.ReadMessageRawReadOnly(fid, uid)
	if err != nil {
		return "", fmt.Errorf("message not found")
	}
	return normalizeMacroSenderEmail(extractSenderEmail(raw))
}

func normalizeMacroSenderEmail(raw string) (string, error) {
	if raw == "" || len(raw) > maxSenderEmailLen {
		return "", fmt.Errorf("invalid sender email")
	}
	if strings.ContainsAny(raw, "\r\n\x00*") {
		return "", fmt.Errorf("invalid sender email")
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil {
		return "", fmt.Errorf("invalid sender email")
	}
	addr := strings.ToLower(strings.TrimSpace(parsed.Address))
	if !strings.Contains(addr, "@") || directory.ValidateAccessPattern(addr) != nil {
		return "", fmt.Errorf("invalid sender email")
	}
	return addr, nil
}

func senderMacroFolders(st *objectstore.Store) ([]objectstore.FolderInfo, error) {
	inbox := int64(mapi.PrivateFIDInbox)
	out := []objectstore.FolderInfo{{ID: inbox, DisplayName: "Inbox"}}
	seen := map[int64]bool{inbox: true}
	folders, err := st.ListFolders()
	if err != nil {
		return nil, err
	}
	for i := range folders {
		f := folders[i]
		if seen[f.ID] || isExcludedMacroFolder(f.ID) {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out, nil
}

func isExcludedMacroFolder(fid int64) bool {
	switch fid {
	case int64(mapi.PrivateFIDSentItems),
		int64(mapi.PrivateFIDDraft),
		int64(mapi.PrivateFIDDeletedItems),
		int64(mapi.PrivateFIDJunk),
		int64(mapi.PrivateFIDArchive),
		int64(mapi.PrivateFIDSnoozed):
		return true
	default:
		return false
	}
}

func collectSenderMacroMatches(st *objectstore.Store, targetSender string, limit int) (senderMacroScan, error) {
	folders, err := senderMacroFolders(st)
	if err != nil {
		return senderMacroScan{}, err
	}
	folderSet := make(map[string]struct{})
	matches := make([]senderMacroMatch, 0)
	capped := false
	for i := range folders {
		f := folders[i]
		msgs, listErr := st.ListMessages(f.ID)
		if listErr != nil {
			return senderMacroScan{}, listErr
		}
		sort.Slice(msgs, func(a, b int) bool { return msgs[a].InternalDate.After(msgs[b].InternalDate) })
		matchedHere, hitCap := appendFolderMatches(st, f, msgs, targetSender, limit, &matches)
		if matchedHere {
			folderSet[f.DisplayName] = struct{}{}
		}
		if hitCap {
			capped = true
			break
		}
	}
	return senderMacroScan{matches: matches, folders: sortedKeys(folderSet), capped: capped}, nil
}

func appendFolderMatches(
	st *objectstore.Store,
	f objectstore.FolderInfo,
	msgs []objectstore.MessageInfo,
	targetSender string,
	limit int,
	matches *[]senderMacroMatch,
) (bool, bool) {
	matchedHere := false
	for i := range msgs {
		m := msgs[i]
		if extractMacroSender(st, f.ID, m) != targetSender {
			continue
		}
		if len(*matches) >= limit {
			return matchedHere, true
		}
		matchedHere = true
		*matches = append(*matches, senderMacroMatch{folderID: f.ID, folderName: f.DisplayName, uid: m.UID, msg: m})
	}
	return matchedHere, false
}

func extractMacroSender(st *objectstore.Store, fid int64, m objectstore.MessageInfo) string {
	if addr := senderAddrFromLine(m.Sender); addr != "" {
		return addr
	}
	raw, err := st.ReadMessageRawReadOnly(fid, m.UID)
	if err != nil {
		return ""
	}
	return extractSenderEmail(raw)
}

func senderAddrFromLine(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	if strings.Contains(trimmed, "@") && !strings.ContainsAny(trimmed, " \t<>") {
		return strings.ToLower(trimmed)
	}
	return ""
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Server) inspectMacroUnsubscribe(
	st *objectstore.Store,
	policy directory.UnsubscribeSettings,
	sender string,
	msgID string,
	matches []senderMacroMatch,
) *macroUnsubTarget {
	if target := s.unsubTargetFromMsgID(st, policy, sender, msgID); target != nil {
		return target
	}
	for i := range matches {
		m := matches[i]
		if target := s.unsubTargetFromMessage(st, policy, sender, m.folderID, m.uid, m.msg); target != nil {
			return target
		}
	}
	return nil
}

func (s *Server) unsubTargetFromMsgID(st *objectstore.Store, policy directory.UnsubscribeSettings, sender, msgID string) *macroUnsubTarget {
	if strings.TrimSpace(msgID) == "" {
		return nil
	}
	folder, uid, ok := parseMessageID(msgID)
	if !ok {
		return nil
	}
	fid, found := resolveFolder(st, folder)
	if !found {
		return nil
	}
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		return nil
	}
	return s.unsubTargetFromMessage(st, policy, sender, fid, uid, m)
}

func (s *Server) unsubTargetFromMessage(
	st *objectstore.Store,
	policy directory.UnsubscribeSettings,
	sender string,
	fid int64,
	uid uint32,
	m objectstore.MessageInfo,
) *macroUnsubTarget {
	raw, err := st.ReadMessageRawReadOnly(fid, uid)
	if err != nil {
		return nil
	}
	parsed := unsubscribe.ParseHeaders(extractHeaderBlock(raw), s.hostname)
	if !parsed.HasListUnsubscribe {
		return nil
	}
	key := unsubscribe.SubscriptionKey(parsed.ListID, sender)
	subMsg := objectstore.SubscriptionMessage{
		MessageID: m.ID,
		FolderID:  fid,
		UID:       uid,
		Sender:    sender,
		Subject:   m.Subject,
		Received:  m.InternalDate,
		Read:      m.Flags&objectstore.FlagSeen != 0,
		Size:      m.Size,
	}
	grp := newSubscriptionGroup(key, sender, "", parsed, subMsg)
	method := parsed.EffectiveMethod(policy.AllowOneClickHTTP, policy.AllowMailto, policy.RequireDKIM)
	return &macroUnsubTarget{grp: grp, method: method}
}

func newSenderMacroResponse(req senderMacroRequest, sender string, scan senderMacroScan, unsub *macroUnsubTarget) senderMacroResponse {
	resp := senderMacroResponse{
		OK:              true,
		DryRun:          req.DryRun,
		Action:          req.Action,
		SenderEmail:     sender,
		MatchedCount:    len(scan.matches),
		Capped:          scan.capped,
		AffectedFolders: scan.folders,
	}
	if resp.AffectedFolders == nil {
		resp.AffectedFolders = []string{}
	}
	if unsub != nil {
		resp.HasUnsubscribe = true
		resp.UnsubscribeMethod = unsub.method
		resp.UnsubscribeWebURL = unsub.grp.parsed.WebURL
	}
	return resp
}

func (s *Server) executeSenderMacro(
	r *http.Request,
	c sessionClaims,
	st *objectstore.Store,
	policy directory.UnsubscribeSettings,
	unsub *macroUnsubTarget,
	matches []senderMacroMatch,
	resp *senderMacroResponse,
) {
	if macroWantsUnsubscribe(resp.Action) {
		s.executeMacroUnsubscribe(r, c, st, policy, unsub, resp)
	}
	dstFID := macroTargetFolder(resp.Action)
	moved := moveMacroMessages(st, matches, dstFID)
	if dstFID == int64(mapi.PrivateFIDDeletedItems) {
		resp.DeletedCount = moved
	} else {
		resp.ArchivedCount = moved
	}
	if macroWantsBlock(resp.Action) {
		_, supported := s.auth.(recipientRuleStore)
		resp.BlockSupported = supported
		resp.SenderBlocked = saveUserSenderRule(s.auth, c.Email, resp.SenderEmail, directory.SenderBlock)
	}
}

func (s *Server) executeMacroUnsubscribe(
	r *http.Request,
	c sessionClaims,
	st *objectstore.Store,
	policy directory.UnsubscribeSettings,
	unsub *macroUnsubTarget,
	resp *senderMacroResponse,
) {
	if !policy.Enabled {
		resp.UnsubscribeStatus = "disabled"
		return
	}
	if unsub == nil {
		resp.UnsubscribeStatus = "not_available"
		return
	}
	if unsub.method == "" {
		resp.UnsubscribeStatus = "unsupported"
		return
	}
	unsubResp, _, rec := s.dispatchUnsubscribeMethod(r, c, policy, unsub.grp, unsub.method)
	if err := st.UpsertSubscriptionAction(rec); err != nil {
		st.LogSwallowedError("sender-macro.unsub_upsert", err)
	}
	resp.UnsubscribeStatus = unsubResp.Status
	resp.UnsubscribeMethod = unsubResp.Method
	if unsubResp.WebURL != "" {
		resp.UnsubscribeWebURL = unsubResp.WebURL
	}
}

func moveMacroMessages(st *objectstore.Store, matches []senderMacroMatch, dstFID int64) int {
	moved := 0
	for i := range matches {
		m := matches[i]
		if m.folderID == dstFID {
			continue
		}
		if _, err := st.MoveMessage(m.folderID, m.uid, dstFID); err != nil {
			st.LogSwallowedError("sender-macro.move", err)
			continue
		}
		moved++
	}
	return moved
}
