package webmailapi

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/unsubscribe"
)

type unsubscribeSettingsProvider interface {
	GetUnsubscribeSettings() (directory.UnsubscribeSettings, bool, error)
}

type mailUnsubscribeJSON struct {
	Key                string `json:"key"`
	ListID             string `json:"listId,omitempty"`
	ListName           string `json:"listName,omitempty"`
	SenderEmail        string `json:"senderEmail,omitempty"`
	Method             string `json:"method,omitempty"`
	OneClickAvailable  bool   `json:"oneClickAvailable"`
	DKIMVerified       bool   `json:"dkimVerified"`
	DKIMDomain         string `json:"dkimDomain,omitempty"`
	HasMailto          bool   `json:"hasMailto"`
	WebURL             string `json:"webUrl,omitempty"`
	Status             string `json:"status"`
	UnsubscribedAt     int64  `json:"unsubscribedAt,omitempty"`
	UnsubscribedMethod string `json:"unsubscribedMethod,omitempty"`
	LastError          string `json:"lastError,omitempty"`
}

type subscriptionItemJSON struct {
	Key                string   `json:"key"`
	ListID             string   `json:"listId,omitempty"`
	ListName           string   `json:"listName,omitempty"`
	SenderEmail        string   `json:"senderEmail"`
	SenderName         string   `json:"senderName,omitempty"`
	MessageCount       int      `json:"messageCount"`
	UnreadCount        int      `json:"unreadCount"`
	FirstSeen          string   `json:"firstSeen"`
	LastSeen           string   `json:"lastSeen"`
	FrequencyPerWeek   float64  `json:"frequencyPerWeek"`
	RecentSubjects     []string `json:"recentSubjects"`
	LatestMessageID    string   `json:"latestMessageId"`
	Method             string   `json:"method,omitempty"`
	OneClickAvailable  bool     `json:"oneClickAvailable"`
	DKIMVerified       bool     `json:"dkimVerified"`
	DKIMDomain         string   `json:"dkimDomain,omitempty"`
	HasMailto          bool     `json:"hasMailto"`
	WebURL             string   `json:"webUrl,omitempty"`
	Status             string   `json:"status"`
	UnsubscribedAt     int64    `json:"unsubscribedAt,omitempty"`
	UnsubscribedMethod string   `json:"unsubscribedMethod,omitempty"`
	LastError          string   `json:"lastError,omitempty"`
	Blocked            bool     `json:"blocked"`
}

type subscriptionGroup struct {
	item     subscriptionItemJSON
	first    time.Time
	last     time.Time
	parsed   unsubscribe.ParsedHeaders
	messages []objectstore.SubscriptionMessage
}

type unsubscribeRequest struct {
	Key             string `json:"key"`
	MessageID       string `json:"messageId"`
	ArchiveExisting bool   `json:"archiveExisting"`
	DeleteExisting  bool   `json:"deleteExisting"`
	BlockSender     bool   `json:"blockSender"`
	IncludeArchive  bool   `json:"includeArchive"`
	IncludeSpam     bool   `json:"includeSpam"`
}

type unsubscribeResponse struct {
	OK               bool   `json:"ok"`
	Key              string `json:"key"`
	Status           string `json:"status"`
	Method           string `json:"method"`
	WebURL           string `json:"webUrl,omitempty"`
	ArchivedCount    int    `json:"archivedCount"`
	DeletedCount     int    `json:"deletedCount"`
	SenderBlocked    bool   `json:"senderBlocked"`
	UnsubscribedAt   int64  `json:"unsubscribedAt,omitempty"`
	FallbackMailto   bool   `json:"fallbackMailto,omitempty"`
	FallbackWebURL   string `json:"fallbackWebUrl,omitempty"`
	ErrorDescription string `json:"error,omitempty"`
}

type subscriptionBulkRequest struct {
	Keys           []string `json:"keys"`
	Action         string   `json:"action"`
	IncludeArchive bool     `json:"includeArchive"`
	IncludeSpam    bool     `json:"includeSpam"`
}

func (s *Server) effectiveUnsubscribeSettings() directory.UnsubscribeSettings {
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		p, ok := providers[i].(unsubscribeSettingsProvider)
		if !ok || p == nil {
			continue
		}
		cfg, found, err := p.GetUnsubscribeSettings()
		if err != nil {
			logError("unsubscribe-settings-read", err, logging.Fields{})
			return directory.DefaultUnsubscribeSettings()
		}
		if found {
			return cfg
		}
		return directory.DefaultUnsubscribeSettings()
	}
	return directory.DefaultUnsubscribeSettings()
}

func (s *Server) applyUnsubscribeInfo(d *mailDetailJSON, mb *mailboxCtx, raw []byte) {
	if mb.shared {
		return
	}
	policy := s.effectiveUnsubscribeSettings()
	if !policy.Enabled {
		return
	}
	hdrBlock := extractHeaderBlock(raw)
	parsed := unsubscribe.ParseHeaders(hdrBlock, s.hostname)
	if !parsed.HasListUnsubscribe {
		return
	}
	key := unsubscribe.SubscriptionKey(parsed.ListID, d.From)
	method := parsed.EffectiveMethod(policy.AllowOneClickHTTP, policy.AllowMailto, policy.RequireDKIM)
	info := &mailUnsubscribeJSON{
		Key:               key,
		ListID:            parsed.ListID,
		ListName:          parsed.ListName,
		SenderEmail:       strings.ToLower(strings.TrimSpace(d.From)),
		Method:            method,
		OneClickAvailable: method == unsubscribe.MethodOneClick,
		DKIMVerified:      parsed.DKIMVerified,
		DKIMDomain:        parsed.DKIMDomain,
		HasMailto:         policy.AllowMailto && parsed.Mailto != nil,
		WebURL:            parsed.WebURL,
		Status:            "active",
	}
	if actions, err := mb.st.ListSubscriptionActions(); err == nil {
		if rec, ok := actions[key]; ok {
			info.Status = rec.Status
			info.UnsubscribedAt = rec.UnsubscribedAt
			info.UnsubscribedMethod = rec.Method
			info.LastError = rec.LastError
		}
	}
	d.Unsubscribe = info
}

func extractHeaderBlock(raw []byte) string {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[:idx])
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return string(raw[:idx])
	}
	return string(raw)
}

func (s *Server) handleListMailSubscriptions(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	policy := s.effectiveUnsubscribeSettings()
	q := r.URL.Query()
	groups, err := s.scanSubscriptionGroups(st, policy, q.Get("includeArchive") == "1", q.Get("includeSpam") == "1")
	if err != nil {
		logError("subscriptions-scan", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not scan subscriptions"})
		return
	}
	items := buildSubscriptionItems(groups, st, s.blockedSenderSet(c.Email), policy)
	filtered := filterSubscriptionItems(items, q.Get("q"), q.Get("status"))
	sortSubscriptionItems(filtered, q.Get("sort"))
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":     policy.Enabled,
		"requireDkim": policy.RequireDKIM,
		"items":       filtered,
		"summary":     summarizeSubscriptions(items),
	})
}

func (s *Server) scanSubscriptionGroups(st *objectstore.Store, policy directory.UnsubscribeSettings, includeArchive, includeSpam bool) (map[string]*subscriptionGroup, error) {
	fids, err := subscriptionFolderIDs(st, includeArchive, includeSpam)
	if err != nil {
		return nil, err
	}
	msgs, err := st.ScanSubscriptionHeaders(fids, policy.MaxScanMessages)
	if err != nil {
		return nil, err
	}
	return groupSubscriptionMessages(msgs, s.hostname), nil
}

func subscriptionFolderIDs(st *objectstore.Store, includeArchive, includeSpam bool) ([]int64, error) {
	fids := []int64{int64(mapi.PrivateFIDInbox)}
	custom, err := userFolders(st)
	if err != nil {
		return nil, err
	}
	for i := range custom {
		fids = append(fids, custom[i].ID)
	}
	if includeArchive {
		fids = append(fids, int64(mapi.PrivateFIDArchive))
	}
	if includeSpam {
		fids = append(fids, int64(mapi.PrivateFIDJunk))
	}
	return fids, nil
}

func groupSubscriptionMessages(msgs []objectstore.SubscriptionMessage, authServID string) map[string]*subscriptionGroup {
	groups := make(map[string]*subscriptionGroup)
	for i := range msgs {
		m := msgs[i]
		parsed := unsubscribe.ParseHeaders(m.RawHeaders, authServID)
		if !parsed.HasListUnsubscribe {
			continue
		}
		emailAddr, dispName := parseSenderParts(m.Sender)
		key := unsubscribe.SubscriptionKey(parsed.ListID, emailAddr)
		grp, exists := groups[key]
		if !exists {
			grp = newSubscriptionGroup(key, emailAddr, dispName, parsed, m)
			groups[key] = grp
		}
		mergeSubscriptionMessage(grp, dispName, parsed, m)
	}
	return groups
}

func newSubscriptionGroup(key, emailAddr, dispName string, parsed unsubscribe.ParsedHeaders, m objectstore.SubscriptionMessage) *subscriptionGroup {
	return &subscriptionGroup{
		item: subscriptionItemJSON{
			Key:             key,
			ListID:          parsed.ListID,
			ListName:        parsed.ListName,
			SenderEmail:     emailAddr,
			SenderName:      dispName,
			LatestMessageID: messageID(slugOf(m.FolderID), m.UID),
			RecentSubjects:  make([]string, 0, 3),
			Status:          "active",
		},
		first:  m.Received,
		last:   m.Received,
		parsed: parsed,
	}
}

func mergeSubscriptionMessage(grp *subscriptionGroup, dispName string, parsed unsubscribe.ParsedHeaders, m objectstore.SubscriptionMessage) {
	grp.messages = append(grp.messages, m)
	grp.item.MessageCount++
	if !m.Read {
		grp.item.UnreadCount++
	}
	fillSubscriptionLabels(&grp.item, dispName, parsed.ListName, m.Subject)
	updateSubscriptionTimes(grp, parsed, m)
}

func fillSubscriptionLabels(item *subscriptionItemJSON, dispName, listName, subject string) {
	if item.SenderName == "" && dispName != "" {
		item.SenderName = dispName
	}
	if item.ListName == "" && listName != "" {
		item.ListName = listName
	}
	if trimmed := strings.TrimSpace(subject); len(item.RecentSubjects) < 3 && trimmed != "" {
		item.RecentSubjects = append(item.RecentSubjects, trimmed)
	}
}

func updateSubscriptionTimes(grp *subscriptionGroup, parsed unsubscribe.ParsedHeaders, m objectstore.SubscriptionMessage) {
	if m.Received.IsZero() {
		return
	}
	if grp.first.IsZero() || m.Received.Before(grp.first) {
		grp.first = m.Received
	}
	if m.Received.After(grp.last) {
		grp.last = m.Received
		grp.parsed = parsed
		grp.item.LatestMessageID = messageID(slugOf(m.FolderID), m.UID)
	}
}

func parseSenderParts(raw string) (emailAddr, dispName string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	if addr, err := mail.ParseAddress(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(addr.Address)), strings.TrimSpace(addr.Name)
	}
	return strings.ToLower(trimmed), ""
}

func buildSubscriptionItems(groups map[string]*subscriptionGroup, st *objectstore.Store, blocked map[string]bool, policy directory.UnsubscribeSettings) []subscriptionItemJSON {
	actions, err := st.ListSubscriptionActions()
	if err != nil {
		st.LogSwallowedError("subscriptions.actions_list", err)
		actions = map[string]objectstore.SubscriptionActionRecord{}
	}
	out := make([]subscriptionItemJSON, 0, len(groups))
	for key, grp := range groups {
		item := grp.item
		applyGroupMetadata(&item, grp, policy)
		item.Blocked = isSenderBlocked(blocked, item.SenderEmail)
		if rec, ok := actions[key]; ok {
			item.Status = rec.Status
			item.UnsubscribedAt = rec.UnsubscribedAt
			item.UnsubscribedMethod = rec.Method
			item.LastError = rec.LastError
		}
		out = append(out, item)
	}
	return out
}

func applyGroupMetadata(item *subscriptionItemJSON, grp *subscriptionGroup, policy directory.UnsubscribeSettings) {
	if !grp.first.IsZero() {
		item.FirstSeen = grp.first.UTC().Format(time.RFC3339)
	}
	if !grp.last.IsZero() {
		item.LastSeen = grp.last.UTC().Format(time.RFC3339)
	}
	item.FrequencyPerWeek = calcWeeklyFrequency(item.MessageCount, grp.first, grp.last)
	method := grp.parsed.EffectiveMethod(policy.AllowOneClickHTTP, policy.AllowMailto, policy.RequireDKIM)
	item.Method = method
	item.OneClickAvailable = method == unsubscribe.MethodOneClick
	item.DKIMVerified = grp.parsed.DKIMVerified
	item.DKIMDomain = grp.parsed.DKIMDomain
	item.HasMailto = policy.AllowMailto && grp.parsed.Mailto != nil
	item.WebURL = grp.parsed.WebURL
}

func calcWeeklyFrequency(count int, first, last time.Time) float64 {
	if count < 2 || first.IsZero() || last.IsZero() {
		return 0
	}
	days := last.Sub(first).Hours() / 24.0
	if days < 7.0 {
		days = 7.0
	}
	rate := float64(count) / (days / 7.0)
	return math.Round(rate*10) / 10
}

func (s *Server) blockedSenderSet(user string) map[string]bool {
	out := make(map[string]bool)
	rs, ok := s.auth.(recipientRuleStore)
	if !ok {
		return out
	}
	rules, err := rs.ListRecipientRules(user)
	if err != nil {
		return out
	}
	for i := range rules {
		if rules[i].Action == directory.SenderBlock {
			out[strings.ToLower(strings.TrimSpace(rules[i].Pattern))] = true
		}
	}
	return out
}

func isSenderBlocked(blocked map[string]bool, emailAddr string) bool {
	low := strings.ToLower(strings.TrimSpace(emailAddr))
	if low == "" {
		return false
	}
	if blocked[low] {
		return true
	}
	dom := directory.AddressDomain(low)
	return dom != "" && blocked[dom]
}

func filterSubscriptionItems(items []subscriptionItemJSON, search, statusFilter string) []subscriptionItemJSON {
	needle := strings.ToLower(strings.TrimSpace(search))
	status := strings.ToLower(strings.TrimSpace(statusFilter))
	out := make([]subscriptionItemJSON, 0, len(items))
	for i := range items {
		it := items[i]
		if !matchesSubscriptionStatus(it, status) {
			continue
		}
		if needle != "" && !matchesSubscriptionSearch(it, needle) {
			continue
		}
		out = append(out, it)
	}
	return out
}

func matchesSubscriptionStatus(it subscriptionItemJSON, status string) bool {
	if status == "" || status == "all" {
		return true
	}
	if status == "blocked" {
		return it.Blocked
	}
	return strings.EqualFold(it.Status, status)
}

func matchesSubscriptionSearch(it subscriptionItemJSON, needle string) bool {
	fields := []string{it.SenderEmail, it.SenderName, it.ListID, it.ListName}
	for i := range fields {
		if strings.Contains(strings.ToLower(fields[i]), needle) {
			return true
		}
	}
	return false
}

func sortSubscriptionItems(items []subscriptionItemJSON, sortBy string) {
	mode := strings.ToLower(strings.TrimSpace(sortBy))
	sort.Slice(items, func(i, j int) bool {
		return compareSubscriptions(items[i], items[j], mode)
	})
}

func compareSubscriptions(a, b subscriptionItemJSON, mode string) bool {
	switch mode {
	case "frequency":
		if a.FrequencyPerWeek != b.FrequencyPerWeek {
			return a.FrequencyPerWeek > b.FrequencyPerWeek
		}
	case "recent":
		if a.LastSeen != b.LastSeen {
			return a.LastSeen > b.LastSeen
		}
	case "name":
		an := strings.ToLower(displaySubscriptionName(a))
		bn := strings.ToLower(displaySubscriptionName(b))
		if an != bn {
			return an < bn
		}
	}
	if a.MessageCount != b.MessageCount {
		return a.MessageCount > b.MessageCount
	}
	return a.LastSeen > b.LastSeen
}

func displaySubscriptionName(it subscriptionItemJSON) string {
	if it.ListName != "" {
		return it.ListName
	}
	if it.SenderName != "" {
		return it.SenderName
	}
	return it.SenderEmail
}

func summarizeSubscriptions(items []subscriptionItemJSON) map[string]int {
	var totalMsgs, oneClickReady, unsubscribed int
	for i := range items {
		totalMsgs += items[i].MessageCount
		if items[i].OneClickAvailable {
			oneClickReady++
		}
		if items[i].Status == "unsubscribed" {
			unsubscribed++
		}
	}
	return map[string]int{
		"totalSenders":  len(items),
		"totalMessages": totalMsgs,
		"oneClickReady": oneClickReady,
		"unsubscribed":  unsubscribed,
	}
}

func (s *Server) handleSubscriptionUnsubscribe(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	policy := s.effectiveUnsubscribeSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "unsubscribe feature is disabled by policy"})
		return
	}
	var req unsubscribeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	target, ok := s.resolveUnsubscribeTarget(w, st, policy, req)
	if !ok {
		return
	}
	resp, statusCode := s.executeUnsubscribeAction(r, c, st, policy, target, req)
	writeJSON(w, statusCode, resp)
}

func (s *Server) resolveUnsubscribeTarget(w http.ResponseWriter, st *objectstore.Store, policy directory.UnsubscribeSettings, req unsubscribeRequest) (*subscriptionGroup, bool) {
	key := strings.TrimSpace(req.Key)
	groups, err := s.scanSubscriptionGroups(st, policy, req.IncludeArchive, req.IncludeSpam)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect subscriptions"})
		return nil, false
	}
	if key != "" {
		if grp, ok := groups[key]; ok {
			return grp, true
		}
	}
	if req.MessageID != "" {
		return s.resolveUnsubscribeByMessageID(w, st, groups, req.MessageID)
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
	return nil, false
}

func (s *Server) resolveUnsubscribeByMessageID(w http.ResponseWriter, st *objectstore.Store, groups map[string]*subscriptionGroup, msgID string) (*subscriptionGroup, bool) {
	folder, uid, ok := parseMessageID(msgID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad message id"})
		return nil, false
	}
	fid, ok := resolveFolder(st, folder)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown folder"})
		return nil, false
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return nil, false
	}
	parsed := unsubscribe.ParseHeaders(extractHeaderBlock(raw), s.hostname)
	if !parsed.HasListUnsubscribe {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message has no List-Unsubscribe header"})
		return nil, false
	}
	sender := extractSenderEmail(raw)
	key := unsubscribe.SubscriptionKey(parsed.ListID, sender)
	if grp, exists := groups[key]; exists {
		grp.parsed = parsed
		return grp, true
	}
	m, mErr := st.MessageByUID(fid, uid)
	if mErr != nil {
		st.LogSwallowedError("subscriptions.msg_lookup", mErr)
	}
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
	grp.messages = append(grp.messages, subMsg)
	return grp, true
}

func (s *Server) executeUnsubscribeAction(r *http.Request, c sessionClaims, st *objectstore.Store, policy directory.UnsubscribeSettings, grp *subscriptionGroup, req unsubscribeRequest) (unsubscribeResponse, int) {
	method := grp.parsed.EffectiveMethod(policy.AllowOneClickHTTP, policy.AllowMailto, policy.RequireDKIM)
	if method == "" {
		return unsubscribeResponse{OK: false, Key: grp.item.Key, ErrorDescription: "no supported unsubscribe method available"}, http.StatusBadRequest
	}
	resp, code, rec := s.dispatchUnsubscribeMethod(r, c, policy, grp, method)
	if err := st.UpsertSubscriptionAction(rec); err != nil {
		st.LogSwallowedError("subscriptions.action_upsert", err)
	}
	if resp.OK || req.DeleteExisting || req.ArchiveExisting || req.BlockSender {
		s.applyPostUnsubscribeActions(c.Email, st, grp, req, &resp)
	}
	return resp, code
}

func (s *Server) dispatchUnsubscribeMethod(r *http.Request, c sessionClaims, policy directory.UnsubscribeSettings, grp *subscriptionGroup, method string) (unsubscribeResponse, int, objectstore.SubscriptionActionRecord) {
	now := time.Now().Unix()
	rec := objectstore.SubscriptionActionRecord{
		SubKey:      grp.item.Key,
		SenderEmail: grp.item.SenderEmail,
		ListID:      grp.item.ListID,
		Method:      method,
		UpdatedAt:   now,
	}
	switch method {
	case unsubscribe.MethodOneClick:
		return s.runOneClickUnsubscribe(r, c, policy, grp, rec, now)
	case unsubscribe.MethodMailto:
		return s.runMailtoUnsubscribe(c, grp, rec, now)
	default:
		rec.Status = "manual_required"
		rec.Target = grp.parsed.WebURL
		return unsubscribeResponse{OK: true, Key: grp.item.Key, Status: "manual_required", Method: method, WebURL: grp.parsed.WebURL}, http.StatusOK, rec
	}
}

func (s *Server) runOneClickUnsubscribe(r *http.Request, c sessionClaims, policy directory.UnsubscribeSettings, grp *subscriptionGroup, rec objectstore.SubscriptionActionRecord, now int64) (unsubscribeResponse, int, objectstore.SubscriptionActionRecord) {
	allowInternal := s.unsubAllowInternal || policy.AllowInternalHTTP
	client := s.unsubHTTP
	if client == nil {
		client = unsubscribe.NewClient(policy.HTTPTimeoutSec, allowInternal)
	}
	rec.Target = grp.parsed.HTTPSURL
	_, err := unsubscribe.OneClickPost(r.Context(), client, grp.parsed.HTTPSURL, allowInternal)
	if err != nil {
		logError("unsubscribe-one-click", err, logging.Fields{"user": c.Email, "key": grp.item.Key})
		rec.Status = "failed"
		rec.LastError = "remote unsubscribe request failed"
		return unsubscribeResponse{
			OK:               false,
			Key:              grp.item.Key,
			Status:           "failed",
			Method:           unsubscribe.MethodOneClick,
			FallbackMailto:   policy.AllowMailto && grp.parsed.Mailto != nil,
			FallbackWebURL:   grp.parsed.WebURL,
			ErrorDescription: "remote unsubscribe request failed",
		}, http.StatusBadGateway, rec
	}
	rec.Status = "unsubscribed"
	rec.UnsubscribedAt = now
	return unsubscribeResponse{OK: true, Key: grp.item.Key, Status: "unsubscribed", Method: unsubscribe.MethodOneClick, UnsubscribedAt: now}, http.StatusOK, rec
}

func (s *Server) runMailtoUnsubscribe(c sessionClaims, grp *subscriptionGroup, rec objectstore.SubscriptionActionRecord, now int64) (unsubscribeResponse, int, objectstore.SubscriptionActionRecord) {
	target := grp.parsed.Mailto
	subject := target.Subject
	if subject == "" {
		subject = "Unsubscribe"
	}
	body := target.Body
	if body == "" {
		body = "Please unsubscribe me from this mailing list."
	}
	raw, err := s.buildOutgoing(c.Email, c.Email, sendRequest{To: []string{target.To}, Subject: subject, Body: body})
	if err != nil {
		rec.Status = "failed"
		rec.LastError = "could not build unsubscribe email"
		return unsubscribeResponse{OK: false, Key: grp.item.Key, Status: "failed", Method: unsubscribe.MethodMailto, ErrorDescription: rec.LastError}, http.StatusInternalServerError, rec
	}
	rec.Target = target.To
	_, keepCopy, err := mta.SendAndRelayWithDLP(s.accounts, s.spool, c.Email, []string{target.To}, raw, time.Now(), mta.DLPSendOptions{})
	if err != nil {
		logError("unsubscribe-mailto", err, logging.Fields{"user": c.Email, "key": grp.item.Key})
		rec.Status = "failed"
		rec.LastError = "could not send unsubscribe email"
		return unsubscribeResponse{OK: false, Key: grp.item.Key, Status: "failed", Method: unsubscribe.MethodMailto, ErrorDescription: rec.LastError}, http.StatusBadGateway, rec
	}
	afterSend(c, raw, "", "mail", keepCopy)
	rec.Status = "unsubscribed"
	rec.UnsubscribedAt = now
	return unsubscribeResponse{OK: true, Key: grp.item.Key, Status: "unsubscribed", Method: unsubscribe.MethodMailto, UnsubscribedAt: now}, http.StatusOK, rec
}

func (s *Server) applyPostUnsubscribeActions(user string, st *objectstore.Store, grp *subscriptionGroup, req unsubscribeRequest, resp *unsubscribeResponse) {
	if req.DeleteExisting {
		resp.DeletedCount = moveSubscriptionMessages(st, grp.messages, int64(mapi.PrivateFIDDeletedItems))
	} else if req.ArchiveExisting {
		resp.ArchivedCount = moveSubscriptionMessages(st, grp.messages, int64(mapi.PrivateFIDArchive))
	}
	if req.BlockSender && grp.item.SenderEmail != "" {
		resp.SenderBlocked = saveUserSenderRule(s.auth, user, grp.item.SenderEmail, directory.SenderBlock)
	}
}

func moveSubscriptionMessages(st *objectstore.Store, msgs []objectstore.SubscriptionMessage, dstFID int64) int {
	moved := 0
	for i := range msgs {
		if msgs[i].FolderID == dstFID {
			continue
		}
		if _, err := st.MoveMessage(msgs[i].FolderID, msgs[i].UID, dstFID); err == nil {
			moved++
		}
	}
	return moved
}

func (s *Server) handleSubscriptionBulkAction(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	var req subscriptionBulkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Keys) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if !validBulkSubscriptionAction(action) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported bulk action"})
		return
	}
	policy := s.effectiveUnsubscribeSettings()
	groups, err := s.scanSubscriptionGroups(st, policy, req.IncludeArchive, req.IncludeSpam)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not scan subscriptions"})
		return
	}
	affectedMsgs, affectedSenders, blocked := s.applyBulkSubscriptionKeys(c.Email, st, groups, req.Keys, action)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"action":           action,
		"affectedMessages": affectedMsgs,
		"affectedSenders":  affectedSenders,
		"blockedSenders":   blocked,
	})
}

func validBulkSubscriptionAction(action string) bool {
	switch action {
	case "archive", "delete", "block", "mark_active":
		return true
	}
	return false
}

func (s *Server) applyBulkSubscriptionKeys(user string, st *objectstore.Store, groups map[string]*subscriptionGroup, keys []string, action string) (affectedMsgs, affectedSenders, blocked int) {
	for i := range keys {
		key := strings.TrimSpace(keys[i])
		if action == "mark_active" {
			if err := st.DeleteSubscriptionAction(key); err == nil {
				affectedSenders++
			}
			continue
		}
		grp, exists := groups[key]
		if !exists {
			continue
		}
		affectedSenders++
		switch action {
		case "archive":
			affectedMsgs += moveSubscriptionMessages(st, grp.messages, int64(mapi.PrivateFIDArchive))
		case "delete":
			affectedMsgs += moveSubscriptionMessages(st, grp.messages, int64(mapi.PrivateFIDDeletedItems))
		case "block":
			if saveUserSenderRule(s.auth, user, grp.item.SenderEmail, directory.SenderBlock) {
				blocked++
			}
		}
	}
	return affectedMsgs, affectedSenders, blocked
}
