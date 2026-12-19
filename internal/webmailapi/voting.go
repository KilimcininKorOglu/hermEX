package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/voting"
)

type votingPolicyJSON struct {
	Enabled              bool            `json:"enabled"`
	AllowCustomOptions   bool            `json:"allowCustomOptions"`
	AllowExternalTNEF    bool            `json:"allowExternalTNEF"`
	AllowResponseComment bool            `json:"allowResponseComment"`
	MaxOptions           int             `json:"maxOptions"`
	MaxOptionLength      int             `json:"maxOptionLength"`
	MaxCommentLength     int             `json:"maxCommentLength"`
	Presets              []voting.Preset `json:"presets"`
}

type votingOptionCountJSON struct {
	ID      uint32 `json:"id"`
	Label   string `json:"label"`
	Count   int    `json:"count"`
	Percent int    `json:"percent"`
}

type votingResponseItemJSON struct {
	VoterEmail  string `json:"voterEmail"`
	OptionID    uint32 `json:"optionId"`
	OptionLabel string `json:"optionLabel"`
	Comment     string `json:"comment,omitempty"`
	Source      string `json:"source,omitempty"`
	RespondedAt int64  `json:"respondedAt"`
}

type votingSummaryJSON struct {
	TotalRecipients int                      `json:"totalRecipients"`
	RespondedCount  int                      `json:"respondedCount"`
	PendingCount    int                      `json:"pendingCount"`
	Counts          []votingOptionCountJSON  `json:"counts"`
	Responses       []votingResponseItemJSON `json:"responses"`
	Pending         []string                 `json:"pending"`
}

type mailVotingJSON struct {
	Options          []voting.Option         `json:"options,omitempty"`
	SendBehavior     string                  `json:"sendBehavior,omitempty"`
	Response         string                  `json:"response,omitempty"`
	ResponseSource   string                  `json:"responseSource,omitempty"`
	MyVote           *votingResponseItemJSON `json:"myVote,omitempty"`
	CanVote          bool                    `json:"canVote,omitempty"`
	IsOrganizer      bool                    `json:"isOrganizer,omitempty"`
	AllowComment     bool                    `json:"allowComment,omitempty"`
	MaxCommentLength int                     `json:"maxCommentLength,omitempty"`
	Summary          *votingSummaryJSON      `json:"summary,omitempty"`
}

type mailVoteRequest struct {
	MessageID   string `json:"messageId"`
	OptionID    uint32 `json:"optionId"`
	OptionLabel string `json:"optionLabel"`
	Comment     string `json:"comment"`
}

func (s *Server) handleGetVotingPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	pol := voting.EffectiveSettings(s.accounts)
	writeJSON(w, http.StatusOK, votingPolicyJSON{
		Enabled:              pol.Enabled,
		AllowCustomOptions:   pol.AllowCustomOptions,
		AllowExternalTNEF:    pol.AllowExternalTNEF,
		AllowResponseComment: pol.AllowResponseComment,
		MaxOptions:           pol.MaxOptions,
		MaxOptionLength:      pol.MaxOptionLength,
		MaxCommentLength:     pol.MaxCommentLength,
		Presets:              voting.Presets(),
	})
}

func (s *Server) handleGetVotingSummary(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	folder, uid, ok := parseMessageID(r.URL.Query().Get("id"))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	fid, ok := resolveFolder(mb.st, folder)
	if !ok || !allowMailMessageRead(mb, fid, uid) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	raw, err := mb.st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	d := buildMailDetail(raw, slugOf(fid), uid)
	s.applyVotingInfo(&d, mb.st, fid, uid, raw, slugOf(fid), mb.user)
	if d.Voting == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not a voting message"})
		return
	}
	writeJSON(w, http.StatusOK, d.Voting)
}

func (s *Server) validateVotingSend(pol directory.VotingButtonSettings, req sendRequest) ([]voting.Option, string) {
	if !pol.Enabled {
		return nil, "voting buttons are disabled by administrator policy"
	}
	behavior := voting.ParseBehavior(req.VotingSendBehavior)
	opts, err := voting.NormalizeOptions(req.VotingOptions, behavior, pol.MaxOptions, pol.MaxOptionLength)
	if err != nil {
		return nil, err.Error()
	}
	if !pol.AllowCustomOptions && !matchesAnyPreset(opts) {
		return nil, "custom voting options are disabled by administrator policy"
	}
	return opts, ""
}

func matchesAnyPreset(opts []voting.Option) bool {
	presets := voting.Presets()
	for i := range presets {
		if len(presets[i].Options) != len(opts) {
			continue
		}
		match := true
		for j := range opts {
			if !strings.EqualFold(presets[i].Options[j], opts[j].Label) {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func (s *Server) sendVotingMail(w http.ResponseWriter, c sessionClaims, representing, sender string, recipients []string, req sendRequest) {
	pol := voting.EffectiveSettings(s.accounts)
	opts, msgErr := s.validateVotingSend(pol, req)
	if msgErr != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msgErr})
		return
	}
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(st)
	msg, plainRaw, richRaw, err := s.prepareVotingPair(st, representing, sender, req, opts)
	if err != nil {
		writeBuildError(w, err, "could not build the message")
		return
	}
	plainRaw, ok := s.signOutgoing(w, c, plainRaw, recipients, req)
	if !ok {
		return
	}
	if req.SignMessage || req.EncryptMessage {
		richRaw = plainRaw
	}
	if req.SendAt != "" {
		s.scheduleVotingOutbox(w, c, st, plainRaw, opts, req)
		return
	}
	plainTo, richTo := mta.SplitLocalExternal(s.accounts, recipients, pol.AllowExternalTNEF)
	dlpOpts := mta.DLPSendOptions{Override: req.DLPOverride, OverrideReason: req.DLPOverrideReason}
	keepOwn, err := mta.SendRenderingsWithDLP(s.accounts, s.spool, c.Email, plainTo, plainRaw, richTo, richRaw, time.Now(), dlpOpts)
	if err != nil {
		writeSendDeliveryError(w, "send-voting-mail", c.Email, err)
		return
	}
	s.recordSentVotingCopy(st, c, msg, plainRaw, opts, recipients, req.DraftID, keepOwn)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) prepareVotingPair(st *objectstore.Store, representing, sender string, req sendRequest, opts []voting.Option) (*oxcmail.Message, []byte, []byte, error) {
	msg, err := s.outgoingMessage(representing, sender, req)
	if err != nil {
		return nil, nil, nil, err
	}
	vp, err := voting.BuildStreamProps(st, opts)
	if err != nil {
		return nil, nil, nil, err
	}
	msg.Props = append(msg.Props, vp...)
	plainRaw, richRaw, err := exportVotingPair(st, msg, opts)
	return msg, plainRaw, richRaw, err
}

func exportVotingPair(st *objectstore.Store, msg *oxcmail.Message, opts []voting.Option) (plainRaw, richRaw []byte, err error) {
	opt := st.ExportOptions()
	plainRaw, err = oxcmail.Export(msg, opt)
	if err != nil {
		return nil, nil, err
	}
	plainRaw = voting.AddVotingHeaders(plainRaw, opts)
	richOpt := opt
	richOpt.TNEF = true
	richRaw, err = oxcmail.Export(msg, richOpt)
	if err != nil {
		return nil, nil, err
	}
	return plainRaw, richRaw, nil
}

func (s *Server) scheduleVotingOutbox(w http.ResponseWriter, c sessionClaims, st *objectstore.Store, raw []byte, opts []voting.Option, req sendRequest) {
	if rejectBlockedScheduledDLP(w, c.Email, collectRecipients(req.To, req.Cc, req.Bcc), raw) {
		return
	}
	if err := scheduleOutbox(st, raw, req.SendAt); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not schedule the message"})
		return
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDOutbox))
	if err == nil && len(msgs) > 0 {
		if wErr := voting.WriteVerbStreamProps(st, msgs[len(msgs)-1].ID, opts); wErr != nil {
			logError("schedule-voting-props", wErr, logging.Fields{"user": c.Email})
		}
	}
	removeSentDraft(st, req.DraftID, c.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scheduled": true})
}

func (s *Server) recordSentVotingCopy(st *objectstore.Store, c sessionClaims, msg *oxcmail.Message, raw []byte, opts []voting.Option, recipients []string, draftID string, keepOwn bool) {
	if keepOwn {
		info, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, time.Now(), objectstore.FlagSeen)
		if err != nil {
			logError("file-sent-voting-copy", err, logging.Fields{"user": c.Email})
		} else {
			persistSentVotingItem(s.accounts, st, c.Email, info.ID, msg, opts, recipients)
		}
	}
	removeSentDraft(st, draftID, c.Email)
}

func persistSentVotingItem(accounts any, st *objectstore.Store, organizer string, sentID int64, msg *oxcmail.Message, opts []voting.Option, recipients []string) {
	if err := voting.WriteVerbStreamProps(st, sentID, opts); err != nil {
		st.LogSwallowedError("webmail.voting.stream", err)
	}
	if len(msg.Recipients) > 0 {
		if err := st.ReplaceRecipients(sentID, msg.Recipients); err != nil {
			st.LogSwallowedError("webmail.voting.recips", err)
		}
	}
	mid := votingStrProp(msg.Props, mapi.PrInternetMessageID)
	subj := votingStrProp(msg.Props, mapi.PrSubject)
	convHex := voting.MessageConvIDHex(st, sentID)
	voting.TrackSentMessage(accounts, organizer, mid, convHex, subj, opts, recipients, sentID)
}

func (s *Server) handleMailVote(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req mailVoteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	pol := voting.EffectiveSettings(s.accounts)
	if !pol.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "voting buttons are disabled"})
		return
	}
	comment, errMsg := validateVoteComment(pol, req.Comment)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errMsg})
		return
	}
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	defer closeStore(st)
	s.executeMailVote(w, c, st, pol, req, comment)
}

func validateVoteComment(pol directory.VotingButtonSettings, raw string) (string, string) {
	comment := strings.TrimSpace(raw)
	if comment == "" {
		return "", ""
	}
	if !pol.AllowResponseComment {
		return "", "response comments are disabled by administrator policy"
	}
	if len([]rune(comment)) > pol.MaxCommentLength {
		return "", "response comment exceeds maximum length"
	}
	return comment, ""
}

func (s *Server) executeMailVote(w http.ResponseWriter, c sessionClaims, st *objectstore.Store, pol directory.VotingButtonSettings, req mailVoteRequest, comment string) {
	folder, uid, ok := parseMessageID(req.MessageID)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad message id"})
		return
	}
	fid, ok := resolveFolder(st, folder)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	msgInfo, err := st.MessageByUID(fid, uid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	data := voting.ReadMessageVoting(st, msgInfo.ID, raw)
	chosen, valid := pickVotingOption(data.Options, req.OptionID, req.OptionLabel)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid voting option"})
		return
	}
	replyTo, origMID, origSubj, refs := extractVoteReplyTarget(raw)
	if replyTo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message has no valid sender address"})
		return
	}
	plainRaw, richRaw, err := s.buildVotingReplyPair(st, c.Email, replyTo, origMID, origSubj, refs, chosen, comment)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not build vote reply"})
		return
	}
	plainTo, richTo := mta.SplitLocalExternal(s.accounts, []string{replyTo}, pol.AllowExternalTNEF)
	keepOwn, err := mta.SendRenderingsWithDLP(s.accounts, s.spool, c.Email, plainTo, plainRaw, richTo, richRaw, time.Now(), mta.DLPSendOptions{})
	if err != nil {
		writeSendDeliveryError(w, "mail-vote", c.Email, err)
		return
	}
	if keepOwn {
		saveVoterSentReply(st, c.Email, plainRaw, chosen.Label)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"optionId":    chosen.ID,
		"optionLabel": chosen.Label,
		"comment":     comment,
		"respondedAt": time.Now().UTC().Unix(),
	})
}

func pickVotingOption(opts []voting.Option, id uint32, label string) (voting.Option, bool) {
	if id > 0 {
		for i := range opts {
			if opts[i].ID == id {
				return opts[i], true
			}
		}
		return voting.Option{}, false
	}
	return voting.MatchOption(opts, label)
}

func extractVoteReplyTarget(raw []byte) (replyTo, origMID, origSubj, refs string) {
	hdr := mime.ParseStructure(raw).Header()
	origMID = strings.TrimSpace(hdr.Get("Message-Id"))
	origSubj = normalizeVoteSubject(hdr.Get("Subject"))
	if env, err := mime.ParseEnvelope(raw); err == nil {
		if env.Subject != "" {
			origSubj = normalizeVoteSubject(env.Subject)
		}
		if len(env.From) > 0 {
			replyTo = addrEmail(env.From[0])
		}
	}
	if rt := strings.TrimSpace(hdr.Get("Reply-To")); rt != "" {
		if parsed, err := mail.ParseAddress(rt); err == nil {
			replyTo = parsed.Address
		}
	}
	refs = strings.TrimSpace(strings.TrimSpace(hdr.Get("References")) + " " + origMID)
	return replyTo, origMID, origSubj, refs
}

func normalizeVoteSubject(subj string) string {
	s := strings.TrimSpace(subj)
	for _, pfx := range []string{"re:", "fw:", "fwd:"} {
		if len(s) > len(pfx) && strings.EqualFold(s[:len(pfx)], pfx) {
			s = strings.TrimSpace(s[len(pfx):])
		}
	}
	return s
}

func (s *Server) buildVotingReplyPair(st *objectstore.Store, voter, replyTo, origMID, origSubj, refs string, chosen voting.Option, comment string) (plainRaw, richRaw []byte, err error) {
	body := comment
	if body == "" {
		body = chosen.Label
	}
	msg, err := s.outgoingMessage(voter, voter, sendRequest{
		To:      []string{replyTo},
		Subject: chosen.Label + ": " + origSubj,
		Body:    body,
	})
	if err != nil {
		return nil, nil, err
	}
	if origMID != "" {
		msg.Props.Set(mapi.PrInReplyToID, origMID)
	}
	if refs != "" {
		msg.Props.Set(mapi.PrInternetReferences, refs)
	}
	msg.Props.Set(mapi.PrSubjectPrefix, chosen.Label+": ")
	rp, err := voting.BuildResponseProps(st, chosen.Label)
	if err != nil {
		return nil, nil, err
	}
	msg.Props = append(msg.Props, rp...)
	opt := st.ExportOptions()
	plainRaw, err = oxcmail.Export(msg, opt)
	if err != nil {
		return nil, nil, err
	}
	plainRaw = voting.AddResponseHeader(plainRaw, chosen.Label)
	richOpt := opt
	richOpt.TNEF = true
	richRaw, err = oxcmail.Export(msg, richOpt)
	if err != nil {
		return nil, nil, err
	}
	return plainRaw, richRaw, nil
}

func saveVoterSentReply(st *objectstore.Store, voter string, raw []byte, label string) {
	info, err := st.AppendMessage(int64(mapi.PrivateFIDSentItems), raw, time.Now(), objectstore.FlagSeen)
	if err != nil {
		logError("file-sent-vote-reply", err, logging.Fields{"user": voter})
		return
	}
	if err := voting.WriteVerbResponseProps(st, info.ID, label); err != nil {
		st.LogSwallowedError("webmail.vote.sent_prop", err)
	}
}

func (s *Server) applyVotingInfo(d *mailDetailJSON, st *objectstore.Store, fid int64, uid uint32, raw []byte, folder, callerEmail string) {
	m, err := st.MessageByUID(fid, uid)
	if err != nil {
		return
	}
	data := voting.ReadMessageVoting(st, m.ID, raw)
	if data.Response != "" && len(data.Options) == 0 {
		d.Voting = &mailVotingJSON{Response: data.Response, ResponseSource: data.ResponseSource}
		return
	}
	if len(data.Options) == 0 {
		return
	}
	pol := voting.EffectiveSettings(s.accounts)
	isOrg := folder == "sent" || strings.EqualFold(d.From, callerEmail)
	v := &mailVotingJSON{
		Options:          data.Options,
		SendBehavior:     voting.BehaviorString(data.Options[0].SendBehavior),
		IsOrganizer:      isOrg,
		CanVote:          !isOrg && pol.Enabled,
		AllowComment:     pol.AllowResponseComment,
		MaxCommentLength: pol.MaxCommentLength,
	}
	if isOrg {
		v.Summary = s.buildVotingSummary(st, m.ID, raw, callerEmail, data.Options)
	} else {
		v.MyVote = s.lookupMyVote(d.From, callerEmail, raw)
	}
	d.Voting = v
}

func (s *Server) lookupMyVote(organizer, voter string, raw []byte) *votingResponseItemJSON {
	vs, ok := s.accounts.(voting.VotingStore)
	if !ok {
		return nil
	}
	mid := strings.TrimSpace(mime.ParseStructure(raw).Header().Get("Message-Id"))
	if mid == "" {
		return nil
	}
	vm, found, err := vs.GetVotingMessageByInternetID(organizer, mid)
	if err != nil || !found {
		return nil
	}
	resps, err := vs.ListVotingResponses(vm.ID)
	if err != nil {
		return nil
	}
	for i := range resps {
		if strings.EqualFold(resps[i].VoterEmail, voter) {
			return &votingResponseItemJSON{
				VoterEmail:  resps[i].VoterEmail,
				OptionID:    uint32(resps[i].OptionID), // #nosec G115 -- option ID positive
				OptionLabel: resps[i].OptionLabel,
				Comment:     resps[i].Comment,
				Source:      resps[i].Source,
				RespondedAt: resps[i].RespondedAt,
			}
		}
	}
	return nil
}

func (s *Server) buildVotingSummary(st *objectstore.Store, msgID int64, raw []byte, organizer string, opts []voting.Option) *votingSummaryJSON {
	recips := sentRecipientList(st, msgID, raw)
	resps := s.loadAggregatedResponses(st, msgID, raw, organizer, opts)
	counts := make([]votingOptionCountJSON, len(opts))
	byOpt := map[uint32]int{}
	for i := range opts {
		counts[i] = votingOptionCountJSON{ID: opts[i].ID, Label: opts[i].Label}
		byOpt[opts[i].ID] = i
	}
	responded := map[string]bool{}
	items := make([]votingResponseItemJSON, 0, len(resps))
	for i := range resps {
		r := resps[i]
		responded[strings.ToLower(r.VoterEmail)] = true
		if idx, ok := byOpt[uint32(r.OptionID)]; ok { // #nosec G115 -- option ID positive
			counts[idx].Count++
		}
		items = append(items, votingResponseItemJSON{
			VoterEmail: r.VoterEmail, OptionID: uint32(r.OptionID), OptionLabel: r.OptionLabel, // #nosec G115 -- option ID positive
			Comment: r.Comment, Source: r.Source, RespondedAt: r.RespondedAt,
		})
	}
	totalResp := len(items)
	for i := range counts {
		if totalResp > 0 {
			counts[i].Percent = (counts[i].Count * 100) / totalResp
		}
	}
	pending := collectPendingVoters(recips, responded)
	return &votingSummaryJSON{
		TotalRecipients: len(recips),
		RespondedCount:  totalResp,
		PendingCount:    len(pending),
		Counts:          counts,
		Responses:       items,
		Pending:         pending,
	}
}

func (s *Server) loadAggregatedResponses(st *objectstore.Store, msgID int64, raw []byte, organizer string, opts []voting.Option) []directory.VotingResponse {
	vs, ok := s.accounts.(voting.VotingStore)
	if ok {
		mid := strings.TrimSpace(mime.ParseStructure(raw).Header().Get("Message-Id"))
		if mid != "" {
			if vm, found, err := vs.GetVotingMessageByInternetID(organizer, mid); err == nil && found {
				if resps, rErr := vs.ListVotingResponses(vm.ID); rErr == nil {
					return resps
				}
			}
		}
	}
	return readResponsesFromRecipientTable(st, msgID, opts)
}

func readResponsesFromRecipientTable(st *objectstore.Store, msgID int64, opts []voting.Option) []directory.VotingResponse {
	list, err := st.ListRecipients(msgID)
	if err != nil {
		return nil
	}
	byID := map[int32]voting.Option{}
	for i := range opts {
		byID[int32(opts[i].ID)] = opts[i] // #nosec G115 -- option ID <= 64
	}
	var out []directory.VotingResponse
	for i := range list {
		if resp, ok := recipientVoteRow(st, list[i], byID); ok {
			out = append(out, resp)
		}
	}
	return out
}

func recipientVoteRow(st *objectstore.Store, recip objectstore.Recipient, byID map[int32]voting.Option) (directory.VotingResponse, bool) {
	pv, err := st.GetRecipientProperties(recip.ID, mapi.PrRecipientTrackStatus, mapi.PrRecipientTrackStatusTime)
	if err != nil {
		return directory.VotingResponse{}, false
	}
	tv, ok := pv.Get(mapi.PrRecipientTrackStatus)
	if !ok {
		return directory.VotingResponse{}, false
	}
	code, isInt := tv.(int32)
	if !isInt || code <= 0 {
		return directory.VotingResponse{}, false
	}
	opt, known := byID[code]
	if !known {
		return directory.VotingResponse{}, false
	}
	var ts int64
	if wt, hasTime := pv.Get(mapi.PrRecipientTrackStatusTime); hasTime {
		if nt, isNT := wt.(uint64); isNT {
			ts = mapi.NTTimeToUnix(nt).UTC().Unix()
		}
	}
	return directory.VotingResponse{
		VoterEmail: recip.SmtpAddress, OptionID: code, OptionLabel: opt.Label, Source: "mapi", RespondedAt: ts,
	}, true
}

func sentRecipientList(st *objectstore.Store, msgID int64, raw []byte) []string {
	seen := map[string]bool{}
	var out []string
	add := func(addr string) {
		low := strings.ToLower(strings.TrimSpace(addr))
		if low != "" && !seen[low] {
			seen[low] = true
			out = append(out, low)
		}
	}
	if list, err := st.ListRecipients(msgID); err == nil {
		for i := range list {
			add(list[i].SmtpAddress)
		}
	}
	if env, err := mime.ParseEnvelope(raw); err == nil {
		for _, a := range addrEmails(env.To) {
			add(a)
		}
		for _, a := range addrEmails(env.Cc) {
			add(a)
		}
	}
	return out
}

func collectPendingVoters(recips []string, responded map[string]bool) []string {
	out := make([]string, 0)
	for i := range recips {
		if !responded[strings.ToLower(recips[i])] {
			out = append(out, recips[i])
		}
	}
	return out
}

func votingStrProp(pv mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := pv.GetAnyCharset(tag)
	if !ok {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		return ""
	}
	return s
}
