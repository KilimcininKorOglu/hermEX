package voting

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
)

// VotingStore is the narrow directory interface required for tracking and
// aggregating voting buttons without pulling full Admin dependencies.
type VotingStore interface {
	GetVotingButtonSettings() (directory.VotingButtonSettings, bool, error)
	UpsertVotingMessage(m directory.VotingMessage) (directory.VotingMessage, error)
	GetVotingMessageByInternetID(organizer, internetMsgID string) (directory.VotingMessage, bool, error)
	GetVotingMessageByConversation(organizer, convID string) (directory.VotingMessage, bool, error)
	UpsertVotingResponse(r directory.VotingResponse) error
	ListVotingResponses(votingMessageID string) ([]directory.VotingResponse, error)
}

// EffectiveSettings returns the active policy or defaults if no row is stored.
func EffectiveSettings(accounts any) directory.VotingButtonSettings {
	vs, ok := accounts.(VotingStore)
	if !ok {
		return directory.DefaultVotingButtonSettings()
	}
	st, found, err := vs.GetVotingButtonSettings()
	if err != nil || !found {
		return directory.DefaultVotingButtonSettings()
	}
	return st
}

// ToDirOptions converts wire Option values to directory persistence entries.
func ToDirOptions(opts []Option) []directory.VotingOptionSpec {
	out := make([]directory.VotingOptionSpec, 0, len(opts))
	for i := range opts {
		beh := int32(SendBehaviorPrompt)
		if opts[i].SendBehavior == SendBehaviorAuto {
			beh = int32(SendBehaviorAuto)
		}
		out = append(out, directory.VotingOptionSpec{
			ID:           int32(opts[i].ID), // #nosec G115 -- option ID <= 64
			Label:        opts[i].Label,
			SendBehavior: beh,
		})
	}
	return out
}

// FromDirOptions converts stored directory options back to wire Option entries.
func FromDirOptions(specs []directory.VotingOptionSpec) []Option {
	out := make([]Option, 0, len(specs))
	for i := range specs {
		beh := SendBehaviorPrompt
		if specs[i].SendBehavior == int32(SendBehaviorAuto) {
			beh = SendBehaviorAuto
		}
		out = append(out, Option{
			ID:           uint32(specs[i].ID), // #nosec G115 -- option ID positive and <= 64
			Label:        specs[i].Label,
			SendBehavior: beh,
		})
	}
	return out
}

// MatchOption resolves a voter's selected label against the original options.
func MatchOption(opts []Option, label string) (Option, bool) {
	want := strings.ToLower(strings.TrimSpace(label))
	if want == "" {
		return Option{}, false
	}
	for i := range opts {
		if strings.ToLower(strings.TrimSpace(opts[i].Label)) == want {
			return opts[i], true
		}
	}
	return Option{}, false
}

// TrackSentMessage persists a newly sent voting message record in MariaDB when
// accounts implements VotingStore.
func TrackSentMessage(accounts any, organizer, internetMsgID, convID, subject string, opts []Option, recipients []string, sentMsgID int64) {
	vs, ok := accounts.(VotingStore)
	if !ok || len(opts) == 0 || strings.TrimSpace(internetMsgID) == "" {
		return
	}
	beh := int32(opts[0].SendBehavior) // #nosec G115 -- SendBehavior is 1 or 2
	_, err := vs.UpsertVotingMessage(directory.VotingMessage{
		InternetMessageID: internetMsgID,
		ConversationID:    convID,
		OrganizerEmail:    organizer,
		Subject:           subject,
		Options:           ToDirOptions(opts),
		SendBehavior:      beh,
		SentMessageID:     sentMsgID,
		Recipients:        recipients,
	})
	if err != nil {
		return
	}
}

// ProcessInboundResponse detects an inbound Exchange voting reply, verifies
// the chosen option against the organizer's original PidLidVerbStream message,
// records the vote in MariaDB, and updates Sent Items PidTagRecipientTrackStatus.
func ProcessInboundResponse(st *objectstore.Store, accounts any, sender, recipient string, raw []byte, msgID int64, received time.Time) (bool, error) {
	vs, ok := accounts.(VotingStore)
	if !ok || st == nil {
		return false, nil
	}
	pol := EffectiveSettings(accounts)
	if !pol.Enabled {
		return false, nil
	}
	data := ReadMessageVoting(st, msgID, raw)
	if data.Response == "" {
		return false, nil
	}
	refIDs, convID := extractReplyReferences(st, msgID, raw)
	tracked, found, err := resolveTrackedVoting(vs, st, recipient, refIDs, convID)
	if err != nil || !found {
		return false, err
	}
	chosen, valid := MatchOption(FromDirOptions(tracked.Options), data.Response)
	if !valid {
		return false, nil
	}
	comment := extractReplyComment(pol, raw)
	if err := vs.UpsertVotingResponse(directory.VotingResponse{
		VotingMessageID: tracked.ID,
		VoterEmail:      normalizeAddr(sender),
		OptionID:        int32(chosen.ID), // #nosec G115 -- chosen.ID <= 64
		OptionLabel:     chosen.Label,
		Comment:         comment,
		Source:          data.ResponseSource,
		RespondedAt:     received.UTC().Unix(),
	}); err != nil {
		return false, err
	}
	if _, err := UpdateSentRecipientTrackStatus(st, tracked.SentMessageID, sender, chosen.ID, received); err != nil {
		return true, err
	}
	return true, nil
}

func resolveTrackedVoting(vs VotingStore, st *objectstore.Store, organizer string, refIDs []string, convID string) (directory.VotingMessage, bool, error) {
	for i := range refIDs {
		m, found, err := vs.GetVotingMessageByInternetID(organizer, refIDs[i])
		if err != nil {
			return directory.VotingMessage{}, false, err
		}
		if found {
			return m, true, nil
		}
	}
	if convID != "" {
		m, found, err := vs.GetVotingMessageByConversation(organizer, convID)
		if err != nil {
			return directory.VotingMessage{}, false, err
		}
		if found {
			return m, true, nil
		}
	}
	return importFromSentItems(vs, st, organizer, refIDs, convID)
}

func importFromSentItems(vs VotingStore, st *objectstore.Store, organizer string, refIDs []string, convID string) (directory.VotingMessage, bool, error) {
	meta, ok := FindSentVotingMessage(st, refIDs, convID)
	if !ok {
		return directory.VotingMessage{}, false, nil
	}
	saved, err := vs.UpsertVotingMessage(directory.VotingMessage{
		InternetMessageID: meta.InternetMessageID,
		ConversationID:    meta.ConversationID,
		OrganizerEmail:    organizer,
		Subject:           meta.Subject,
		Options:           ToDirOptions(meta.Options),
		SendBehavior:      int32(meta.Options[0].SendBehavior), // #nosec G115 -- SendBehavior is 1 or 2
		SentMessageID:     meta.MessageID,
		Recipients:        meta.Recipients,
	})
	if err != nil {
		return directory.VotingMessage{}, false, err
	}
	return saved, true, nil
}

func extractReplyReferences(st *objectstore.Store, msgID int64, raw []byte) ([]string, string) {
	var refs []string
	if len(raw) > 0 {
		hdr := mime.ParseStructure(raw).Header()
		refs = append(refs, splitMsgIDs(hdr.Get("In-Reply-To"))...)
		refs = append(refs, splitMsgIDs(hdr.Get("References"))...)
	}
	pv, err := st.GetMessageProperties(msgID, mapi.PrInReplyToID, mapi.PrConversationId)
	if err == nil {
		if inReply := strings.TrimSpace(strProp(pv, mapi.PrInReplyToID)); inReply != "" && !slices.Contains(refs, inReply) {
			refs = append(refs, inReply)
		}
		return refs, convHexProp(pv)
	}
	return refs, ""
}

func splitMsgIDs(raw string) []string {
	fields := strings.Fields(raw)
	out := make([]string, 0, len(fields))
	for i := range fields {
		tok := strings.TrimSpace(fields[i])
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func extractReplyComment(pol directory.VotingButtonSettings, raw []byte) string {
	if !pol.AllowResponseComment || pol.MaxCommentLength <= 0 || len(raw) == 0 {
		return ""
	}
	root := mime.ParseStructure(raw)
	text := plainTextPart(root)
	text = strings.TrimSpace(stripQuotedReply(text))
	if text == "" {
		return ""
	}
	runes := []rune(text)
	if len(runes) > pol.MaxCommentLength {
		return string(runes[:pol.MaxCommentLength])
	}
	return text
}

func plainTextPart(part *mime.Part) string {
	if part == nil {
		return ""
	}
	if len(part.Children) == 0 && strings.EqualFold(part.Type, "text") && strings.EqualFold(part.Subtype, "plain") {
		b, err := part.DecodedContent()
		if err == nil {
			return string(b)
		}
	}
	for i := range part.Children {
		if s := plainTextPart(part.Children[i]); s != "" {
			return s
		}
	}
	return ""
}

func stripQuotedReply(body string) string {
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for i := range lines {
		trim := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trim, ">") {
			break
		}
		kept = append(kept, lines[i])
	}
	return strings.Join(kept, "\n")
}
