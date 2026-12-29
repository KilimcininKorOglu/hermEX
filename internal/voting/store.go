package voting

import (
	"encoding/hex"
	"net/mail"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/objectstore"
)

// MessageData holds voting options and/or response extracted from a stored message.
type MessageData struct {
	Options        []Option
	Response       string
	ResponseSource string
	OptionsSource  string
}

// ResolveVerbTags resolves or allocates the four voting/TNEF named properties.
func ResolveVerbTags(st *objectstore.Store, create bool) (verbStream, verbResponse, autoProc, useTnef mapi.PropTag, err error) {
	ids, err := st.GetNamedPropIDs(create, []mapi.PropertyName{
		mapi.NameVerbStream, mapi.NameVerbResponse, mapi.NameAutoProcessState, mapi.NameUseTnef,
	})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	return tagOrZero(ids[0], mapi.PtBinary),
		tagOrZero(ids[1], mapi.PtUnicode),
		tagOrZero(ids[2], mapi.PtLong),
		tagOrZero(ids[3], mapi.PtBoolean), nil
}

func tagOrZero(id uint16, typ mapi.PropType) mapi.PropTag {
	if id == 0 {
		return 0
	}
	return mapi.MakeTag(id, typ)
}

// WriteVerbStreamProps persists PidLidVerbStream, PidLidAutoProcessState, and
// PidLidUseTnef onto a stored message (for example the Sent Items copy).
func WriteVerbStreamProps(st *objectstore.Store, messageID int64, opts []Option) error {
	blob, err := EncodeVerbStream(opts)
	if err != nil {
		return err
	}
	streamTag, _, autoTag, tnefTag, err := ResolveVerbTags(st, true)
	if err != nil {
		return err
	}
	var pv mapi.PropertyValues
	pv.Set(streamTag, blob)
	pv.Set(autoTag, AutoProcessReceive)
	pv.Set(tnefTag, true)
	return st.SetMessageProperties(messageID, pv)
}

// WriteVerbResponseProps persists PidLidVerbResponse and PidLidAutoProcessState
// onto a stored reply message.
func WriteVerbResponseProps(st *objectstore.Store, messageID int64, label string) error {
	_, respTag, autoTag, tnefTag, err := ResolveVerbTags(st, true)
	if err != nil {
		return err
	}
	var pv mapi.PropertyValues
	pv.Set(respTag, strings.TrimSpace(label))
	pv.Set(autoTag, AutoProcessReceive)
	pv.Set(tnefTag, true)
	return st.SetMessageProperties(messageID, pv)
}

// BuildStreamProps builds MAPI property values for an outgoing message with voting buttons.
func BuildStreamProps(st *objectstore.Store, opts []Option) (mapi.PropertyValues, error) {
	blob, err := EncodeVerbStream(opts)
	if err != nil {
		return nil, err
	}
	streamTag, _, autoTag, tnefTag, err := ResolveVerbTags(st, true)
	if err != nil {
		return nil, err
	}
	var pv mapi.PropertyValues
	pv.Set(streamTag, blob)
	pv.Set(autoTag, AutoProcessReceive)
	pv.Set(tnefTag, true)
	return pv, nil
}

// BuildResponseProps builds MAPI property values for an outgoing voting reply.
func BuildResponseProps(st *objectstore.Store, label string) (mapi.PropertyValues, error) {
	_, respTag, autoTag, tnefTag, err := ResolveVerbTags(st, true)
	if err != nil {
		return nil, err
	}
	var pv mapi.PropertyValues
	pv.Set(respTag, strings.TrimSpace(label))
	pv.Set(autoTag, AutoProcessReceive)
	pv.Set(tnefTag, true)
	return pv, nil
}

// ReadMessageVoting reads voting options and response from MAPI named properties,
// falling back to X-Hermex-Voting-* MIME headers when no named property exists.
func ReadMessageVoting(st *objectstore.Store, messageID int64, raw []byte) MessageData {
	var out MessageData
	readStoredVoting(st, messageID, &out)
	readHeaderVoting(raw, &out)
	return out
}

func readStoredVoting(st *objectstore.Store, messageID int64, out *MessageData) {
	if st == nil || messageID <= 0 {
		return
	}
	streamTag, respTag, _, _, err := ResolveVerbTags(st, false)
	if err != nil || (streamTag == 0 && respTag == 0) {
		return
	}
	tags := nonZeroTags(streamTag, respTag)
	pv, err := st.GetMessageProperties(messageID, tags...)
	if err != nil {
		return
	}
	applyStoredStream(pv, streamTag, out)
	applyStoredResponse(pv, respTag, out)
}

func applyStoredStream(pv mapi.PropertyValues, tag mapi.PropTag, out *MessageData) {
	if tag == 0 {
		return
	}
	v, ok := pv.Get(tag)
	if !ok {
		return
	}
	blob, isBytes := v.([]byte)
	if !isBytes || len(blob) == 0 {
		return
	}
	if opts, err := DecodeVerbStream(blob); err == nil && len(opts) > 0 {
		out.Options = opts
		out.OptionsSource = "mapi"
	}
}

func applyStoredResponse(pv mapi.PropertyValues, tag mapi.PropTag, out *MessageData) {
	if tag == 0 {
		return
	}
	v, ok := pv.GetAnyCharset(tag)
	if !ok {
		return
	}
	if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
		out.Response = strings.TrimSpace(s)
		out.ResponseSource = "mapi"
	}
}

func readHeaderVoting(raw []byte, out *MessageData) {
	if len(raw) == 0 {
		return
	}
	root := mime.ParseStructure(raw)
	hdr := root.Header()
	if len(out.Options) == 0 {
		beh := ParseBehavior(hdr.Get(HeaderBehavior))
		if opts := ParseOptionsHeader(hdr.Get(HeaderOptions), beh); len(opts) > 0 {
			out.Options = opts
			out.OptionsSource = "header"
		}
	}
	if out.Response == "" {
		if resp := ParseResponseHeader(hdr.Get(HeaderResponse)); resp != "" {
			out.Response = resp
			out.ResponseSource = "header"
		}
	}
}

func nonZeroTags(tags ...mapi.PropTag) []mapi.PropTag {
	out := make([]mapi.PropTag, 0, len(tags))
	for i := range tags {
		if tags[i] != 0 {
			out = append(out, tags[i])
		}
	}
	return out
}

// MessageMeta describes a Sent Items voting message located in objectstore.
type MessageMeta struct {
	MessageID         int64
	InternetMessageID string
	ConversationID    string
	Subject           string
	Options           []Option
	Recipients        []string
}

// FindSentVotingMessage searches Sent Items (newest first) for a voting message
// matching any candidate Internet Message-ID or the Conversation ID.
func FindSentVotingMessage(st *objectstore.Store, refIDs []string, convIDHex string) (MessageMeta, bool) {
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDSentItems))
	if err != nil {
		return MessageMeta{}, false
	}
	refSet := normalizeIDSet(refIDs)
	wantConv := strings.ToLower(strings.TrimSpace(convIDHex))
	for _, msg := range slices.Backward(msgs) {
		meta, ok := matchSentVoting(st, msg.ID, refSet, wantConv)
		if ok {
			return meta, true
		}
	}
	return MessageMeta{}, false
}

func matchSentVoting(st *objectstore.Store, msgID int64, refSet map[string]bool, wantConv string) (MessageMeta, bool) {
	pv, err := st.GetMessageProperties(msgID, mapi.PrInternetMessageID, mapi.PrConversationId, mapi.PrSubject)
	if err != nil {
		return MessageMeta{}, false
	}
	mid := strings.TrimSpace(strProp(pv, mapi.PrInternetMessageID))
	conv := convHexProp(pv)
	if !refSet[mid] && (wantConv == "" || conv != wantConv) {
		return MessageMeta{}, false
	}
	data := ReadMessageVoting(st, msgID, nil)
	if len(data.Options) == 0 {
		return MessageMeta{}, false
	}
	recips := sentRecipientEmails(st, msgID)
	return MessageMeta{
		MessageID:         msgID,
		InternetMessageID: mid,
		ConversationID:    conv,
		Subject:           strProp(pv, mapi.PrSubject),
		Options:           data.Options,
		Recipients:        recips,
	}, true
}

func sentRecipientEmails(st *objectstore.Store, msgID int64) []string {
	list, err := st.ListRecipients(msgID)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(list))
	for i := range list {
		if addr := normalizeAddr(list[i].SmtpAddress); addr != "" {
			out = append(out, addr)
		}
	}
	return out
}

// UpdateSentRecipientTrackStatus updates PidTagRecipientTrackStatus (option ID)
// and PidTagRecipientTrackStatusTime on the organizer's Sent Items recipient row.
func UpdateSentRecipientTrackStatus(st *objectstore.Store, sentMsgID int64, voterEmail string, optionID uint32, when time.Time) (bool, error) {
	if st == nil || sentMsgID <= 0 {
		return false, nil
	}
	want := normalizeAddr(voterEmail)
	list, err := st.ListRecipients(sentMsgID)
	if err != nil {
		return false, err
	}
	for i := range list {
		if normalizeAddr(list[i].SmtpAddress) != want {
			continue
		}
		var pv mapi.PropertyValues
		pv.Set(mapi.PrRecipientTrackStatus, int32(optionID)) // #nosec G115 -- optionID <= 64
		pv.Set(mapi.PrRecipientTrackStatusTime, mapi.UnixToNTTime(when))
		if err := st.SetRecipientProperties(list[i].ID, pv); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// MessageConvIDHex reads a stored message's PrConversationId as lowercase hex.
func MessageConvIDHex(st *objectstore.Store, messageID int64) string {
	pv, err := st.GetMessageProperties(messageID, mapi.PrConversationId)
	if err != nil {
		return ""
	}
	return convHexProp(pv)
}

func convHexProp(pv mapi.PropertyValues) string {
	v, ok := pv.Get(mapi.PrConversationId)
	if !ok {
		return ""
	}
	b, isBytes := v.([]byte)
	if !isBytes || len(b) == 0 {
		return ""
	}
	return hex.EncodeToString(b)
}

func strProp(pv mapi.PropertyValues, tag mapi.PropTag) string {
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

func normalizeIDSet(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for i := range ids {
		id := strings.TrimSpace(ids[i])
		if id != "" {
			out[id] = true
		}
	}
	return out
}

func normalizeAddr(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(trimmed); err == nil {
		return strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	return strings.ToLower(trimmed)
}
