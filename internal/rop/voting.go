package rop

import (
	"slices"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/voting"
)

type votingSubmitMeta struct {
	options    []voting.Option
	response   string
	internetID string
	subject    string
	recipients []string
}

func (s *Session) splitSubmitRecipients(st *objectstore.Store, msg *oxcmail.Message, bags []mapi.PropertyValues) (plainTo, richTo []string, wire []mapi.PropertyValues, meta votingSubmitMeta) {
	plainTo, richTo, wire = splitRecipients(bags)
	opt := st.ExportOptions()
	if !oxcmail.HasRichMAPIProps(msg, opt) {
		return plainTo, richTo, wire, meta
	}
	pol := voting.EffectiveSettings(s.accounts)
	all := make([]string, 0, len(plainTo)+len(richTo))
	all = append(all, plainTo...)
	all = append(all, richTo...)
	plainTo, richTo = mergeRichSplit(s.accounts, all, richTo, pol.AllowExternalTNEF)
	meta = readVotingSubmitMeta(st, msg, all)
	return plainTo, richTo, wire, meta
}

func mergeRichSplit(accounts any, all, alreadyRich []string, allowExternalTNEF bool) (plainTo, richTo []string) {
	richSet := map[string]bool{}
	for i := range alreadyRich {
		richSet[strings.ToLower(strings.TrimSpace(alreadyRich[i]))] = true
	}
	markRichRecipients(accounts, all, richSet, allowExternalTNEF)
	return partitionByRichSet(all, richSet)
}

func markRichRecipients(accounts any, all []string, richSet map[string]bool, allowExternalTNEF bool) {
	if allowExternalTNEF {
		for i := range all {
			richSet[strings.ToLower(strings.TrimSpace(all[i]))] = true
		}
		return
	}
	acc, ok := accounts.(interface{ Resolve(string) (string, bool) })
	if !ok || acc == nil {
		return
	}
	_, resolved := mta.SplitLocalExternal(acc, all, false)
	for i := range resolved {
		richSet[strings.ToLower(strings.TrimSpace(resolved[i]))] = true
	}
}

func partitionByRichSet(all []string, richSet map[string]bool) (plainTo, richTo []string) {
	for i := range all {
		key := strings.ToLower(strings.TrimSpace(all[i]))
		if richSet[key] {
			richTo = append(richTo, all[i])
			continue
		}
		plainTo = append(plainTo, all[i])
	}
	return plainTo, richTo
}

func readVotingSubmitMeta(st *objectstore.Store, msg *oxcmail.Message, all []string) votingSubmitMeta {
	meta := votingSubmitMeta{
		internetID: strings.TrimSpace(votingStrProp(msg.Props, mapi.PrInternetMessageID)),
		subject:    votingStrProp(msg.Props, mapi.PrSubject),
		recipients: all,
	}
	streamTag, respTag, _, _, err := voting.ResolveVerbTags(st, false)
	if err != nil {
		return meta
	}
	if streamTag != 0 {
		if v, ok := msg.Props.Get(streamTag); ok {
			if blob, isBytes := v.([]byte); isBytes {
				if opts, dErr := voting.DecodeVerbStream(blob); dErr == nil {
					meta.options = opts
				}
			}
		}
	}
	if respTag != 0 {
		if v, ok := msg.Props.GetAnyCharset(respTag); ok {
			if s, isStr := v.(string); isStr {
				meta.response = strings.TrimSpace(s)
			}
		}
	}
	return meta
}

func decoratePlainVotingHeaders(raw []byte, meta votingSubmitMeta) []byte {
	out := raw
	if len(meta.options) > 0 {
		out = voting.AddVotingHeaders(out, meta.options)
	}
	if meta.response != "" {
		out = voting.AddResponseHeader(out, meta.response)
	}
	return out
}

func (s *Session) persistSentVotingMeta(st *objectstore.Store, meta votingSubmitMeta, recipients []mapi.PropertyValues) {
	if len(meta.options) == 0 && meta.response == "" {
		return
	}
	sentID := findSentMessageByInternetID(st, meta.internetID)
	if sentID <= 0 {
		return
	}
	if len(meta.options) > 0 {
		if err := voting.WriteVerbStreamProps(st, sentID, meta.options); err != nil {
			s.logSubmitFollowUp(st, "submit.voting.stream.fail", sentID, err)
		}
		if len(recipients) > 0 {
			if err := st.ReplaceRecipients(sentID, recipients); err != nil {
				s.logSubmitFollowUp(st, "submit.voting.recips.fail", sentID, err)
			}
		}
		convHex := voting.MessageConvIDHex(st, sentID)
		voting.TrackSentMessage(s.accounts, s.effectiveCaller(st), meta.internetID, convHex, meta.subject, meta.options, meta.recipients, sentID)
	}
	if meta.response != "" {
		if err := voting.WriteVerbResponseProps(st, sentID, meta.response); err != nil {
			s.logSubmitFollowUp(st, "submit.voting.response.fail", sentID, err)
		}
	}
}

func findSentMessageByInternetID(st *objectstore.Store, internetID string) int64 {
	want := strings.TrimSpace(internetID)
	if want == "" {
		return 0
	}
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDSentItems))
	if err != nil {
		return 0
	}
	for _, msg := range slices.Backward(msgs) {
		pv, err := st.GetMessageProperties(msg.ID, mapi.PrInternetMessageID)
		if err != nil {
			continue
		}
		if strings.TrimSpace(votingStrProp(pv, mapi.PrInternetMessageID)) == want {
			return msg.ID
		}
	}
	return 0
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
