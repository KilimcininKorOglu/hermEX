package ews

import (
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/voting"
)

type votingMeta struct {
	options    []voting.Option
	response   string
	internetID string
	subject    string
	recipients []string
}

func (s *Server) splitVotingRecipients(st *objectstore.Store, msg *oxcmail.Message, plainTo, richTo []string) (outPlain, outRich []string, meta votingMeta) {
	opt := st.ExportOptions()
	if !oxcmail.HasRichMAPIProps(msg, opt) {
		return plainTo, richTo, meta
	}
	pol := voting.EffectiveSettings(s.accounts)
	all := make([]string, 0, len(plainTo)+len(richTo))
	all = append(all, plainTo...)
	all = append(all, richTo...)
	richSet := map[string]bool{}
	for i := range richTo {
		richSet[strings.ToLower(strings.TrimSpace(richTo[i]))] = true
	}
	p, r := mta.SplitLocalExternal(s.accounts, all, pol.AllowExternalTNEF)
	for i := range r {
		richSet[strings.ToLower(strings.TrimSpace(r[i]))] = true
	}
	for i := range p {
		if !richSet[strings.ToLower(strings.TrimSpace(p[i]))] {
			outPlain = append(outPlain, p[i])
		}
	}
	for i := range all {
		if richSet[strings.ToLower(strings.TrimSpace(all[i]))] {
			outRich = append(outRich, all[i])
		}
	}
	meta = readVotingMeta(st, msg.Props, all)
	return outPlain, outRich, meta
}

func readVotingMeta(st *objectstore.Store, props mapi.PropertyValues, all []string) votingMeta {
	meta := votingMeta{
		internetID: strings.TrimSpace(ewsStrProp(props, mapi.PrInternetMessageID)),
		subject:    ewsStrProp(props, mapi.PrSubject),
		recipients: all,
	}
	streamTag, respTag, _, _, err := voting.ResolveVerbTags(st, false)
	if err != nil {
		return meta
	}
	if streamTag != 0 {
		if v, ok := props.Get(streamTag); ok {
			if blob, isBytes := v.([]byte); isBytes {
				if opts, dErr := voting.DecodeVerbStream(blob); dErr == nil {
					meta.options = opts
				}
			}
		}
	}
	if respTag != 0 {
		if v, ok := props.GetAnyCharset(respTag); ok {
			if str, isStr := v.(string); isStr {
				meta.response = strings.TrimSpace(str)
			}
		}
	}
	return meta
}

func decorateVotingPlain(raw []byte, meta votingMeta) []byte {
	out := raw
	if len(meta.options) > 0 {
		out = voting.AddVotingHeaders(out, meta.options)
	}
	if meta.response != "" {
		out = voting.AddResponseHeader(out, meta.response)
	}
	return out
}

func (s *Server) sendCreatedItemWithVoting(st *objectstore.Store, sess *session, m createMessage, msg *oxcmail.Message) (code string, keepOwnCopy bool, meta votingMeta) {
	recips := recipientEmails(m)
	if len(recips) == 0 {
		return "ErrorInvalidRecipients", false, meta
	}
	opt := st.ExportOptions()
	plainTo, richTo, voteMeta := s.splitVotingRecipients(st, msg, recips, nil)
	plainRaw, err := oxcmail.Export(msg, opt)
	if err != nil {
		return "ErrorInternalServerError", false, meta
	}
	plainRaw = decorateVotingPlain(plainRaw, voteMeta)
	richRaw := plainRaw
	if len(richTo) > 0 {
		opt.TNEF = true
		if richRaw, err = oxcmail.Export(msg, opt); err != nil {
			return "ErrorInternalServerError", false, meta
		}
	}
	keepOwnCopy, err = mta.SendRenderings(s.accounts, s.Spool, sess.user, plainTo, plainRaw, richTo, richRaw, time.Now())
	if err != nil {
		return "ErrorInternalServerError", false, meta
	}
	return "", keepOwnCopy, voteMeta
}

func (s *Server) trackSentVoting(st *objectstore.Store, organizer string, sentMsgID int64, meta votingMeta) {
	if sentMsgID <= 0 || (len(meta.options) == 0 && meta.response == "") {
		return
	}
	if len(meta.options) > 0 {
		if err := voting.WriteVerbStreamProps(st, sentMsgID, meta.options); err != nil {
			st.LogSwallowedError("ews.voting.stream", err)
		}
		convHex := voting.MessageConvIDHex(st, sentMsgID)
		voting.TrackSentMessage(s.accounts, organizer, meta.internetID, convHex, meta.subject, meta.options, meta.recipients, sentMsgID)
	}
	if meta.response != "" {
		if err := voting.WriteVerbResponseProps(st, sentMsgID, meta.response); err != nil {
			st.LogSwallowedError("ews.voting.response", err)
		}
	}
}

func ewsStrProp(pv mapi.PropertyValues, tag mapi.PropTag) string {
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
