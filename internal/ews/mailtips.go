package ews

import (
	"context"
	"encoding/xml"
	"net/http"
	"time"

	"hermex/internal/mailtips"
)

// Mail tips (MS-OXWMT GetMailTips) give a sender compose-time hints about the
// recipients they are about to email. This handler delegates evaluation to the
// shared internal/mailtips engine so EWS and Webmail stay in parity.

// --- request wire types ---

type mailTipsMailbox struct {
	EmailAddress string `xml:"EmailAddress"`
	RoutingType  string `xml:"RoutingType"`
}

type getMailTipsRequest struct {
	SendingAs  mailTipsMailbox `xml:"SendingAs"`
	Recipients struct {
		Mailbox []mailTipsMailbox `xml:"Mailbox"`
	} `xml:"Recipients"`
	MailTipsRequested string `xml:"MailTipsRequested"`
}

// --- response wire types ---

type getMailTipsResponse struct {
	XMLName          xml.Name                 `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetMailTipsResponse"`
	ResponseClass    string                   `xml:"ResponseClass,attr"`
	ResponseCode     string                   `xml:"ResponseCode"`
	ResponseMessages mailTipsResponseMessages `xml:"ResponseMessages"`
}

type mailTipsResponseMessages struct {
	Items []mailTipsResponseMessage `xml:"MailTipsResponseMessageType"`
}

type mailTipsResponseMessage struct {
	ResponseClass string   `xml:"ResponseClass,attr"`
	ResponseCode  string   `xml:"ResponseCode"`
	MailTips      mailTips `xml:"http://schemas.microsoft.com/exchange/services/2006/messages MailTips"`
}

// mailTips carries one recipient's tips in the exact element sequence defined
// by MS-OXWMT section 3.1.4.1.3.4 (t:MailTips).
type mailTips struct {
	RecipientAddress    mailTipRecipient `xml:"http://schemas.microsoft.com/exchange/services/2006/types RecipientAddress"`
	PendingMailTips     string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types PendingMailTips"`
	OutOfOffice         *oofMailTip      `xml:"http://schemas.microsoft.com/exchange/services/2006/types OutOfOffice,omitempty"`
	MailboxFull         *bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types MailboxFull,omitempty"`
	CustomMailTip       string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types CustomMailTip,omitempty"`
	TotalMemberCount    *int             `xml:"http://schemas.microsoft.com/exchange/services/2006/types TotalMemberCount,omitempty"`
	ExternalMemberCount *int             `xml:"http://schemas.microsoft.com/exchange/services/2006/types ExternalMemberCount,omitempty"`
	MaxMessageSize      *int             `xml:"http://schemas.microsoft.com/exchange/services/2006/types MaxMessageSize,omitempty"`
	DeliveryRestricted  *bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types DeliveryRestricted,omitempty"`
	IsModerated         *bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types IsModerated,omitempty"`
	InvalidRecipient    *bool            `xml:"http://schemas.microsoft.com/exchange/services/2006/types InvalidRecipient,omitempty"`
	Scope               *int             `xml:"http://schemas.microsoft.com/exchange/services/2006/types Scope,omitempty"`
}

type mailTipRecipient struct {
	EmailAddress string `xml:"EmailAddress"`
	RoutingType  string `xml:"RoutingType"`
}

type oofMailTip struct {
	ReplyBody mailTipReplyBody `xml:"ReplyBody"`
	Duration  *mailTipDuration `xml:"Duration,omitempty"`
}

type mailTipReplyBody struct {
	Message string `xml:"Message"`
}

type mailTipDuration struct {
	StartTime string `xml:"StartTime,omitempty"`
	EndTime   string `xml:"EndTime,omitempty"`
}

// --- handler ---

// handleGetMailTips answers GetMailTips per MS-OXWMT section 3.1.4.1.
func (s *Server) handleGetMailTips(w http.ResponseWriter, inner []byte, sess *session) {
	var req getMailTipsRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetMailTips: invalid request", err)
		return
	}
	mask, err := mailtips.ParseRequested(req.MailTipsRequested)
	if err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetMailTips: invalid MailTipsRequested", err)
		return
	}

	ev := mailtips.Evaluator{Accounts: s.accounts}
	if s.Bridge != nil {
		ev.Bridge = s.Bridge
	}
	sender, allowed := ev.ResolveEffectiveSender(sess.user, req.SendingAs.EmailAddress)
	if !allowed {
		sender = sess.user
	}
	rcpts := make([]mailtips.Recipient, len(req.Recipients.Mailbox))
	for i := range req.Recipients.Mailbox {
		rcpts[i] = mailtips.Recipient{
			EmailAddress: req.Recipients.Mailbox[i].EmailAddress,
			RoutingType:  req.Recipients.Mailbox[i].RoutingType,
		}
	}

	results := ev.Evaluate(context.Background(), sess.user, sender, rcpts, mask, time.Now().Unix())
	msgs := make([]mailTipsResponseMessage, 0, len(results))
	for i := range results {
		msgs = append(msgs, mailTipsResponseMessage{
			ResponseClass: "Success",
			ResponseCode:  "NoError",
			MailTips:      encodeMailTips(results[i]),
		})
	}

	writeResponse(w, getMailTipsResponse{
		ResponseClass:    "Success",
		ResponseCode:     "NoError",
		ResponseMessages: mailTipsResponseMessages{Items: msgs},
	})
}

func encodeMailTips(res mailtips.Result) mailTips {
	out := mailTips{
		RecipientAddress:    mailTipRecipient{EmailAddress: res.EmailAddress, RoutingType: res.RoutingType},
		PendingMailTips:     mailtips.FormatRequested(res.Pending),
		MailboxFull:         res.MailboxFull,
		CustomMailTip:       res.CustomMailTip,
		TotalMemberCount:    res.TotalMemberCount,
		ExternalMemberCount: res.ExternalMemberCount,
		MaxMessageSize:      res.MaxMessageSize,
		DeliveryRestricted:  res.DeliveryRestricted,
		IsModerated:         res.IsModerated,
		InvalidRecipient:    res.InvalidRecipient,
		Scope:               res.Scope,
	}
	if res.OutOfOffice != nil {
		oof := &oofMailTip{ReplyBody: mailTipReplyBody{Message: res.OutOfOffice.Message}}
		if res.OutOfOffice.Start > 0 || res.OutOfOffice.End > 0 {
			dur := &mailTipDuration{}
			if res.OutOfOffice.Start > 0 {
				dur.StartTime = time.Unix(res.OutOfOffice.Start, 0).UTC().Format(time.RFC3339)
			}
			if res.OutOfOffice.End > 0 {
				dur.EndTime = time.Unix(res.OutOfOffice.End, 0).UTC().Format(time.RFC3339)
			}
			oof.Duration = dur
		}
		out.OutOfOffice = oof
	}
	return out
}
