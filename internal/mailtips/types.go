package mailtips

import (
	"fmt"
	"strings"
)

// Requested is a bitmask of MS-OXWMT section 3.1.4.1.4.1 MailTipTypes values.
type Requested uint32

const (
	TipOutOfOffice Requested = 1 << iota
	TipMailboxFull
	TipCustomMailTip
	TipExternalMemberCount
	TipTotalMemberCount
	TipMaxMessageSize
	TipDeliveryRestriction
	TipModerationStatus
	TipInvalidRecipient
	TipScope

	TipAll = TipOutOfOffice | TipMailboxFull | TipCustomMailTip |
		TipExternalMemberCount | TipTotalMemberCount | TipMaxMessageSize |
		TipDeliveryRestriction | TipModerationStatus | TipInvalidRecipient | TipScope
)

// Scope values defined in MS-OXWMT section 3.1.4.1.3.4.
const (
	ScopeNone     = 0
	ScopeInternal = 2
	ScopeExternal = 4
)

type tokenSpec struct {
	name string
	bit  Requested
}

var requestedTokens = []tokenSpec{
	{name: "OutOfOfficeMessage", bit: TipOutOfOffice},
	{name: "MailboxFullStatus", bit: TipMailboxFull},
	{name: "CustomMailTip", bit: TipCustomMailTip},
	{name: "ExternalMemberCount", bit: TipExternalMemberCount},
	{name: "TotalMemberCount", bit: TipTotalMemberCount},
	{name: "MaxMessageSize", bit: TipMaxMessageSize},
	{name: "DeliveryRestriction", bit: TipDeliveryRestriction},
	{name: "ModerationStatus", bit: TipModerationStatus},
	{name: "InvalidRecipient", bit: TipInvalidRecipient},
	{name: "Scope", bit: TipScope},
}

// Has reports whether bit is included in r.
func (r Requested) Has(bit Requested) bool {
	return r&bit != 0
}

// ParseRequested parses a whitespace-separated MailTipsRequested list per MS-OXWMT 3.1.4.1.4.1.
// An empty string defaults to TipAll; any unknown token returns an error.
func ParseRequested(raw string) (Requested, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return TipAll, nil
	}
	var mask Requested
	for i := range fields {
		tok := fields[i]
		if tok == "All" {
			mask |= TipAll
			continue
		}
		bit, ok := lookupTokenBit(tok)
		if !ok {
			return 0, fmt.Errorf("mailtips: unknown MailTipsRequested token %q", tok)
		}
		mask |= bit
	}
	return mask, nil
}

// ParseRequestedList parses a JSON/slice list of MailTipTypes tokens.
func ParseRequestedList(tokens []string) (Requested, error) {
	if len(tokens) == 0 {
		return TipAll, nil
	}
	return ParseRequested(strings.Join(tokens, " "))
}

func lookupTokenBit(name string) (Requested, bool) {
	for i := range requestedTokens {
		if requestedTokens[i].name == name {
			return requestedTokens[i].bit, true
		}
	}
	return 0, false
}

// FormatRequested encodes a Requested bitmask back into a space-delimited MailTipTypes string.
func FormatRequested(r Requested) string {
	if r == 0 {
		return ""
	}
	if r&TipAll == TipAll {
		return "All"
	}
	parts := make([]string, 0, len(requestedTokens))
	for i := range requestedTokens {
		if r.Has(requestedTokens[i].bit) {
			parts = append(parts, requestedTokens[i].name)
		}
	}
	return strings.Join(parts, " ")
}

// FormatRequestedSlice encodes a Requested bitmask as token names.
func FormatRequestedSlice(r Requested) []string {
	if r == 0 {
		return nil
	}
	parts := make([]string, 0, len(requestedTokens))
	for i := range requestedTokens {
		if r.Has(requestedTokens[i].bit) {
			parts = append(parts, requestedTokens[i].name)
		}
	}
	return parts
}

// Recipient is one recipient passed into Evaluate.
type Recipient struct {
	EmailAddress string
	RoutingType  string
}

// OutOfOfficeTip carries an active internal OOF reply and optional schedule window.
type OutOfOfficeTip struct {
	Message string `json:"message"`
	Start   int64  `json:"start,omitempty"`
	End     int64  `json:"end,omitempty"`
}

// Result holds the evaluated MailTips fields for one recipient.
type Result struct {
	EmailAddress        string          `json:"email_address"`
	RoutingType         string          `json:"routing_type"`
	Pending             Requested       `json:"-"`
	PendingTokens       []string        `json:"pending_mail_tips,omitempty"`
	OutOfOffice         *OutOfOfficeTip `json:"out_of_office,omitempty"`
	MailboxFull         *bool           `json:"mailbox_full,omitempty"`
	CustomMailTip       string          `json:"custom_mail_tip,omitempty"`
	TotalMemberCount    *int            `json:"total_member_count,omitempty"`
	ExternalMemberCount *int            `json:"external_member_count,omitempty"`
	MaxMessageSize      *int            `json:"max_message_size,omitempty"`
	DeliveryRestricted  *bool           `json:"delivery_restricted,omitempty"`
	IsModerated         *bool           `json:"is_moderated,omitempty"`
	InvalidRecipient    *bool           `json:"invalid_recipient,omitempty"`
	Scope               *int            `json:"scope,omitempty"`
}
