package ews

import (
	"encoding/xml"
	"math"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

// Inbox rules (MS-OXWSRULES GetInboxRules / UpdateInboxRules) over hermEX's stored
// rule set. UnsupportedRule is returned only for fields hermEX does not model
// (FromConnectedAccounts, IsPermissionControlled, MessageClassifications, and
// SendSMSAlertToRecipients).

// --- wire types (in exact MS-OXWSRULES sequence order) ---

type getInboxRulesRequest struct {
	MailboxSmtpAddress string `xml:"MailboxSmtpAddress"`
}

// getInboxRulesResponse is a single response message (GetInboxRulesResponseType
// extends ResponseMessageType directly; there is no ResponseMessages wrapper).
type getInboxRulesResponse struct {
	XMLName               xml.Name    `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetInboxRulesResponse"`
	ResponseClass         string      `xml:"ResponseClass,attr"`
	ResponseCode          string      `xml:"ResponseCode"`
	OutlookRuleBlobExists bool        `xml:"OutlookRuleBlobExists"`
	InboxRules            *inboxRules `xml:"InboxRules,omitempty"`
}

type inboxRules struct {
	Rules []ewsRule `xml:"http://schemas.microsoft.com/exchange/services/2006/types Rule"`
}

type ewsRule struct {
	RuleID         string          `xml:"RuleId,omitempty"`
	DisplayName    string          `xml:"DisplayName"`
	Priority       int             `xml:"Priority"`
	IsEnabled      bool            `xml:"IsEnabled"`
	IsNotSupported bool            `xml:"IsNotSupported,omitempty"`
	IsInError      bool            `xml:"IsInError,omitempty"`
	Conditions     *rulePredicates `xml:"Conditions,omitempty"`
	Exceptions     *rulePredicates `xml:"Exceptions,omitempty"`
	Actions        *ruleActions    `xml:"Actions,omitempty"`
}

// ruleEmailAddress mirrors MS-OXWSCDATA EmailAddressType inside ArrayOfEmailAddressesType.
type ruleEmailAddress struct {
	Name         string `xml:"Name,omitempty"`
	EmailAddress string `xml:"EmailAddress,omitempty"`
	RoutingType  string `xml:"RoutingType,omitempty"`
	MailboxType  string `xml:"MailboxType,omitempty"`
}

// ruleDateRange mirrors MS-OXWSRULES RulePredicateDateRangeType.
type ruleDateRange struct {
	StartDateTime string `xml:"StartDateTime,omitempty"`
	EndDateTime   string `xml:"EndDateTime,omitempty"`
}

// ruleSizeRange mirrors MS-OXWSRULES RulePredicateSizeRangeType (kilobytes).
type ruleSizeRange struct {
	MinimumSize *int `xml:"MinimumSize,omitempty"`
	MaximumSize *int `xml:"MaximumSize,omitempty"`
}

// itemIDAttr mirrors MS-OXWSCORE ItemIdType attributes for ServerReplyWithMessage.
type itemIDAttr struct {
	ID        string `xml:"Id,attr"`
	ChangeKey string `xml:"ChangeKey,attr,omitempty"`
}

// rulePredicates carries all RulePredicatesType fields in exact MS-OXWSRULES §2.2.4.4 order.
type rulePredicates struct {
	Categories                   []string           `xml:"Categories>String,omitempty"`
	ContainsBodyStrings          []string           `xml:"ContainsBodyStrings>String,omitempty"`
	ContainsHeaderStrings        []string           `xml:"ContainsHeaderStrings>String,omitempty"`
	ContainsRecipientStrings     []string           `xml:"ContainsRecipientStrings>String,omitempty"`
	ContainsSenderStrings        []string           `xml:"ContainsSenderStrings>String,omitempty"`
	ContainsSubjectOrBodyStrings []string           `xml:"ContainsSubjectOrBodyStrings>String,omitempty"`
	ContainsSubjectStrings       []string           `xml:"ContainsSubjectStrings>String,omitempty"`
	FlaggedForAction             string             `xml:"FlaggedForAction,omitempty"`
	FromAddresses                []ruleEmailAddress `xml:"FromAddresses>Address,omitempty"`
	FromConnectedAccounts        []string           `xml:"FromConnectedAccounts>String,omitempty"`
	HasAttachments               bool               `xml:"HasAttachments,omitempty"`
	Importance                   string             `xml:"Importance,omitempty"`
	IsApprovalRequest            bool               `xml:"IsApprovalRequest,omitempty"`
	IsAutomaticForward           bool               `xml:"IsAutomaticForward,omitempty"`
	IsAutomaticReply             bool               `xml:"IsAutomaticReply,omitempty"`
	IsEncrypted                  bool               `xml:"IsEncrypted,omitempty"`
	IsMeetingRequest             bool               `xml:"IsMeetingRequest,omitempty"`
	IsMeetingResponse            bool               `xml:"IsMeetingResponse,omitempty"`
	IsNDR                        bool               `xml:"IsNDR,omitempty"`
	IsPermissionControlled       bool               `xml:"IsPermissionControlled,omitempty"`
	IsReadReceipt                bool               `xml:"IsReadReceipt,omitempty"`
	IsSigned                     bool               `xml:"IsSigned,omitempty"`
	IsVoicemail                  bool               `xml:"IsVoicemail,omitempty"`
	ItemClasses                  []string           `xml:"ItemClasses>String,omitempty"`
	MessageClassifications       []string           `xml:"MessageClassifications>String,omitempty"`
	NotSentToMe                  bool               `xml:"NotSentToMe,omitempty"`
	SentCcMe                     bool               `xml:"SentCcMe,omitempty"`
	SentOnlyToMe                 bool               `xml:"SentOnlyToMe,omitempty"`
	SentToAddresses              []ruleEmailAddress `xml:"SentToAddresses>Address,omitempty"`
	SentToMe                     bool               `xml:"SentToMe,omitempty"`
	SentToOrCcMe                 bool               `xml:"SentToOrCcMe,omitempty"`
	Sensitivity                  string             `xml:"Sensitivity,omitempty"`
	WithinDateRange              *ruleDateRange     `xml:"WithinDateRange,omitempty"`
	WithinSizeRange              *ruleSizeRange     `xml:"WithinSizeRange,omitempty"`
	Unknown                      []anyElem          `xml:",any"`
}

// ruleActions carries all RuleActionsType fields in exact MS-OXWSRULES §2.2.4.1 order.
type ruleActions struct {
	AssignCategories                []string           `xml:"AssignCategories>String,omitempty"`
	CopyToFolder                    *targetFolder      `xml:"CopyToFolder,omitempty"`
	Delete                          bool               `xml:"Delete,omitempty"`
	ForwardAsAttachmentToRecipients []ruleEmailAddress `xml:"ForwardAsAttachmentToRecipients>Address,omitempty"`
	ForwardToRecipients             []ruleEmailAddress `xml:"ForwardToRecipients>Address,omitempty"`
	MarkImportance                  string             `xml:"MarkImportance,omitempty"`
	MarkAsRead                      bool               `xml:"MarkAsRead,omitempty"`
	MoveToFolder                    *targetFolder      `xml:"MoveToFolder,omitempty"`
	PermanentDelete                 bool               `xml:"PermanentDelete,omitempty"`
	RedirectToRecipients            []ruleEmailAddress `xml:"RedirectToRecipients>Address,omitempty"`
	SendSMSAlertToRecipients        []ruleEmailAddress `xml:"SendSMSAlertToRecipients>Address,omitempty"`
	ServerReplyWithMessage          *itemIDAttr        `xml:"ServerReplyWithMessage,omitempty"`
	StopProcessingRules             bool               `xml:"StopProcessingRules,omitempty"`
	Unknown                         []anyElem          `xml:",any"`
}

type anyElem struct {
	XMLName xml.Name
}

type targetFolder struct {
	FolderID      *oxews.FolderID `xml:"FolderId"`
	Distinguished *refID          `xml:"DistinguishedFolderId"`
}

type ruleNamedTags struct {
	store    *objectstore.Store
	kwTag    mapi.PropTag
	hasKw    bool
	flagTag  mapi.PropTag
	hasFlag  bool
	createID bool
}

func newRuleNamedTagsRead(st *objectstore.Store) (ruleNamedTags, error) {
	kw, hasKw, err := st.KeywordsPropTagExisting()
	if err != nil {
		return ruleNamedTags{}, err
	}
	flag, hasFlag, err := st.FlagRequestPropTagExisting()
	if err != nil {
		return ruleNamedTags{}, err
	}
	return ruleNamedTags{store: st, kwTag: kw, hasKw: hasKw, flagTag: flag, hasFlag: hasFlag}, nil
}

func (n *ruleNamedTags) ensureKeywordsTag() (mapi.PropTag, error) {
	if n.hasKw {
		return n.kwTag, nil
	}
	tag, err := n.store.KeywordsPropTag()
	if err != nil {
		return 0, err
	}
	n.kwTag = tag
	n.hasKw = true
	return tag, nil
}

func (n *ruleNamedTags) ensureFlagTag() (mapi.PropTag, error) {
	if n.hasFlag {
		return n.flagTag, nil
	}
	tag, err := n.store.FlagRequestPropTag()
	if err != nil {
		return 0, err
	}
	n.flagTag = tag
	n.hasFlag = true
	return tag, nil
}

// --- GetInboxRules ---

func (s *Server) handleGetInboxRules(w http.ResponseWriter, inner []byte, sess *session) {
	var req getInboxRulesRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetInboxRules: invalid request", err)
		return
	}
	if !s.oofTargetIsSelf(req.MailboxSmtpAddress, sess) {
		writeResponse(w, getInboxRulesResponse{ResponseClass: "Error", ResponseCode: "ErrorAccessDenied"})
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)

	rules, err := st.ListRules(int64(mapi.PrivateFIDInbox))
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	tags, err := newRuleNamedTagsRead(st)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	resp := getInboxRulesResponse{ResponseClass: "Success", ResponseCode: "NoError"}
	if len(rules) > 0 {
		list := &inboxRules{Rules: make([]ewsRule, 0, len(rules))}
		for _, r := range rules {
			list.Rules = append(list.Rules, ruleToWire(&tags, r))
		}
		resp.InboxRules = list
	}
	writeResponse(w, resp)
}

func ruleToWire(tags *ruleNamedTags, r objectstore.Rule) ewsRule {
	out := ewsRule{
		RuleID:      strconv.FormatInt(r.ID, 10),
		DisplayName: r.Name,
		Priority:    int(r.Sequence),
		IsEnabled:   r.Enabled(),
		IsInError:   r.State&mapi.RuleStateError != 0,
	}
	conds, exc, condOK := predicatesAndExceptionsFromRestriction(tags, r.Condition)
	acts, actOK := actionsFromBlocks(tags, r.Actions, r.State&mapi.RuleStateExitLevel != 0)
	if !condOK || !actOK {
		out.IsNotSupported = true
		return out
	}
	if !conds.empty() {
		out.Conditions = &conds
	}
	if !exc.empty() {
		out.Exceptions = &exc
	}
	out.Actions = &acts
	return out
}

// --- UpdateInboxRules ---

const (
	opCreate = "Create"
	opSet    = "Set"
	opDelete = "Delete"
)

type updateInboxRulesRequest struct {
	MailboxSmtpAddress    string         `xml:"MailboxSmtpAddress"`
	RemoveOutlookRuleBlob bool           `xml:"RemoveOutlookRuleBlob"`
	Operations            ruleOperations `xml:"Operations"`
}

type ruleOperations struct {
	Ops []ruleOperation
}

type ruleOperation struct {
	Kind   string
	Rule   ewsRule
	RuleID string
}

// UnmarshalXML reads the operation children in document order.
func (o *ruleOperations) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := o.decodeOperation(d, t); err != nil {
				return err
			}
		case xml.EndElement:
			if t.Name == start.Name {
				return nil
			}
		}
	}
}

func (o *ruleOperations) decodeOperation(d *xml.Decoder, t xml.StartElement) error {
	switch t.Name.Local {
	case "CreateRuleOperation":
		return o.decodeRuleOp(d, t, opCreate)
	case "SetRuleOperation":
		return o.decodeRuleOp(d, t, opSet)
	case "DeleteRuleOperation":
		var op struct {
			RuleID string `xml:"RuleId"`
		}
		if err := d.DecodeElement(&op, &t); err != nil {
			return err
		}
		o.Ops = append(o.Ops, ruleOperation{Kind: opDelete, RuleID: op.RuleID})
		return nil
	default:
		return d.Skip()
	}
}

func (o *ruleOperations) decodeRuleOp(d *xml.Decoder, t xml.StartElement, kind string) error {
	var op struct {
		Rule ewsRule `xml:"Rule"`
	}
	if err := d.DecodeElement(&op, &t); err != nil {
		return err
	}
	o.Ops = append(o.Ops, ruleOperation{Kind: kind, Rule: op.Rule})
	return nil
}

type updateInboxRulesResponse struct {
	XMLName             xml.Name      `xml:"http://schemas.microsoft.com/exchange/services/2006/messages UpdateInboxRulesResponse"`
	ResponseClass       string        `xml:"ResponseClass,attr"`
	ResponseCode        string        `xml:"ResponseCode"`
	RuleOperationErrors *ruleOpErrors `xml:"RuleOperationErrors,omitempty"`
}

type ruleOpErrors struct {
	Errors []ruleOperationError `xml:"http://schemas.microsoft.com/exchange/services/2006/types RuleOperationError"`
}

type ruleOperationError struct {
	OperationIndex   int                  `xml:"OperationIndex"`
	ValidationErrors ruleValidationErrors `xml:"ValidationErrors"`
}

type ruleValidationErrors struct {
	Errors []ruleValidationError `xml:"Error"`
}

type ruleValidationError struct {
	FieldURI     string `xml:"FieldURI"`
	ErrorCode    string `xml:"ErrorCode"`
	ErrorMessage string `xml:"ErrorMessage"`
	FieldValue   string `xml:"FieldValue"`
}

func ruleOpError(index int, fieldURI, code, message string) ruleOperationError {
	return ruleOperationError{
		OperationIndex: index,
		ValidationErrors: ruleValidationErrors{Errors: []ruleValidationError{{
			FieldURI: fieldURI, ErrorCode: code, ErrorMessage: message,
		}}},
	}
}

func (s *Server) handleUpdateInboxRules(w http.ResponseWriter, inner []byte, sess *session) {
	var req updateInboxRulesRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateInboxRules: invalid request", err)
		return
	}
	if !s.oofTargetIsSelf(req.MailboxSmtpAddress, sess) {
		writeResponse(w, updateInboxRulesResponse{ResponseClass: "Error", ResponseCode: "ErrorAccessDenied"})
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)

	changes, opErrors, err := buildRuleChanges(st, req.Operations.Ops)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	if len(opErrors) > 0 {
		writeResponse(w, updateInboxRulesResponse{
			ResponseClass:       "Error",
			ResponseCode:        "ErrorInboxRulesValidationError",
			RuleOperationErrors: &ruleOpErrors{Errors: opErrors},
		})
		return
	}
	if len(changes) > 0 {
		if err := st.ModifyRules(int64(mapi.PrivateFIDInbox), false, changes); err != nil {
			s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
			return
		}
	}
	writeResponse(w, updateInboxRulesResponse{ResponseClass: "Success", ResponseCode: "NoError"})
}

func buildRuleChanges(st *objectstore.Store, ops []ruleOperation) ([]objectstore.RuleChange, []ruleOperationError, error) {
	existing, err := st.ListRules(int64(mapi.PrivateFIDInbox))
	if err != nil {
		return nil, nil, err
	}
	existingIDs := make(map[int64]bool, len(existing))
	for _, r := range existing {
		existingIDs[r.ID] = true
	}
	tags, err := newRuleNamedTagsRead(st)
	if err != nil {
		return nil, nil, err
	}
	tags.createID = true

	changes := make([]objectstore.RuleChange, 0, len(ops))
	var opErrors []ruleOperationError
	seenIDs := make(map[int64]bool, len(ops))
	for i, op := range ops {
		change, opErr, ok := ruleChangeFromOp(&tags, existingIDs, seenIDs, op, i)
		if !ok {
			opErrors = append(opErrors, opErr)
			continue
		}
		changes = append(changes, change)
	}
	return changes, opErrors, nil
}

func ruleChangeFromOp(tags *ruleNamedTags, existingIDs, seenIDs map[int64]bool, op ruleOperation, index int) (objectstore.RuleChange, ruleOperationError, bool) {
	switch op.Kind {
	case opDelete:
		id, opErr, ok := claimTargetRuleID(op.RuleID, existingIDs, seenIDs, index)
		if !ok {
			return objectstore.RuleChange{}, opErr, false
		}
		return objectstore.RuleChange{Op: objectstore.RuleRemove, RuleID: id}, ruleOperationError{}, true
	case opSet:
		id, opErr, ok := claimTargetRuleID(op.Rule.RuleID, existingIDs, seenIDs, index)
		if !ok {
			return objectstore.RuleChange{}, opErr, false
		}
		patch, opErr, ok := rulePatchWithTags(tags, op.Rule, index)
		if !ok {
			return objectstore.RuleChange{}, opErr, false
		}
		return objectstore.RuleChange{Op: objectstore.RuleModify, RuleID: id, Patch: patch}, ruleOperationError{}, true
	case opCreate:
		if strings.TrimSpace(op.Rule.RuleID) != "" {
			return objectstore.RuleChange{}, ruleOpError(index, "RuleId", "CreateWithRuleId", "RuleId must not be set on create"), false
		}
		patch, opErr, ok := rulePatchWithTags(tags, op.Rule, index)
		if !ok {
			return objectstore.RuleChange{}, opErr, false
		}
		return objectstore.RuleChange{Op: objectstore.RuleAdd, Patch: patch}, ruleOperationError{}, true
	}
	return objectstore.RuleChange{}, ruleOpError(index, "IsNotSupported", "UnsupportedRule", "unsupported operation"), false
}

func claimTargetRuleID(rawID string, existingIDs, seenIDs map[int64]bool, index int) (int64, ruleOperationError, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
	if err != nil || !existingIDs[id] {
		return 0, ruleOpError(index, "RuleId", "RuleNotFound", "rule id is not a known rule"), false
	}
	if seenIDs[id] {
		return 0, ruleOpError(index, "RuleId", "DuplicatedOperationOnTheSameRule", "multiple operations target the same rule"), false
	}
	seenIDs[id] = true
	return id, ruleOperationError{}, true
}

func rulePatchFromWire(r ewsRule, index int) (objectstore.RulePatch, ruleOperationError, bool) {
	return rulePatchWithTags(&ruleNamedTags{}, r, index)
}

func rulePatchWithTags(tags *ruleNamedTags, r ewsRule, index int) (objectstore.RulePatch, ruleOperationError, bool) {
	if opErr, ok := validateRuleScalarFields(r, index); !ok {
		return objectstore.RulePatch{}, opErr, false
	}
	cond, opErr, ok := buildCombinedRestriction(tags, r, index)
	if !ok {
		return objectstore.RulePatch{}, opErr, false
	}
	if r.Actions == nil {
		return objectstore.RulePatch{}, ruleOpError(index, "Actions", "MissingAction", "a rule must have at least one action"), false
	}
	acts, stop, opErr, ok := blocksFromActions(tags, *r.Actions, index)
	if !ok {
		return objectstore.RulePatch{}, opErr, false
	}
	name := strings.TrimSpace(r.DisplayName)
	// #nosec G115 -- rule priority is bounded well within int32
	seq := int32(r.Priority)
	state := uint32(0)
	if r.IsEnabled {
		state |= mapi.RuleStateEnabled
	}
	if stop {
		state |= mapi.RuleStateExitLevel
	}
	return objectstore.RulePatch{
		Name: &name, Sequence: &seq, State: &state, Condition: &cond, Actions: &acts,
	}, ruleOperationError{}, true
}

func validateRuleScalarFields(r ewsRule, index int) (ruleOperationError, bool) {
	if strings.TrimSpace(r.DisplayName) == "" {
		return ruleOpError(index, "DisplayName", "EmptyValueFound", "DisplayName is required"), false
	}
	if r.Priority < 0 || r.Priority > math.MaxInt32 {
		return ruleOpError(index, "Priority", "InvalidValue", "rule priority is out of range"), false
	}
	return ruleOperationError{}, true
}

func buildCombinedRestriction(tags *ruleNamedTags, r ewsRule, index int) (mapi.Restriction, ruleOperationError, bool) {
	var parts []mapi.Restriction
	if r.Conditions != nil {
		c, opErr, ok := restrictionFromPredicates(tags, *r.Conditions, "Condition:", index)
		if !ok {
			return mapi.Restriction{}, opErr, false
		}
		if c.Type != mapi.ResAnd || hasChildren(c) {
			parts = append(parts, c)
		}
	}
	if r.Exceptions != nil {
		ex, opErr, ok := exceptionRestrictionFromPredicates(tags, *r.Exceptions, index)
		if !ok {
			return mapi.Restriction{}, opErr, false
		}
		if ex != nil {
			parts = append(parts, objectstore.RuleNot(*ex))
		}
	}
	switch len(parts) {
	case 0:
		return matchAllRestriction(), ruleOperationError{}, true
	case 1:
		return parts[0], ruleOperationError{}, true
	default:
		return mapi.Restriction{Type: mapi.ResAnd, Value: parts}, ruleOperationError{}, true
	}
}

func hasChildren(r mapi.Restriction) bool {
	kids, ok := r.Value.([]mapi.Restriction)
	return ok && len(kids) > 0
}

func matchAllRestriction() mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResAnd, Value: []mapi.Restriction{}}
}
