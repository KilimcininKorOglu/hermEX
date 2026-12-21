// Package irm implements shared Information Rights Management (IRM) policy
// resolution, enforcement, MIME header stamping, dynamic watermark rendering,
// classic-protocol protection placeholders, and [MS-OXORMMS] Use License encoding.
package irm

import (
	"errors"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Canonical MIME header names used to propagate verified IRM metadata.
const (
	HeaderTemplate = "X-Hermex-IRM-Template"
	HeaderOwner    = "X-Hermex-IRM-Owner"
	HeaderExpires  = "X-Hermex-IRM-Expires"
	HeaderPolicy   = "X-Hermex-IRM-Policy"
)

// Enforcement errors returned across send, response, export, and protocol gates.
var (
	ErrIRMDisabled        = errors.New("irm: rights management is disabled")
	ErrIRMInvalidTemplate = errors.New("irm: invalid or disabled rights management template")
	ErrIRMProhibited      = errors.New("irm: action prohibited by rights management policy")
	ErrIRMExpired         = errors.New("irm: rights management license has expired")
	ErrIRMExternalBlocked = errors.New("irm: external delivery blocked by IRM policy")
)

// Action identifies an operation checked against an effective IRM license.
type Action string

const (
	ActionReply            Action = "reply"
	ActionReplyAll         Action = "reply_all"
	ActionForward          Action = "forward"
	ActionEdit             Action = "edit"
	ActionModifyRecipients Action = "modify_recipients"
	ActionExtract          Action = "extract"
	ActionPrint            Action = "print"
	ActionExport           Action = "export"
	ActionRemoveProtection Action = "remove_protection"
)

// Canonical MAPI named property identifiers for IRM state.
var (
	// PropNameTemplateID carries the IRM template UUID on stored messages.
	PropNameTemplateID = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexIRMTemplateID",
	}
	// PropNameContentOwner carries the verified content owner SMTP address.
	PropNameContentOwner = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexIRMOwner",
	}
	// PropNameContentExpiry carries the RFC 3339 UTC expiration timestamp, if any.
	PropNameContentExpiry = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexIRMExpires",
	}
	// PropNameRightsManagementLicense is PidNameRightsManagementLicense per
	// [MS-OXPROPS] section 2.474 and [MS-OXORMMS] section 2.2.1.1.
	PropNameRightsManagementLicense = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "DRMLicense",
	}
)

// Provider supplies live global IRM settings and template definitions.
// *directory.SQLDirectory satisfies this interface.
type Provider interface {
	GetIRMSettings() (directory.IRMSettings, bool, error)
	ListEnabledIRMTemplates() ([]directory.IRMTemplate, error)
	GetIRMTemplateByUUID(uuid string) (directory.IRMTemplate, bool, error)
}

// Metadata holds the IRM attributes extracted from a message's properties or headers.
type Metadata struct {
	TemplateUUID string
	Owner        string
	ExpiresAt    time.Time
}

// License is the effective evaluated IRM license for a specific viewer and instant.
type License struct {
	Protected                 bool    `json:"protected"`
	TemplateID                string  `json:"templateId"`
	TemplateName              string  `json:"templateName"`
	TemplateDescription       string  `json:"templateDescription,omitempty"`
	EditAllowed               bool    `json:"editAllowed"`
	ReplyAllowed              bool    `json:"replyAllowed"`
	ReplyAllAllowed           bool    `json:"replyAllAllowed"`
	ForwardAllowed            bool    `json:"forwardAllowed"`
	ModifyRecipientsAllowed   bool    `json:"modifyRecipientsAllowed"`
	ExtractAllowed            bool    `json:"extractAllowed"`
	PrintAllowed              bool    `json:"printAllowed"`
	ExportAllowed             bool    `json:"exportAllowed"`
	ProgrammaticAccessAllowed bool    `json:"programmaticAccessAllowed"`
	IsOwner                   bool    `json:"isOwner"`
	ContentOwner              string  `json:"contentOwner"`
	ContentExpiryDate         string  `json:"contentExpiryDate,omitempty"`
	Expired                   bool    `json:"expired"`
	WatermarkEnabled          bool    `json:"watermarkEnabled"`
	WatermarkText             string  `json:"watermarkText,omitempty"`
	WatermarkOpacity          float64 `json:"watermarkOpacity"`
	EnforceClassic            bool    `json:"enforceClassic"`
	ExternalPolicy            string  `json:"externalPolicy"`
	expiresAt                 time.Time
}

// ActiveSettings loads the effective global IRM settings from provider.
func ActiveSettings(p Provider) (directory.IRMSettings, bool, error) {
	if p == nil {
		return directory.DefaultIRMSettings(), false, nil
	}
	cfg, found, err := p.GetIRMSettings()
	if err != nil {
		return directory.IRMSettings{}, false, err
	}
	if !found {
		return directory.DefaultIRMSettings(), false, nil
	}
	return cfg, true, nil
}

// ResolveEnabledTemplate checks that IRM is globally enabled and returns the
// active template matching uuid (case-insensitive).
func ResolveEnabledTemplate(p Provider, uuid string) (directory.IRMSettings, directory.IRMTemplate, error) {
	if p == nil {
		return directory.IRMSettings{}, directory.IRMTemplate{}, ErrIRMDisabled
	}
	cfg, found, err := p.GetIRMSettings()
	if err != nil || !found || !cfg.Enabled {
		if err != nil {
			return directory.IRMSettings{}, directory.IRMTemplate{}, err
		}
		return directory.IRMSettings{}, directory.IRMTemplate{}, ErrIRMDisabled
	}
	tpl, ok, err := p.GetIRMTemplateByUUID(strings.TrimSpace(uuid))
	if err != nil {
		return directory.IRMSettings{}, directory.IRMTemplate{}, err
	}
	if !ok || !tpl.Enabled {
		return directory.IRMSettings{}, directory.IRMTemplate{}, ErrIRMInvalidTemplate
	}
	return cfg, tpl, nil
}

// ComputeExpiry returns the UTC expiration instant for a newly sent message
// protected by tpl at sentAt, or zero when the template does not expire.
func ComputeExpiry(tpl directory.IRMTemplate, sentAt time.Time) time.Time {
	if tpl.ContentExpiryDays <= 0 {
		return time.Time{}
	}
	if sentAt.IsZero() {
		sentAt = time.Now().UTC()
	}
	return sentAt.UTC().AddDate(0, 0, tpl.ContentExpiryDays)
}

// ResolveLicense evaluates the effective License for meta, viewer, and now.
func ResolveLicense(p Provider, meta Metadata, viewer string, now time.Time) (License, bool) {
	if strings.TrimSpace(meta.TemplateUUID) == "" {
		return License{}, false
	}
	cfg, tpl, err := ResolveEnabledTemplate(p, meta.TemplateUUID)
	if err != nil {
		return License{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return evaluateLicense(cfg, tpl, meta, viewer, now.UTC()), true
}

func evaluateLicense(cfg directory.IRMSettings, tpl directory.IRMTemplate, meta Metadata, viewer string, now time.Time) License {
	owner := strings.TrimSpace(meta.Owner)
	isOwner := owner != "" && strings.EqualFold(owner, strings.TrimSpace(viewer))
	exp := meta.ExpiresAt.UTC()
	if exp.IsZero() && tpl.ContentExpiryDays > 0 && tpl.CreatedAt > 0 {
		exp = time.Unix(tpl.CreatedAt, 0).UTC().AddDate(0, 0, tpl.ContentExpiryDays)
	}
	expired := !exp.IsZero() && !now.Before(exp)
	lic := License{
		Protected:           true,
		TemplateID:          tpl.TemplateUUID,
		TemplateName:        tpl.Name,
		TemplateDescription: tpl.Description,
		IsOwner:             isOwner,
		ContentOwner:        owner,
		Expired:             expired,
		EnforceClassic:      cfg.EnforceIMAPPOP3JMAP,
		ExternalPolicy:      cfg.ExternalPolicy,
		expiresAt:           exp,
	}
	if !exp.IsZero() {
		lic.ContentExpiryDate = exp.Format(time.RFC3339)
	}
	applyEffectiveRights(&lic, tpl)
	applyWatermark(&lic, cfg, tpl, viewer, now)
	return lic
}

func applyEffectiveRights(lic *License, tpl directory.IRMTemplate) {
	if lic.IsOwner {
		lic.EditAllowed = true
		lic.ReplyAllowed = true
		lic.ReplyAllAllowed = true
		lic.ForwardAllowed = true
		lic.ModifyRecipientsAllowed = true
		lic.ExtractAllowed = true
		lic.PrintAllowed = true
		lic.ExportAllowed = true
		lic.ProgrammaticAccessAllowed = true
		return
	}
	if lic.Expired {
		return
	}
	lic.EditAllowed = tpl.EditAllowed
	lic.ReplyAllowed = tpl.ReplyAllowed
	lic.ReplyAllAllowed = tpl.ReplyAllAllowed
	lic.ForwardAllowed = tpl.ForwardAllowed
	lic.ModifyRecipientsAllowed = tpl.ModifyRecipientsAllowed
	lic.ExtractAllowed = tpl.ExtractAllowed
	lic.PrintAllowed = tpl.PrintAllowed
	lic.ExportAllowed = tpl.ExportAllowed
	lic.ProgrammaticAccessAllowed = tpl.ProgrammaticAccessAllowed
}

func applyWatermark(lic *License, cfg directory.IRMSettings, tpl directory.IRMTemplate, viewer string, now time.Time) {
	opacity := cfg.WatermarkOpacity
	if opacity < directory.MinIRMWatermarkOpacity || opacity > directory.MaxIRMWatermarkOpacity {
		opacity = directory.DefaultIRMWatermarkOpacity
	}
	lic.WatermarkOpacity = float64(opacity) / 100.0
	if !cfg.WatermarkEnabled || !tpl.WatermarkEnabled {
		return
	}
	pattern := strings.TrimSpace(tpl.WatermarkText)
	if pattern == "" {
		pattern = strings.TrimSpace(cfg.WatermarkText)
	}
	if pattern == "" {
		pattern = directory.DefaultIRMWatermarkText
	}
	lic.WatermarkEnabled = true
	lic.WatermarkText = RenderWatermarkText(pattern, viewer, tpl.Name, now)
}

// RenderWatermarkText expands {email}, {template}, and {date} tokens and strips
// control characters so the text is safe for SVG/HTML overlay rendering.
func RenderWatermarkText(pattern, viewerEmail, templateName string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	repl := strings.NewReplacer(
		"{email}", sanitizeWatermarkToken(viewerEmail),
		"{template}", sanitizeWatermarkToken(templateName),
		"{date}", now.UTC().Format("2006-01-02"),
	)
	out := strings.TrimSpace(repl.Replace(pattern))
	if out == "" {
		return sanitizeWatermarkToken(viewerEmail)
	}
	if len([]rune(out)) > 200 {
		out = string([]rune(out)[:200])
	}
	return out
}

func sanitizeWatermarkToken(s string) string {
	trimmed := strings.TrimSpace(s)
	out := make([]rune, 0, len(trimmed))
	for _, r := range trimmed {
		if r >= 0x20 && r != 0x7f {
			out = append(out, r)
		}
	}
	return string(out)
}

// SetMessageIRM stores canonical IRM named properties on msgID.
func SetMessageIRM(st *objectstore.Store, msgID int64, meta Metadata) error {
	if st == nil || msgID <= 0 {
		return nil
	}
	names := []mapi.PropertyName{PropNameTemplateID, PropNameContentOwner, PropNameContentExpiry}
	ids, err := st.GetNamedPropIDs(true, names)
	if err != nil || len(ids) < 3 {
		return err
	}
	var props mapi.PropertyValues
	props.Set(mapi.MakeTag(ids[0], mapi.PtUnicode), strings.TrimSpace(meta.TemplateUUID))
	props.Set(mapi.MakeTag(ids[1], mapi.PtUnicode), strings.TrimSpace(meta.Owner))
	expStr := ""
	if !meta.ExpiresAt.IsZero() {
		expStr = meta.ExpiresAt.UTC().Format(time.RFC3339)
	}
	props.Set(mapi.MakeTag(ids[2], mapi.PtUnicode), expStr)
	return st.ModifyMessageProperties(msgID, props)
}

// ClearMessageIRM deletes canonical IRM named properties from msgID.
func ClearMessageIRM(st *objectstore.Store, msgID int64) error {
	if st == nil || msgID <= 0 {
		return nil
	}
	names := []mapi.PropertyName{PropNameTemplateID, PropNameContentOwner, PropNameContentExpiry}
	ids, err := st.GetNamedPropIDs(false, names)
	if err != nil || len(ids) < 3 {
		return err
	}
	var deletes []mapi.PropTag
	for _, id := range ids {
		if id != 0 {
			deletes = append(deletes, mapi.MakeTag(id, mapi.PtUnicode))
		}
	}
	if len(deletes) == 0 {
		return nil
	}
	return st.ModifyMessageProperties(msgID, nil, deletes...)
}

// ReadMessageIRM extracts IRM metadata stored as named properties on msgID.
func ReadMessageIRM(st *objectstore.Store, msgID int64) Metadata {
	if st == nil || msgID <= 0 {
		return Metadata{}
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{PropNameTemplateID, PropNameContentOwner, PropNameContentExpiry})
	if err != nil || len(ids) < 3 || ids[0] == 0 {
		return Metadata{}
	}
	tags := make([]mapi.PropTag, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			tags = append(tags, mapi.MakeTag(id, mapi.PtUnicode))
		}
	}
	pv, err := st.GetMessageProperties(msgID, tags...)
	if err != nil {
		return Metadata{}
	}
	return metadataFromNamedProps(pv, ids)
}

func metadataFromNamedProps(pv mapi.PropertyValues, ids []uint16) Metadata {
	meta := Metadata{TemplateUUID: stringProp(pv, mapi.MakeTag(ids[0], mapi.PtUnicode))}
	if ids[1] != 0 {
		meta.Owner = stringProp(pv, mapi.MakeTag(ids[1], mapi.PtUnicode))
	}
	if ids[2] != 0 {
		if t, ok := parseExpiryTime(stringProp(pv, mapi.MakeTag(ids[2], mapi.PtUnicode))); ok {
			meta.ExpiresAt = t
		}
	}
	return meta
}

// ResolveMessageLicense reads IRM metadata from msgID (falling back to raw MIME
// headers and sender address) and resolves the effective License for viewer.
func ResolveMessageLicense(p Provider, st *objectstore.Store, msgID int64, raw []byte, viewer string, now time.Time) (License, bool) {
	meta := ReadMessageIRM(st, msgID)
	if meta.TemplateUUID == "" && len(raw) > 0 {
		meta = ExtractFromHeaders(raw)
	}
	if meta.TemplateUUID == "" {
		return License{}, false
	}
	if meta.Owner == "" && st != nil && msgID > 0 {
		meta.Owner = readFallbackOwner(st, msgID)
	}
	return ResolveLicense(p, meta, viewer, now)
}

func readFallbackOwner(st *objectstore.Store, msgID int64) string {
	pv, err := st.GetMessageProperties(msgID, mapi.PrSentRepresentingSmtpAddress, mapi.PrSenderSmtpAddress)
	if err != nil {
		return ""
	}
	if s := stringProp(pv, mapi.PrSentRepresentingSmtpAddress); s != "" {
		return s
	}
	return stringProp(pv, mapi.PrSenderSmtpAddress)
}

func stringProp(pv mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := pv.Get(tag)
	if !ok || v == nil {
		return ""
	}
	s, isStr := v.(string)
	if !isStr {
		return ""
	}
	return strings.TrimSpace(s)
}

func parseExpiryTime(raw string) (time.Time, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"} {
		if t, err := time.Parse(layout, clean); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
