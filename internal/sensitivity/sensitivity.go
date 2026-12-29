// Package sensitivity implements enterprise data classification labels with
// MIME/MSIP header stamping, MAPI named properties, watermark evaluation,
// and external-delivery / auto-encryption policy resolution.
package sensitivity

import (
	"bytes"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// Canonical MIME header names for hermEX classification metadata.
const (
	HeaderLabelID   = "X-Hermex-Sensitivity-Label"
	HeaderLabelName = "X-Hermex-Sensitivity-Name"
	HeaderLabelLvl  = "X-Hermex-Sensitivity-Level"
	HeaderWarning   = "X-Hermex-Sensitivity-Warning"
	HeaderMSIPIs    = "MSIP_Label_"
)

// Canonical MAPI named property identifiers shared by messages and calendar items.
var (
	PropNameLabelID = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexSensitivityLabelID",
	}
	PropNameLabelName = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexSensitivityLabelName",
	}
	PropNameLabelLevel = mapi.PropertyName{
		Kind: mapi.MnidString,
		GUID: mapi.PsPublicStrings,
		Name: "HermexSensitivityLevel",
	}
)

// Provider supplies live sensitivity label settings and definitions.
type Provider interface {
	GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error)
	ListEnabledSensitivityLabels() ([]directory.SensitivityLabel, error)
	GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error)
}

// Metadata holds extracted classification label attributes.
type Metadata struct {
	LabelUUID string
	Name      string
	Level     int
	HasLevel  bool
}

// Effective is the resolved label presentation and enforcement policy for one item/viewer.
type Effective struct {
	LabelUUID        string  `json:"labelId"`
	Name             string  `json:"name"`
	Description      string  `json:"description,omitempty"`
	Level            int     `json:"level"`
	Color            string  `json:"color"`
	MAPISensitivity  int     `json:"mapiSensitivity"`
	IRMTemplateUUID  string  `json:"irmTemplateId,omitempty"`
	AutoEncryptMode  string  `json:"autoEncryptMode"`
	ExternalPolicy   string  `json:"externalPolicy"`
	WatermarkEnabled bool    `json:"watermarkEnabled"`
	WatermarkText    string  `json:"watermarkText,omitempty"`
	WatermarkOpacity float64 `json:"watermarkOpacity"`
}

// ResolveEffective resolves a label by UUID against provider and computes viewer watermark text.
func ResolveEffective(p Provider, labelUUID, viewer string, now time.Time) (Effective, bool) {
	if p == nil || strings.TrimSpace(labelUUID) == "" {
		return Effective{}, false
	}
	cfg, _, err := p.GetSensitivityLabelSettings()
	if err != nil || !cfg.Enabled {
		return Effective{}, false
	}
	lbl, ok, err := p.GetSensitivityLabelByUUID(labelUUID)
	if err != nil || !ok || !lbl.Enabled {
		return Effective{}, false
	}
	return BuildEffective(lbl, viewer, now), true
}

// BuildEffective constructs Effective from a resolved directory label.
func BuildEffective(lbl directory.SensitivityLabel, viewer string, now time.Time) Effective {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	eff := Effective{
		LabelUUID:        lbl.LabelUUID,
		Name:             lbl.Name,
		Description:      lbl.Description,
		Level:            lbl.Level,
		Color:            lbl.Color,
		MAPISensitivity:  lbl.MAPISensitivity,
		IRMTemplateUUID:  lbl.IRMTemplateUUID,
		AutoEncryptMode:  lbl.AutoEncryptMode,
		ExternalPolicy:   lbl.ExternalPolicy,
		WatermarkEnabled: lbl.WatermarkEnabled,
		WatermarkOpacity: 0.14,
	}
	if lbl.WatermarkEnabled {
		pat := strings.TrimSpace(lbl.WatermarkText)
		if pat == "" {
			pat = "{email} | {label} | {date}"
		}
		eff.WatermarkText = renderWatermark(pat, viewer, lbl.Name, now)
	}
	return eff
}

func renderWatermark(pattern, viewer, labelName string, now time.Time) string {
	repl := strings.NewReplacer(
		"{email}", stripCtl(viewer),
		"{label}", stripCtl(labelName),
		"{template}", stripCtl(labelName),
		"{date}", now.UTC().Format("2006-01-02"),
	)
	out := stripCtl(repl.Replace(pattern))
	if out == "" {
		return stripCtl(labelName)
	}
	if len([]rune(out)) > 200 {
		out = string([]rune(out)[:200])
	}
	return out
}

// PickHighestLabel returns the highest-level valid label among uuids.
func PickHighestLabel(p Provider, uuids ...string) (directory.SensitivityLabel, bool, error) {
	if p == nil {
		return directory.SensitivityLabel{}, false, nil
	}
	var best directory.SensitivityLabel
	found := false
	for _, raw := range uuids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		lbl, ok, err := p.GetSensitivityLabelByUUID(id)
		if err != nil {
			return directory.SensitivityLabel{}, false, err
		}
		if !ok || !lbl.Enabled {
			continue
		}
		if !found || lbl.Level > best.Level {
			best = lbl
			found = true
		}
	}
	return best, found, nil
}

// ExtractFromHeaders reads X-Hermex-Sensitivity-* or MSIP_Label_<guid>_* headers from raw MIME.
func ExtractFromHeaders(raw []byte) Metadata {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Metadata{}
	}
	meta := Metadata{
		LabelUUID: strings.ToLower(strings.TrimSpace(msg.Header.Get(HeaderLabelID))),
		Name:      strings.TrimSpace(msg.Header.Get(HeaderLabelName)),
	}
	if lvlStr := strings.TrimSpace(msg.Header.Get(HeaderLabelLvl)); lvlStr != "" {
		if n, convErr := strconv.Atoi(lvlStr); convErr == nil && n >= 0 {
			meta.Level = n
			meta.HasLevel = true
		}
	}
	if meta.LabelUUID == "" {
		meta = extractMSIPHeader(msg.Header, meta)
	}
	return meta
}

func extractMSIPHeader(hdr mail.Header, base Metadata) Metadata {
	for name, vals := range hdr {
		if !strings.HasPrefix(strings.ToLower(name), "msip_label_") || len(vals) == 0 {
			continue
		}
		rest := name[len(HeaderMSIPIs):]
		guid, suffix, ok := strings.Cut(rest, "_")
		if !ok || guid == "" {
			continue
		}
		if strings.EqualFold(suffix, "Enabled") && strings.EqualFold(strings.TrimSpace(vals[0]), "true") {
			base.LabelUUID = strings.ToLower(strings.TrimSpace(guid))
		}
		if strings.EqualFold(suffix, "Name") && base.Name == "" {
			base.Name = strings.TrimSpace(vals[0])
		}
	}
	return base
}

// StripClientHeaders removes client-supplied X-Hermex-Sensitivity-*, MSIP_Label_*,
// and (when replaceSens is true) Sensitivity headers to prevent spoofing.
func StripClientHeaders(raw []byte, replaceSens bool) []byte {
	hdr, body := splitHeaderBody(raw)
	var kept [][]byte
	skip := false
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		trimmed := bytes.TrimRight(line, "\r")
		if skip && isFolded(trimmed) {
			continue
		}
		skip = false
		if isSensitivityHeaderLine(trimmed, replaceSens) {
			skip = true
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return bytes.Clone(body)
	}
	return append(bytes.Join(kept, []byte("\n")), body...)
}

func isSensitivityHeaderLine(trimmed []byte, replaceSens bool) bool {
	if isFolded(trimmed) {
		return false
	}
	name, _, ok := bytes.Cut(trimmed, []byte(":"))
	if !ok {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(string(name)))
	if strings.HasPrefix(low, "x-hermex-sensitivity-") || strings.HasPrefix(low, "msip_label_") {
		return true
	}
	return replaceSens && low == "sensitivity"
}

// StampMIMEHeaders strips spoofed classification headers and prepends canonical
// X-Hermex-Sensitivity-*, MS-OXCMAIL Sensitivity, and MSIP_Label_<guid>_* headers.
func StampMIMEHeaders(raw []byte, lbl directory.SensitivityLabel, now time.Time) []byte {
	clean := StripClientHeaders(raw, lbl.MAPISensitivity > 0)
	sep := "\r\n"
	if !bytes.Contains(raw, []byte("\r\n")) && bytes.Contains(raw, []byte("\n")) {
		sep = "\n"
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var b []byte
	writeHdr(&b, HeaderLabelID, stripCtl(lbl.LabelUUID), sep)
	writeHdr(&b, HeaderLabelName, stripCtl(lbl.Name), sep)
	writeHdr(&b, HeaderLabelLvl, strconv.Itoa(lbl.Level), sep)
	if lbl.MAPISensitivity > 0 {
		writeHdr(&b, "Sensitivity", mapiSensitivityHeader(lbl.MAPISensitivity), sep)
	}
	guid := stripCtl(lbl.LabelUUID)
	writeHdr(&b, "MSIP_Label_"+guid+"_Enabled", "true", sep)
	writeHdr(&b, "MSIP_Label_"+guid+"_Name", stripCtl(lbl.Name), sep)
	writeHdr(&b, "MSIP_Label_"+guid+"_SetDate", now.UTC().Format(time.RFC3339), sep)
	return append(b, clean...)
}

// AddWarningHeader prepends X-Hermex-Sensitivity-Warning to raw MIME bytes.
func AddWarningHeader(raw []byte, warning string) []byte {
	clean := stripCtl(warning)
	if clean == "" {
		return raw
	}
	sep := "\r\n"
	if !bytes.Contains(raw, []byte("\r\n")) && bytes.Contains(raw, []byte("\n")) {
		sep = "\n"
	}
	var b []byte
	writeHdr(&b, HeaderWarning, clean, sep)
	return append(b, raw...)
}

func mapiSensitivityHeader(v int) string {
	switch v {
	case 1:
		return "Personal"
	case 2:
		return "Private"
	case 3:
		return "Company-Confidential"
	default:
		return "Normal"
	}
}

// SetItemLabel persists classification named properties and PrSensitivity on a message or calendar item.
func SetItemLabel(st *objectstore.Store, itemID int64, lbl directory.SensitivityLabel) error {
	if st == nil || itemID <= 0 {
		return nil
	}
	names := []mapi.PropertyName{PropNameLabelID, PropNameLabelName, PropNameLabelLevel}
	ids, err := st.GetNamedPropIDs(true, names)
	if err != nil || len(ids) < 3 {
		return err
	}
	var props mapi.PropertyValues
	props.Set(mapi.MakeTag(ids[0], mapi.PtUnicode), strings.ToLower(strings.TrimSpace(lbl.LabelUUID)))
	props.Set(mapi.MakeTag(ids[1], mapi.PtUnicode), strings.TrimSpace(lbl.Name))
	props.Set(mapi.MakeTag(ids[2], mapi.PtUnicode), strconv.Itoa(lbl.Level))
	// #nosec G115 -- MAPI sensitivity enum is in [0, 3]
	props.Set(mapi.PrSensitivity, int32(lbl.MAPISensitivity))
	return st.ModifyMessageProperties(itemID, props)
}

// ClearItemLabel deletes classification named properties from itemID.
func ClearItemLabel(st *objectstore.Store, itemID int64) error {
	if st == nil || itemID <= 0 {
		return nil
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{PropNameLabelID, PropNameLabelName, PropNameLabelLevel})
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
	return st.ModifyMessageProperties(itemID, nil, deletes...)
}

// ReadItemLabel reads classification metadata from an item's named properties.
func ReadItemLabel(st *objectstore.Store, itemID int64) Metadata {
	if st == nil || itemID <= 0 {
		return Metadata{}
	}
	ids, err := st.GetNamedPropIDs(false, []mapi.PropertyName{PropNameLabelID, PropNameLabelName, PropNameLabelLevel})
	if err != nil || len(ids) < 3 || ids[0] == 0 {
		return Metadata{}
	}
	tags := make([]mapi.PropTag, 0, len(ids))
	for _, id := range ids {
		if id != 0 {
			tags = append(tags, mapi.MakeTag(id, mapi.PtUnicode))
		}
	}
	pv, err := st.GetMessageProperties(itemID, tags...)
	if err != nil {
		return Metadata{}
	}
	return metaFromProps(pv, ids)
}

func metaFromProps(pv mapi.PropertyValues, ids []uint16) Metadata {
	m := Metadata{LabelUUID: strings.ToLower(propStr(pv, mapi.MakeTag(ids[0], mapi.PtUnicode)))}
	if ids[1] != 0 {
		m.Name = propStr(pv, mapi.MakeTag(ids[1], mapi.PtUnicode))
	}
	if ids[2] != 0 {
		if n, err := strconv.Atoi(propStr(pv, mapi.MakeTag(ids[2], mapi.PtUnicode))); err == nil && n >= 0 {
			m.Level = n
			m.HasLevel = true
		}
	}
	return m
}

func propStr(pv mapi.PropertyValues, tag mapi.PropTag) string {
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

func writeHdr(b *[]byte, name, value, sep string) {
	*b = append(*b, name...)
	*b = append(*b, ": "...)
	*b = append(*b, value...)
	*b = append(*b, sep...)
}

func splitHeaderBody(raw []byte) (hdr, body []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx:]
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx:]
	}
	return raw, nil
}

func isFolded(trimmed []byte) bool {
	return len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\t')
}

func stripCtl(s string) string {
	s = strings.TrimSpace(s)
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			out = append(out, r)
		}
	}
	return string(out)
}
