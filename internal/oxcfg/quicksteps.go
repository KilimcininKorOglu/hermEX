package oxcfg

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Quick Step constants for Outlook desktop synchronization.
const (
	QuickStepFolderName   = "Quick Step Settings"
	QuickStepMessageClass = "IPM.Microsoft.CustomAction"
	QuickStepsConfigClass = "IPM.Configuration.QuickSteps"
)

// Quick Step action type identifiers used across oxcfg, objectstore, and Webmail.
const (
	QuickStepMove       = "move"
	QuickStepCopy       = "copy"
	QuickStepMarkRead   = "mark_read"
	QuickStepMarkUnread = "mark_unread"
	QuickStepFlag       = "flag"
	QuickStepClearFlag  = "clear_flag"
	QuickStepCategorize = "categorize"
	QuickStepDelete     = "delete"
	QuickStepArchive    = "archive"
	QuickStepReply      = "reply"
	QuickStepForward    = "forward"
)

// RawXMLNode preserves an unrecognized XML child node inside <CombinedAction>.
type RawXMLNode struct {
	Name  string
	Attrs []xml.Attr
	Inner string
}

// QuickStepAction models one step inside an Outlook <CombinedAction> chain.
type QuickStepAction struct {
	Type             string   `json:"type"`
	FolderEntryIDHex string   `json:"folder_entry_id_hex,omitempty"`
	FolderSlug       string   `json:"folder_slug,omitempty"`
	Categories       []string `json:"categories,omitempty"`
	FlagStatus       int32    `json:"flag_status,omitempty"`
	Recipients       []string `json:"recipients,omitempty"`
	Subject          string   `json:"subject,omitempty"`
	Body             string   `json:"body,omitempty"`
	RawName          string   `json:"-"`
	RawInner         string   `json:"-"`
}

// QuickStep models an Outlook IPM.Microsoft.CustomAction FAI configuration item.
type QuickStep struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Tooltip    string            `json:"tooltip,omitempty"`
	Icon       string            `json:"icon,omitempty"`
	Ordinal    int               `json:"ordinal"`
	Shortcut   int               `json:"shortcut,omitempty"`
	Version    string            `json:"version,omitempty"`
	Actions    []QuickStepAction `json:"actions"`
	OtherAttrs []xml.Attr        `json:"-"`
	ExtraNodes []RawXMLNode      `json:"-"`
}

var quickStepModelledAttrs = map[string]bool{
	"Name": true, "Tooltip": true, "Icon": true,
	"Ordinal": true, "Shortcut": true, "Version": true,
}

// DecodeQuickStepXML parses an Outlook <CombinedAction> XML stream carried in
// PidTagRoamingXmlStream (0x7C080102). Unrecognized attributes and child nodes
// are retained for lossless round-tripping.
func DecodeQuickStepXML(raw []byte) (QuickStep, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return QuickStep{}, errors.New("oxcfg: empty quick step XML")
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	start, err := readRootStart(dec)
	if err != nil {
		return QuickStep{}, err
	}
	if start.Name.Local != "CombinedAction" {
		return QuickStep{}, fmt.Errorf("oxcfg: unexpected quick step root %q", start.Name.Local)
	}
	var qs QuickStep
	applyQuickStepAttrs(&qs, start.Attr)
	if err := readQuickStepChildren(dec, &qs); err != nil {
		return QuickStep{}, err
	}
	return qs, nil
}

func readRootStart(dec *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, fmt.Errorf("oxcfg: quick step XML: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func applyQuickStepAttrs(qs *QuickStep, attrs []xml.Attr) {
	for _, a := range attrs {
		switch a.Name.Local {
		case "Name":
			qs.Name = a.Value
		case "Tooltip":
			qs.Tooltip = a.Value
		case "Icon":
			qs.Icon = a.Value
		case "Ordinal":
			qs.Ordinal = atoiDefault(a.Value, 0)
		case "Shortcut":
			qs.Shortcut = atoiDefault(a.Value, 0)
		case "Version":
			qs.Version = a.Value
		default:
			qs.OtherAttrs = append(qs.OtherAttrs, a)
		}
	}
}

func readQuickStepChildren(dec *xml.Decoder, qs *QuickStep) error {
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("oxcfg: quick step child: %w", err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == "CombinedAction" {
				return nil
			}
		case xml.StartElement:
			if err := consumeQuickStepChild(dec, t, qs); err != nil {
				return err
			}
		}
	}
}

func consumeQuickStepChild(dec *xml.Decoder, se xml.StartElement, qs *QuickStep) error {
	inner, err := readInnerXML(dec, se.Name.Local)
	if err != nil {
		return err
	}
	act, known := parseQuickStepAction(se, inner)
	if known {
		qs.Actions = append(qs.Actions, act)
		return nil
	}
	qs.ExtraNodes = append(qs.ExtraNodes, RawXMLNode{
		Name:  se.Name.Local,
		Attrs: append([]xml.Attr(nil), se.Attr...),
		Inner: inner,
	})
	return nil
}

func readInnerXML(dec *xml.Decoder, endName string) (string, error) {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("oxcfg: read <%s>: %w", endName, err)
		}
		depth = updateXMLDepth(tok, depth)
		if depth == 0 {
			break
		}
		if err := enc.EncodeToken(tok); err != nil {
			return "", err
		}
	}
	if err := enc.Flush(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func updateXMLDepth(tok xml.Token, depth int) int {
	switch tok.(type) {
	case xml.StartElement:
		return depth + 1
	case xml.EndElement:
		return depth - 1
	default:
		return depth
	}
}

func parseQuickStepAction(se xml.StartElement, inner string) (QuickStepAction, bool) {
	if act, ok := parseSimpleQuickStepAction(se.Name.Local); ok {
		return act, true
	}
	return parseDetailedQuickStepAction(se, inner)
}

func parseSimpleQuickStepAction(name string) (QuickStepAction, bool) {
	switch name {
	case "ActionMarkAsRead":
		return QuickStepAction{Type: QuickStepMarkRead}, true
	case "ActionMarkAsUnread":
		return QuickStepAction{Type: QuickStepMarkUnread}, true
	case "ActionClearFlag":
		return QuickStepAction{Type: QuickStepClearFlag}, true
	case "ActionDelete":
		return QuickStepAction{Type: QuickStepDelete}, true
	case "ActionArchive":
		return QuickStepAction{Type: QuickStepArchive}, true
	default:
		return QuickStepAction{}, false
	}
}

func parseDetailedQuickStepAction(se xml.StartElement, inner string) (QuickStepAction, bool) {
	switch se.Name.Local {
	case "ActionMoveToFolder":
		return QuickStepAction{Type: QuickStepMove, FolderEntryIDHex: extractXMLTagText(inner, "Folder"), FolderSlug: extractXMLAttr(se.Attr, "Slug")}, true
	case "ActionCopyToFolder":
		return QuickStepAction{Type: QuickStepCopy, FolderEntryIDHex: extractXMLTagText(inner, "Folder"), FolderSlug: extractXMLAttr(se.Attr, "Slug")}, true
	case "ActionFlag":
		return parseFlagAction(se, inner), true
	case "ActionCategorize":
		return QuickStepAction{Type: QuickStepCategorize, Categories: extractXMLTagList(inner, "Category")}, true
	case "ActionReply":
		return parseMessageDraftAction(QuickStepReply, inner), true
	case "ActionForward":
		return parseMessageDraftAction(QuickStepForward, inner), true
	default:
		return QuickStepAction{}, false
	}
}

func parseFlagAction(se xml.StartElement, inner string) QuickStepAction {
	status := int32(2)
	if raw := extractXMLAttr(se.Attr, "Status"); raw != "" {
		status = int32(atoiDefault(raw, 2)) // #nosec G115 -- flag status is 0, 1, or 2
	} else if raw := extractXMLTagText(inner, "Status"); raw != "" {
		status = int32(atoiDefault(raw, 2)) // #nosec G115 -- flag status is 0, 1, or 2
	}
	return QuickStepAction{Type: QuickStepFlag, FlagStatus: status}
}

func parseMessageDraftAction(typ, inner string) QuickStepAction {
	return QuickStepAction{
		Type:       typ,
		Recipients: extractXMLTagList(inner, "Recipient"),
		Subject:    extractXMLTagText(inner, "Subject"),
		Body:       extractXMLTagText(inner, "Body"),
	}
}

func extractXMLAttr(attrs []xml.Attr, name string) string {
	for _, a := range attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func extractXMLTagText(inner, tag string) string {
	vals := extractXMLTagList(inner, tag)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func extractXMLTagList(inner, tag string) []string {
	if strings.TrimSpace(inner) == "" {
		return nil
	}
	dec := xml.NewDecoder(strings.NewReader("<r>" + inner + "</r>"))
	var out []string
	var cur strings.Builder
	inTag := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		inTag, out = stepTagListToken(tok, tag, inTag, &cur, out)
	}
	return out
}

func stepTagListToken(tok xml.Token, tag string, inTag bool, cur *strings.Builder, out []string) (bool, []string) {
	switch t := tok.(type) {
	case xml.StartElement:
		if t.Name.Local == tag {
			cur.Reset()
			return true, out
		}
	case xml.CharData:
		if inTag {
			if _, wErr := cur.Write(t); wErr != nil {
				return inTag, out
			}
		}
	case xml.EndElement:
		if t.Name.Local == tag && inTag {
			if v := strings.TrimSpace(cur.String()); v != "" {
				out = append(out, v)
			}
			return false, out
		}
	}
	return inTag, out
}

// EncodeQuickStepXML serializes qs into a UTF-8 <CombinedAction> XML document
// suitable for PidTagRoamingXmlStream.
func EncodeQuickStepXML(qs QuickStep) ([]byte, error) {
	if strings.TrimSpace(qs.Name) == "" {
		return nil, errors.New("oxcfg: quick step name is required")
	}
	var buf bytes.Buffer
	if _, err := buf.WriteString(xml.Header); err != nil {
		return nil, err
	}
	enc := xml.NewEncoder(&buf)
	root := xml.StartElement{Name: xml.Name{Local: "CombinedAction"}, Attr: buildQuickStepAttrs(qs)}
	if err := enc.EncodeToken(root); err != nil {
		return nil, err
	}
	if err := encodeQuickStepActions(enc, &buf, qs.Actions); err != nil {
		return nil, err
	}
	if err := encodeQuickStepExtraNodes(enc, &buf, qs.ExtraNodes); err != nil {
		return nil, err
	}
	if err := enc.EncodeToken(root.End()); err != nil {
		return nil, err
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildQuickStepAttrs(qs QuickStep) []xml.Attr {
	ver := qs.Version
	if ver == "" {
		ver = "1"
	}
	attrs := []xml.Attr{
		{Name: xml.Name{Local: "Name"}, Value: qs.Name},
		{Name: xml.Name{Local: "Ordinal"}, Value: strconv.Itoa(qs.Ordinal)},
		{Name: xml.Name{Local: "Version"}, Value: ver},
	}
	if qs.Tooltip != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "Tooltip"}, Value: qs.Tooltip})
	}
	if qs.Icon != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "Icon"}, Value: qs.Icon})
	}
	if qs.Shortcut != 0 {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "Shortcut"}, Value: strconv.Itoa(qs.Shortcut)})
	}
	for _, a := range qs.OtherAttrs {
		if !quickStepModelledAttrs[a.Name.Local] {
			attrs = append(attrs, a)
		}
	}
	sortAttrs(attrs)
	return attrs
}

func encodeQuickStepActions(enc *xml.Encoder, buf *bytes.Buffer, actions []QuickStepAction) error {
	for i := range actions {
		if err := encodeOneQuickStepAction(enc, buf, actions[i]); err != nil {
			return err
		}
	}
	return nil
}

func encodeOneQuickStepAction(enc *xml.Encoder, buf *bytes.Buffer, a QuickStepAction) error {
	if handled, err := encodeEmptyQuickStepAction(enc, a.Type); handled {
		return err
	}
	return encodeStructuredQuickStepAction(enc, buf, a)
}

func encodeEmptyQuickStepAction(enc *xml.Encoder, typ string) (bool, error) {
	switch typ {
	case QuickStepMarkRead:
		return true, encodeEmptyElem(enc, "ActionMarkAsRead", nil)
	case QuickStepMarkUnread:
		return true, encodeEmptyElem(enc, "ActionMarkAsUnread", nil)
	case QuickStepClearFlag:
		return true, encodeEmptyElem(enc, "ActionClearFlag", nil)
	case QuickStepDelete:
		return true, encodeEmptyElem(enc, "ActionDelete", nil)
	case QuickStepArchive:
		return true, encodeEmptyElem(enc, "ActionArchive", nil)
	default:
		return false, nil
	}
}

func encodeStructuredQuickStepAction(enc *xml.Encoder, buf *bytes.Buffer, a QuickStepAction) error {
	switch a.Type {
	case QuickStepMove:
		return encodeFolderAction(enc, "ActionMoveToFolder", a)
	case QuickStepCopy:
		return encodeFolderAction(enc, "ActionCopyToFolder", a)
	case QuickStepFlag:
		return encodeFlagAction(enc, a)
	case QuickStepCategorize:
		return encodeCategorizeAction(enc, a)
	case QuickStepReply:
		return encodeDraftAction(enc, "ActionReply", a)
	case QuickStepForward:
		return encodeDraftAction(enc, "ActionForward", a)
	default:
		if a.RawName != "" {
			return writeRawNode(enc, buf, RawXMLNode{Name: a.RawName, Inner: a.RawInner})
		}
		return fmt.Errorf("oxcfg: unsupported quick step action %q", a.Type)
	}
}

func encodeFolderAction(enc *xml.Encoder, tag string, a QuickStepAction) error {
	var attrs []xml.Attr
	if a.FolderSlug != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "Slug"}, Value: a.FolderSlug})
	}
	se := xml.StartElement{Name: xml.Name{Local: tag}, Attr: attrs}
	if err := enc.EncodeToken(se); err != nil {
		return err
	}
	if a.FolderEntryIDHex != "" {
		if err := enc.EncodeElement(a.FolderEntryIDHex, xml.StartElement{Name: xml.Name{Local: "Folder"}}); err != nil {
			return err
		}
	}
	return enc.EncodeToken(se.End())
}

func encodeFlagAction(enc *xml.Encoder, a QuickStepAction) error {
	status := a.FlagStatus
	if status == 0 {
		status = 2
	}
	return encodeEmptyElem(enc, "ActionFlag", []xml.Attr{{Name: xml.Name{Local: "Status"}, Value: strconv.Itoa(int(status))}})
}

func encodeCategorizeAction(enc *xml.Encoder, a QuickStepAction) error {
	se := xml.StartElement{Name: xml.Name{Local: "ActionCategorize"}}
	if err := enc.EncodeToken(se); err != nil {
		return err
	}
	for _, c := range a.Categories {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if err := enc.EncodeElement(c, xml.StartElement{Name: xml.Name{Local: "Category"}}); err != nil {
			return err
		}
	}
	return enc.EncodeToken(se.End())
}

func encodeDraftAction(enc *xml.Encoder, tag string, a QuickStepAction) error {
	se := xml.StartElement{Name: xml.Name{Local: tag}}
	if err := enc.EncodeToken(se); err != nil {
		return err
	}
	for _, rcpt := range a.Recipients {
		if strings.TrimSpace(rcpt) == "" {
			continue
		}
		if err := enc.EncodeElement(rcpt, xml.StartElement{Name: xml.Name{Local: "Recipient"}}); err != nil {
			return err
		}
	}
	if a.Subject != "" {
		if err := enc.EncodeElement(a.Subject, xml.StartElement{Name: xml.Name{Local: "Subject"}}); err != nil {
			return err
		}
	}
	if a.Body != "" {
		if err := enc.EncodeElement(a.Body, xml.StartElement{Name: xml.Name{Local: "Body"}}); err != nil {
			return err
		}
	}
	return enc.EncodeToken(se.End())
}

func encodeEmptyElem(enc *xml.Encoder, tag string, attrs []xml.Attr) error {
	se := xml.StartElement{Name: xml.Name{Local: tag}, Attr: attrs}
	if err := enc.EncodeToken(se); err != nil {
		return err
	}
	return enc.EncodeToken(se.End())
}

func encodeQuickStepExtraNodes(enc *xml.Encoder, buf *bytes.Buffer, nodes []RawXMLNode) error {
	for i := range nodes {
		if err := writeRawNode(enc, buf, nodes[i]); err != nil {
			return err
		}
	}
	return nil
}

func writeRawNode(enc *xml.Encoder, buf *bytes.Buffer, n RawXMLNode) error {
	se := xml.StartElement{Name: xml.Name{Local: n.Name}, Attr: n.Attrs}
	if err := enc.EncodeToken(se); err != nil {
		return err
	}
	if err := enc.Flush(); err != nil {
		return err
	}
	if _, err := buf.WriteString(n.Inner); err != nil {
		return err
	}
	return enc.EncodeToken(se.End())
}
