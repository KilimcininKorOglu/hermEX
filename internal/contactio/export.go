package contactio

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

const (
	FormatVCF = "vcf"
	FormatCSV = "csv"
)

// ExportResult holds the serialized bulk contact export payload and metadata.
type ExportResult struct {
	Data        []byte
	ContentType string
	Ext         string
	Count       int
}

type distListBody struct {
	Members []string `json:"members"`
}

// NormalizeExportFormat validates and canonicalizes export format ("vcf" or "csv").
func NormalizeExportFormat(raw string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(raw))
	switch f {
	case "", FormatVCF, "vcard":
		return FormatVCF, nil
	case FormatCSV:
		return FormatCSV, nil
	default:
		return "", fmt.Errorf("unsupported export format %q (expected vcf or csv)", raw)
	}
}

// NormalizeVCardVersion validates vCard version ("4.0" default, or "3.0"), returning true for 3.0.
func NormalizeVCardVersion(raw string) (bool, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", "4.0", "4":
		return false, nil
	case "3.0", "3":
		return true, nil
	default:
		return false, fmt.Errorf("unsupported vCard version %q (expected 4.0 or 3.0)", raw)
	}
}

// Export renders all contacts (and RFC 6350 KIND:group distribution lists for vCard)
// in st's Contacts folder into vCard (.vcf) or Outlook-compatible UTF-8 BOM CSV (.csv).
func Export(st *objectstore.Store, format, version string) (ExportResult, error) {
	if st == nil {
		return ExportResult{}, errors.New("contactio: store is required")
	}
	normFmt, err := NormalizeExportFormat(format)
	if err != nil {
		return ExportResult{}, err
	}
	v3, err := NormalizeVCardVersion(version)
	if err != nil {
		return ExportResult{}, err
	}
	objs, err := st.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil {
		return ExportResult{}, err
	}
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs, Version3: v3}
	if normFmt == FormatCSV {
		return exportAllCSV(st, objs, opt)
	}
	return exportAllVCF(st, objs, opt)
}

func exportAllCSV(st *objectstore.Store, objs []objectstore.FolderObject, opt oxvcard.Options) (ExportResult, error) {
	msgs := make([]*oxcmail.Message, 0, len(objs))
	seenUID := map[string]bool{}
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil || isDistList(msg) {
			continue
		}
		msgs = append(msgs, withUniqueContactUID(o.ID, msg, opt, seenUID))
	}
	out, err := oxvcard.ExportCSV(msgs, opt)
	if err != nil {
		return ExportResult{}, err
	}
	return ExportResult{
		Data:        out,
		ContentType: "text/csv; charset=utf-8; header=present",
		Ext:         FormatCSV,
		Count:       len(msgs),
	}, nil
}

func exportAllVCF(st *objectstore.Store, objs []objectstore.FolderObject, opt oxvcard.Options) (ExportResult, error) {
	var out []byte
	count := 0
	seenUID := map[string]bool{}
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			continue
		}
		if isDistList(msg) {
			name := propStr(msg, mapi.PrSubject)
			if strings.TrimSpace(name) == "" {
				name = propStr(msg, mapi.PrDisplayName)
			}
			uid := uniqueUID(oxvcard.VCardUID(msg, opt), fmt.Sprintf("hermex-group-%d", o.ID), seenUID)
			out = append(out, oxvcard.ExportGroup(name, decodeDistListMembers(msg), uid, opt.Version3)...)
			count++
			continue
		}
		vcf, err := oxvcard.Export(withUniqueContactUID(o.ID, msg, opt, seenUID), opt)
		if err != nil {
			continue
		}
		out = append(out, vcf...)
		count++
	}
	return ExportResult{
		Data:        out,
		ContentType: "text/vcard; charset=utf-8",
		Ext:         FormatVCF,
		Count:       count,
	}, nil
}

func withUniqueContactUID(id int64, msg *oxcmail.Message, opt oxvcard.Options, seen map[string]bool) *oxcmail.Message {
	cur := oxvcard.VCardUID(msg, opt)
	uniq := uniqueUID(cur, fmt.Sprintf("hermex-contact-%d", id), seen)
	if uniq == cur {
		return msg
	}
	clone := &oxcmail.Message{
		Props:       append(mapi.PropertyValues(nil), msg.Props...),
		Attachments: msg.Attachments,
	}
	if err := oxvcard.SetVCardUID(clone, opt, uniq); err != nil {
		return msg
	}
	return clone
}

func uniqueUID(cur, fallback string, seen map[string]bool) string {
	cand := strings.TrimSpace(cur)
	if cand == "" || seen[strings.ToLower(cand)] {
		cand = fallback
	}
	seen[strings.ToLower(cand)] = true
	return cand
}

func isDistList(msg *oxcmail.Message) bool {
	return msg != nil && strings.EqualFold(propStr(msg, mapi.PrMessageClass), "IPM.DistList")
}

func decodeDistListMembers(msg *oxcmail.Message) []string {
	raw := propStr(msg, mapi.PrBody)
	if raw == "" {
		return nil
	}
	var body distListBody
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		return nil
	}
	return body.Members
}

func propStr(msg *oxcmail.Message, tag mapi.PropTag) string {
	if msg == nil {
		return ""
	}
	if v, ok := msg.Props.Get(tag); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}
