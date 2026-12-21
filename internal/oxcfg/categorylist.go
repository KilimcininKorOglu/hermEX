// Package oxcfg encodes and decodes the FAI configuration data Outlook keeps in a
// mailbox ([MS-OXOCFG]). Only the master category list is modelled so far: it is
// the one configuration item webmail also edits, so both have to read and write
// the same bytes or a user's categories differ depending on which client they open.
package oxcfg

import (
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// CategoryListNamespace is the XML namespace required by [MS-OXOCFG] 2.2.5.2.2.
const CategoryListNamespace = "CategoryList.xsd"

// CategoryListClass is the message class of the FAI message holding the master
// category list. It lives in the mailbox's Calendar folder.
const CategoryListClass = "IPM.Configuration.CategoryList"

// Category is one entry of the master category list. Name is the join key: it is
// the string a message carries in PidNameKeywords, and the list only supplies the
// colour and Outlook's own bookkeeping.
//
// Every field after Color is bookkeeping hermEX does not use. They are carried
// through an edit unchanged, because dropping them costs the user their keyboard
// shortcuts and Outlook's usage ordering on the first save from webmail.
type Category struct {
	Name  string
	Color int // palette index 0..24; see PaletteHex

	GUID             string
	KeyboardShortcut string
	UsageCount       string
	LastTimeUsed     string
	LastSessionUsed  string
	Other            []xml.Attr // any attribute this version does not model
}

// List is a decoded master category list plus the document attributes that ride
// alongside it, kept so a re-encode does not drop them.
type List struct {
	Categories    []Category
	Default       string
	LastSaved     string
	LastSavedTime string
	OtherAttrs    []xml.Attr
}

// PaletteHex maps Outlook's fixed category palette index to a hex colour. The
// stored value is the INDEX, not the colour, so a colour outside this palette
// cannot be represented and snaps to the nearest entry (see NearestPalette).
var PaletteHex = []string{
	"#e7a1a2", "#f9ba89", "#f7dd8f", "#fbf5a1", "#c0e2b1",
	"#adccc0", "#c6d2b0", "#b6cbe4", "#c4b7d5", "#cbb0a1",
	"#b8bcc2", "#b0b0b0", "#d3d3d3", "#a9a9a9", "#000000",
	"#a53a3b", "#c26c33", "#c5a03a", "#c9c04b", "#5b8f4f",
	"#4b8f7f", "#7d8f4b", "#3f6fa5", "#6f5b9c", "#8f5b3f",
}

// xmlCategories is the wire shape of [MS-OXOCFG] 2.2.5.2.2.
type xmlCategories struct {
	XMLName    xml.Name      `xml:"categories"`
	Attrs      []xml.Attr    `xml:",any,attr"`
	Categories []xmlCategory `xml:"category"`
}

type xmlCategory struct {
	Attrs []xml.Attr `xml:",any,attr"`
}

// modelled names are pulled out of the attribute list into Category fields; every
// other attribute rides in Other and is written back verbatim.
var modelled = map[string]bool{
	"name": true, "color": true, "guid": true,
	"keyboardShortcut": true, "usageCount": true,
	"lastTimeUsed": true, "lastSessionUsed": true,
}

var modelledListAttrs = map[string]bool{
	"xmlns": true, "default": true, "lastSavedSession": true, "lastSavedTime": true,
}

// ValidateCategoryName enforces [MS-OXOCFG] 2.2.5.2.2 naming constraints:
// non-empty, at most 255 characters, and no comma character.
func ValidateCategoryName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("oxcfg: category name cannot be empty")
	}
	if utf8.RuneCountInString(trimmed) > 255 {
		return errors.New("oxcfg: category name exceeds 255 characters")
	}
	if strings.ContainsRune(trimmed, ',') {
		return errors.New("oxcfg: category name cannot contain comma")
	}
	return nil
}

// EnsureCategoryDefaults fills missing [MS-OXOCFG] 2.2.5.2.2 attributes before
// persisting: root metadata (lastSavedSession, lastSavedTime) and per-category
// guid, keyboardShortcut, lastTimeUsed, and lastSessionUsed.
func EnsureCategoryDefaults(l *List, now time.Time) {
	ts := now.UTC().Format("2006-01-02T15:04:05.000Z")
	sess := atoiDefault(l.LastSaved, 0) + 1
	l.LastSaved = strconv.Itoa(sess)
	l.LastSavedTime = ts
	for i := range l.Categories {
		c := &l.Categories[i]
		if c.GUID == "" {
			c.GUID = newCategoryGUID()
		}
		if c.KeyboardShortcut == "" {
			c.KeyboardShortcut = "0"
		}
		if c.LastTimeUsed == "" {
			c.LastTimeUsed = ts
		}
		if c.LastSessionUsed == "" {
			c.LastSessionUsed = "0"
		}
	}
}

func newCategoryGUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "{00000000-0000-0000-0000-000000000000}"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("{%08x-%04x-%04x-%04x-%012x}", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Decode parses the XML of a category-list configuration message. An empty stream
// yields an empty list, and the caller decides whether an absent list means "seed
// one". An unparseable stream is an error, never an empty list: a caller that saved
// over it would erase every category the user has.
func Decode(raw []byte) (List, error) {
	var doc xmlCategories
	if len(strings.TrimSpace(string(raw))) == 0 {
		return List{}, nil
	}
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return List{}, fmt.Errorf("oxcfg: category list: %w", err)
	}
	var out List
	applyListAttrs(&out, doc.Attrs)
	for _, c := range doc.Categories {
		cat := Category{Color: -1}
		for _, a := range c.Attrs {
			applyCategoryAttr(&cat, a)
		}
		if cat.Name == "" {
			continue // a category with no name is not addressable by a keyword
		}
		out.Categories = append(out.Categories, cat)
	}
	return out, nil
}

func applyListAttrs(out *List, attrs []xml.Attr) {
	for _, a := range attrs {
		switch a.Name.Local {
		case "xmlns":
			continue
		case "default":
			out.Default = a.Value
		case "lastSavedSession":
			out.LastSaved = a.Value
		case "lastSavedTime":
			out.LastSavedTime = a.Value
		default:
			out.OtherAttrs = append(out.OtherAttrs, a)
		}
	}
}

// applyCategoryAttr copies one XML attribute into the field it belongs to. An
// attribute this version does not model rides in Other and is written back
// verbatim, because it belongs to Outlook.
func applyCategoryAttr(cat *Category, a xml.Attr) {
	switch a.Name.Local {
	case "name":
		cat.Name = a.Value
	case "color":
		cat.Color = atoiDefault(a.Value, -1)
	case "guid":
		cat.GUID = a.Value
	case "keyboardShortcut":
		cat.KeyboardShortcut = a.Value
	case "usageCount":
		cat.UsageCount = a.Value
	case "lastTimeUsed":
		cat.LastTimeUsed = a.Value
	case "lastSessionUsed":
		cat.LastSessionUsed = a.Value
	default:
		cat.Other = append(cat.Other, a)
	}
}

// Encode renders the list back to the XML the configuration message carries.
func Encode(l List) ([]byte, error) {
	doc := xmlCategories{Attrs: buildListAttrs(l)}
	for _, c := range l.Categories {
		doc.Categories = append(doc.Categories, xmlCategory{Attrs: buildCategoryAttrs(c)})
	}
	body, err := xml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("oxcfg: category list: %w", err)
	}
	return append([]byte(xml.Header), body...), nil
}

func buildListAttrs(l List) []xml.Attr {
	attrs := []xml.Attr{{Name: xml.Name{Local: "xmlns"}, Value: CategoryListNamespace}}
	if l.Default != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "default"}, Value: l.Default})
	}
	if l.LastSaved != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "lastSavedSession"}, Value: l.LastSaved})
	}
	if l.LastSavedTime != "" {
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "lastSavedTime"}, Value: l.LastSavedTime})
	}
	for _, a := range l.OtherAttrs {
		if !modelledListAttrs[a.Name.Local] {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value})
		}
	}
	sortAttrs(attrs)
	return attrs
}

func buildCategoryAttrs(c Category) []xml.Attr {
	attrs := []xml.Attr{
		{Name: xml.Name{Local: "name"}, Value: c.Name},
		{Name: xml.Name{Local: "color"}, Value: itoa(normalizePaletteIndex(c.Color))},
	}
	for name, v := range map[string]string{
		"keyboardShortcut": c.KeyboardShortcut,
		"usageCount":       c.UsageCount,
		"lastTimeUsed":     c.LastTimeUsed,
		"lastSessionUsed":  c.LastSessionUsed,
		"guid":             c.GUID,
	} {
		if v != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: name}, Value: v})
		}
	}
	for _, a := range c.Other {
		if !modelled[a.Name.Local] {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value})
		}
	}
	sortAttrs(attrs)
	return attrs
}

func normalizePaletteIndex(idx int) int {
	if idx < -1 || idx >= len(PaletteHex) {
		return -1
	}
	return idx
}
