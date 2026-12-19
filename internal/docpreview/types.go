// Package docpreview converts email attachments (.pdf, .docx, .xlsx, .pptx,
// .eml, .ics, .vcf, source/config text, and images) into sandboxed HTML
// previews using pure Go standard libraries, and builds signed read-only
// ONLYOFFICE Docs configurations when configured.
package docpreview

// Preview format kind constants emitted in API responses.
const (
	KindPDF         = "pdf"
	KindDocx        = "docx"
	KindXlsx        = "xlsx"
	KindPptx        = "pptx"
	KindEML         = "eml"
	KindICS         = "ics"
	KindVCF         = "vcf"
	KindCode        = "code"
	KindImage       = "image"
	KindUnsupported = "unsupported"
)

// Gallery category constants for conversation attachment grouping and filtering.
const (
	CategoryDocument = "document"
	CategoryImage    = "image"
	CategoryCode     = "code"
	CategoryMailPIM  = "mail_pim"
	CategoryOther    = "other"
)

// Limits guarding server-side parsing and archive decompression.
const (
	MaxZipEntries       = 128
	MaxZipEntryBytes    = 2 << 20
	MaxTotalDecompress  = 8 << 20
	MaxDocxMediaBytes   = 512 << 10
	MaxXlsxSheets       = 25
	MaxXlsxRows         = 500
	MaxXlsxCols         = 50
	MaxEMLDepth         = 2
	DefaultMaxCodeLines = 2000
	DefaultMaxFileBytes = 10 << 20
)

// Options controls enabled format groups and size/line bounds during Render.
type Options struct {
	MaxFileBytes         int
	MaxCodeLines         int
	AllowPDF             bool
	AllowOffice          bool
	AllowEML             bool
	AllowCalendarContact bool
	AllowCode            bool
	AllowImages          bool
}

// DefaultOptions returns permissive pure-Go preview limits matching directory defaults.
func DefaultOptions() Options {
	return Options{
		MaxFileBytes:         DefaultMaxFileBytes,
		MaxCodeLines:         DefaultMaxCodeLines,
		AllowPDF:             true,
		AllowOffice:          true,
		AllowEML:             true,
		AllowCalendarContact: true,
		AllowCode:            true,
		AllowImages:          true,
	}
}

// EMLHeader is a single display header extracted from an embedded RFC 5322 message.
type EMLHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// EMLAttachmentMeta summarizes an inner attachment carried inside an .eml preview.
type EMLAttachmentMeta struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int    `json:"size"`
}

// EMLPreview contains structured metadata extracted from an embedded .eml file.
type EMLPreview struct {
	From        string              `json:"from,omitempty"`
	To          string              `json:"to,omitempty"`
	Cc          string              `json:"cc,omitempty"`
	Date        string              `json:"date,omitempty"`
	Subject     string              `json:"subject,omitempty"`
	Headers     []EMLHeader         `json:"headers,omitempty"`
	Attachments []EMLAttachmentMeta `json:"attachments,omitempty"`
}

// ICSEventPreview summarizes one event series parsed from an .ics attachment.
type ICSEventPreview struct {
	UID      string `json:"uid"`
	Summary  string `json:"summary"`
	Location string `json:"location,omitempty"`
	Start    string `json:"start,omitempty"`
	End      string `json:"end,omitempty"`
	AllDay   bool   `json:"allDay,omitempty"`
}

// VCFCardPreview summarizes one contact or group card parsed from a .vcf attachment.
type VCFCardPreview struct {
	Name    string   `json:"name"`
	Emails  []string `json:"emails,omitempty"`
	Phones  []string `json:"phones,omitempty"`
	Org     string   `json:"org,omitempty"`
	Title   string   `json:"title,omitempty"`
	IsGroup bool     `json:"isGroup,omitempty"`
}

// OnlyOfficeConfig holds the signed DocsAPI.DocEditor configuration for read-only viewing.
type OnlyOfficeConfig struct {
	ServerURL string         `json:"serverUrl"`
	ScriptURL string         `json:"scriptUrl"`
	Config    map[string]any `json:"config"`
}

// Result is the server-rendered preview payload returned to Webmail.
type Result struct {
	Kind        string            `json:"kind"`
	Category    string            `json:"category"`
	Filename    string            `json:"filename"`
	ContentType string            `json:"contentType"`
	Size        int               `json:"size"`
	Previewable bool              `json:"previewable"`
	Reason      string            `json:"reason,omitempty"`
	Language    string            `json:"language,omitempty"`
	Truncated   bool              `json:"truncated,omitempty"`
	LineCount   int               `json:"lineCount,omitempty"`
	SlideCount  int               `json:"slideCount,omitempty"`
	Sheets      []string          `json:"sheets,omitempty"`
	SandboxHTML string            `json:"sandboxHtml,omitempty"`
	PlainText   string            `json:"plainText,omitempty"`
	EML         *EMLPreview       `json:"eml,omitempty"`
	Events      []ICSEventPreview `json:"events,omitempty"`
	Contacts    []VCFCardPreview  `json:"contacts,omitempty"`
	OnlyOffice  *OnlyOfficeConfig `json:"onlyoffice,omitempty"`
}
