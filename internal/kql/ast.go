package kql

import (
	"errors"
	"strings"
	"time"
)

// Safety bounds enforced on parsed KQL expressions to prevent denial-of-service
// or SQL/memory exhaustion ([MS-OXWSCDATA] ErrorSearchQueryHasTooManyKeywords).
const (
	MaxKeywords   = 500
	MaxDepth      = 16
	MaxQueryBytes = 16384
)

var (
	// ErrTooManyKeywords is returned when a KQL query exceeds MaxKeywords terms.
	ErrTooManyKeywords = errors.New("kql: search query has too many keywords")
	// ErrQueryTooLong is returned when a raw query exceeds MaxQueryBytes.
	ErrQueryTooLong = errors.New("kql: search query exceeds maximum length")
	// ErrNestingTooDeep is returned when parentheses exceed MaxDepth levels.
	ErrNestingTooDeep = errors.New("kql: parenthesis nesting exceeds maximum depth")
	// ErrSyntax is returned when a KQL query violates structural grammar.
	ErrSyntax = errors.New("kql: invalid query syntax")
)

// Expr is a node in a parsed [MS-KQL] Abstract Syntax Tree.
type Expr interface {
	exprNode()
}

// MatchAllExpr matches every item (returned when the input query is empty).
type MatchAllExpr struct{}

func (MatchAllExpr) exprNode() {}

// TextExpr represents an unquoted or quoted full-text search term.
type TextExpr struct {
	Value          string
	Exact          bool
	PrefixWildcard bool
	Quoted         bool
}

func (TextExpr) exprNode() {}

// PropertyExpr represents a KQL property restriction (e.g. from:alice, size>10k,
// or grouped subject:(budget OR audit)).
type PropertyExpr struct {
	Field    string
	Op       string
	Value    string
	RangeEnd string
	Quoted   bool
	SubExpr  Expr
}

func (PropertyExpr) exprNode() {}

// NotExpr represents boolean negation (NOT expr or -term).
type NotExpr struct {
	Inner Expr
}

func (NotExpr) exprNode() {}

// AndExpr represents logical conjunction of Left and Right.
type AndExpr struct {
	Left  Expr
	Right Expr
}

func (AndExpr) exprNode() {}

// OrExpr represents logical disjunction of Left and Right.
type OrExpr struct {
	Left  Expr
	Right Expr
}

func (OrExpr) exprNode() {}

// NearExpr represents proximity matching (`NEAR` or ordered `ONEAR`).
type NearExpr struct {
	Left     Expr
	Right    Expr
	Distance int
	Ordered  bool
}

func (NearExpr) exprNode() {}

// GroupOpExpr represents `ALL(...)`, `ANY(...)`, `NONE(...)`, or `WORDS(...)`.
type GroupOpExpr struct {
	Kind  string
	Terms []string
}

func (GroupOpExpr) exprNode() {}

// Query represents a compiled KQL expression with extracted keyword metadata.
type Query struct {
	Raw      string
	Root     Expr
	Keywords []string
}

// Matches reports whether doc satisfies q using current UTC time.
func (q *Query) Matches(doc Document) bool {
	if q == nil || q.Root == nil {
		return true
	}
	return Eval(q.Root, doc, time.Now().UTC(), time.UTC)
}

// Document carries the searchable metadata and content fields of one mailbox item.
type Document struct {
	Subject         string
	Sender          string
	RcptTo          string
	RcptCc          string
	RcptBcc         string
	Body            string
	Categories      string
	AttachmentNames string
	AttachmentText  string
	HasAttachment   bool
	SentTime        time.Time
	ReceivedTime    time.Time
	Size            int64
	ItemClass       string
	Kind            string
	Importance      string
	Read            bool
	Flagged         bool
	Folder          string
	MessageID       string
}

var managedFieldAliases = map[string]string{
	"from":              "from",
	"sender":            "from",
	"to":                "to",
	"recipient":         "to",
	"recipients":        "to",
	"toonly":            "toonly",
	"cc":                "cc",
	"bcc":               "bcc",
	"participants":      "participants",
	"participant":       "participants",
	"subject":           "subject",
	"body":              "body",
	"content":           "body",
	"attachment":        "attachment",
	"attachments":       "attachment",
	"attachmentnames":   "attachment",
	"filename":          "attachment",
	"att":               "attachment",
	"hasattachment":     "hasattachment",
	"hasattachments":    "hasattachment",
	"has":               "has",
	"sent":              "sent",
	"sentdate":          "sent",
	"received":          "received",
	"receiveddate":      "received",
	"date":              "received",
	"after":             "after",
	"since":             "after",
	"before":            "before",
	"until":             "before",
	"size":              "size",
	"larger":            "larger",
	"smaller":           "smaller",
	"kind":              "kind",
	"type":              "kind",
	"itemclass":         "itemclass",
	"messageclass":      "itemclass",
	"category":          "category",
	"categories":        "category",
	"label":             "category",
	"importance":        "importance",
	"isread":            "isread",
	"is":                "is",
	"folder":            "folder",
	"in":                "folder",
	"messageid":         "messageid",
	"internetmessageid": "messageid",
}

// CanonicalField maps an Exchange KQL/AQS property alias to its canonical name.
func CanonicalField(raw string) (string, bool) {
	c, ok := managedFieldAliases[strings.ToLower(strings.TrimSpace(raw))]
	return c, ok
}
