package sieve

import (
	"fmt"
	"strings"
	"time"
)

// Capabilities enumerates every Sieve extension advertised in ManageSieve and JMAP.
var Capabilities = []string{
	"fileinto",
	"envelope",
	"encoded-character",
	"comparator-i;ascii-numeric",
	"relational",
	"variables",
	"vacation",
	"imap4flags",
	"reject",
	"ereject",
	"copy",
	"subaddress",
	"date",
	"index",
	"mailbox",
	"special-use",
	"editheader",
}

// Comparators enumerates the built-in collations supported by header/address/envelope/string/date tests.
var Comparators = []string{
	"i;octet",
	"i;ascii-casemap",
	"i;ascii-numeric",
}

const (
	DefaultMaxActions   = 32
	DefaultMaxRedirects = 4
	DefaultMaxDepth     = 32
	DefaultVacationDays = 7
	MinVacationDays     = 1
	MaxVacationDays     = 90
)

// CompileError describes a static syntax or semantic failure on a specific script line.
type CompileError struct {
	Line    int
	Message string
}

func (e *CompileError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Message)
	}
	return e.Message
}

// Script holds a validated AST ready for execution.
type Script struct {
	Requires map[string]bool
	Commands []Command
	Warnings []string
}

// Command represents one parsed Sieve control or action statement.
type Command struct {
	Line  int
	Name  string
	Args  []Arg
	Test  *Test
	Block []Command
}

// Test represents one parsed Sieve conditional test expression.
type Test struct {
	Line  int
	Name  string
	Args  []Arg
	Child *Test
	List  []Test
}

// ArgKind discriminates lexical argument kinds.
type ArgKind int

const (
	ArgTag ArgKind = iota + 1
	ArgNumber
	ArgString
	ArgStringList
)

// Arg holds one command or test argument prior to variable expansion.
type Arg struct {
	Line    int
	Kind    ArgKind
	Text    string
	Num     int64
	List    []string
	IsConst bool
}

// MailboxLookup resolves mailbox existence and special-use attributes during
// execution of RFC 5490 and RFC 8579 tests/actions.
type MailboxLookup interface {
	MailboxExists(name string) (bool, error)
	SpecialUseMailbox(attr string) (string, bool, error)
	HasSpecialUse(mailbox, attr string) (bool, error)
}

// Options caps runtime script complexity and redirects.
type Options struct {
	MaxActions     int
	MaxRedirects   int
	PlusAddressing bool
}

// Input provides message content, SMTP envelope, and evaluation context.
type Input struct {
	Raw          []byte
	EnvelopeFrom string
	EnvelopeTo   string
	OwnerAddrs   []string
	Now          time.Time
	Zone         *time.Location
	Mailboxes    MailboxLookup
	Options      Options
}

// FileAction records a fileinto or keep delivery target and its flags snapshot.
type FileAction struct {
	Mailbox    string
	SpecialUse string
	Create     bool
	Flags      []string
	IsCopy     bool
}

// RedirectAction records an outbound redirect target.
type RedirectAction struct {
	Address string
	IsCopy  bool
}

// VacationAction records an RFC 5230 auto-response to emit.
type VacationAction struct {
	Days       int
	Subject    string
	From       string
	MIME       bool
	Handle     string
	Reason     string
	HandleKey  string
	Addresses  []string
	TemplateID string
}

// Outcome captures every side effect produced by evaluating a Sieve script.
type Outcome struct {
	ImplicitKeep bool
	ExplicitKeep bool
	KeepFlags    []string
	Discard      bool
	FileInto     []FileAction
	Redirects    []RedirectAction
	Vacation     *VacationAction
	Reject       string
	IsEreject    bool
	ModifiedRaw  []byte
	RuntimeErr   error
}

// HasCapability reports whether cap is supported by this engine.
func HasCapability(cap string) bool {
	low := strings.ToLower(strings.TrimSpace(cap))
	for _, c := range Capabilities {
		if strings.EqualFold(c, low) {
			return true
		}
	}
	return false
}
