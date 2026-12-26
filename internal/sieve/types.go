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
	"vacation-seconds",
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
	"body",
	"regex",
	"duplicate",
	"include",
	"spamtest",
	"spamtestplus",
	"virustest",
	"environment",
	"mboxmetadata",
	"servermetadata",
	"imapsieve",
	"enotify",
	"extlists",
	"foreverypart",
	"mime",
	"replace",
	"enclose",
	"extracttext",
	"mailboxid",
	"fcc",
}

// Comparators enumerates the built-in collations supported by header/address/envelope/string/date tests.
var Comparators = []string{
	"i;octet",
	"i;ascii-casemap",
	"i;ascii-numeric",
}

const (
	DefaultMaxActions         = 32
	DefaultMaxRedirects       = 4
	DefaultMaxDepth           = 32
	DefaultVacationDays       = 7
	MinVacationDays           = 1
	MaxVacationDays           = 90
	DefaultMinVacationSeconds = 60
	DefaultMaxVacationSeconds = 7776000 // 90 days
	MaxAllowedVacationSeconds = (1 << 31) - 1
	DefaultMaxIncludeDepth    = 8
	DefaultDuplicateSeconds   = 604800  // 7 days
	MaxDuplicateSeconds       = 2592000 // 30 days
	DefaultBodyScanLimit      = 4 << 20 // 4 MiB
	DefaultMaxENotifyActions  = 5
	DefaultMaxForEveryDepth   = 8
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
	Requires  map[string]bool
	Commands  []Command
	Warnings  []string
	loopDepth int
	loopNames []string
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

// ScriptLookup resolves included scripts for RFC 6609 (:personal or :global).
type ScriptLookup interface {
	GetScript(global bool, name string) (string, bool, error)
}

// DuplicateStore checks previously seen RFC 7352 duplicate keys.
type DuplicateStore interface {
	IsDuplicate(handle, uniqueID string, now time.Time) (bool, error)
}

// MetadataLookup reads RFC 5490 mailbox and server annotations during evaluation.
type MetadataLookup interface {
	GetMailboxMetadata(mailbox, entry string) (string, bool, error)
	GetServerMetadata(entry string) (string, bool, error)
}

// MailboxIDLookup resolves RFC 8474 / RFC 9042 MAILBOXIDs within the user's
// personal namespace so Sieve rules survive mailbox renames.
type MailboxIDLookup interface {
	MailboxByID(objectID string) (mailboxPath string, exists bool, err error)
}

// ExtListLookup resolves RFC 6134 externally stored lists.
type ExtListLookup interface {
	ValidExtList(listURI string) (bool, error)
	ListContains(listURI, value string) (bool, error)
	ListMembers(listURI string) ([]string, error)
}

// NotifyCapabilityLookup reports RFC 5435 notify_method_capability values.
type NotifyCapabilityLookup interface {
	NotifyMethodCapability(uri, capability string) (string, bool)
}

// SpamInfo supplies trusted server-side antispam evaluation for RFC 5235 spamtest.
type SpamInfo struct {
	Tested    bool
	Score     int
	Threshold int
	Spam      bool
}

// VirusInfo supplies trusted server-side antivirus verdict for RFC 5235 virustest.
type VirusInfo struct {
	Tested bool
	Level  int // 0=not tested, 1=clean, 2=replaced, 3=cured, 4=possibly, 5=definite
}

// DuplicateRecord records one RFC 7352 duplicate entry to commit on script success.
type DuplicateRecord struct {
	Handle       string
	UniqueID     string
	ExpiresAt    time.Time
	RefreshOnHit bool
}

// Options caps runtime script complexity, vacation bounds, includes, and duplicates.
type Options struct {
	MaxActions              int
	MaxRedirects            int
	PlusAddressing          bool
	MinVacationSeconds      int
	MaxVacationSeconds      int
	AllowZeroVacationSec    bool
	MaxIncludeDepth         int
	DefaultDuplicateSeconds int
	MaxDuplicateSeconds     int
	MaxENotifyActions       int
	ENotifyWebhookEnabled   bool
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
	MailboxIDs   MailboxIDLookup
	ExtLists     ExtListLookup
	NotifyCaps   NotifyCapabilityLookup
	Scripts      ScriptLookup
	Duplicates   DuplicateStore
	Metadata     MetadataLookup
	Spam         SpamInfo
	Virus        VirusInfo
	Env          map[string]string
	IMAPSieve    bool
	Options      Options
}

// FCCAction records an RFC 8580 / RFC 9042 :fcc copy destination attached to a
// generated message (vacation auto-reply or notify message).
type FCCAction struct {
	Mailbox    string
	MailboxID  string
	SpecialUse string
	Create     bool
	Flags      []string
}

// FileAction records a fileinto or keep delivery target and its flags snapshot.
type FileAction struct {
	Mailbox    string
	MailboxID  string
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

// NotifyAction records an RFC 5435 enotify notification emitted by a script.
type NotifyAction struct {
	Method     string
	Scheme     string
	From       string
	Importance string
	Options    []string
	Message    string
	FCC        *FCCAction
}

// VacationAction records an RFC 5230 / RFC 6131 auto-response to emit.
type VacationAction struct {
	Days       int
	Seconds    int
	HasSeconds bool
	Subject    string
	From       string
	MIME       bool
	Handle     string
	Reason     string
	HandleKey  string
	Addresses  []string
	TemplateID string
	FCC        *FCCAction
}

// Outcome captures every side effect produced by evaluating a Sieve script.
type Outcome struct {
	ImplicitKeep     bool
	ExplicitKeep     bool
	KeepFlags        []string
	FlagsModified    bool
	FinalFlags       []string
	Discard          bool
	FileInto         []FileAction
	Redirects        []RedirectAction
	Notifications    []NotifyAction
	Vacation         *VacationAction
	Reject           string
	IsEreject        bool
	ModifiedRaw      []byte
	DuplicateRecords []DuplicateRecord
	RuntimeErr       error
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
