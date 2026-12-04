package objectstore

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

// MaxDedupFolderScan caps the per-folder scan used for idempotent re-imports.
const MaxDedupFolderScan = 50000

var migrationRootMap = map[string]int64{
	"inbox":                int64(mapi.PrivateFIDInbox),
	"sent":                 int64(mapi.PrivateFIDSentItems),
	"sent items":           int64(mapi.PrivateFIDSentItems),
	"sent mail":            int64(mapi.PrivateFIDSentItems),
	"sent messages":        int64(mapi.PrivateFIDSentItems),
	"draft":                int64(mapi.PrivateFIDDraft),
	"drafts":               int64(mapi.PrivateFIDDraft),
	"trash":                int64(mapi.PrivateFIDDeletedItems),
	"deleted":              int64(mapi.PrivateFIDDeletedItems),
	"deleted items":        int64(mapi.PrivateFIDDeletedItems),
	"deleted messages":     int64(mapi.PrivateFIDDeletedItems),
	"bin":                  int64(mapi.PrivateFIDDeletedItems),
	"junk":                 int64(mapi.PrivateFIDJunk),
	"junk e-mail":          int64(mapi.PrivateFIDJunk),
	"junk email":           int64(mapi.PrivateFIDJunk),
	"spam":                 int64(mapi.PrivateFIDJunk),
	"archive":              int64(mapi.PrivateFIDArchive),
	"snoozed":              int64(mapi.PrivateFIDSnoozed),
	"outbox":               int64(mapi.PrivateFIDOutbox),
	"calendar":             int64(mapi.PrivateFIDCalendar),
	"contacts":             int64(mapi.PrivateFIDContacts),
	"tasks":                int64(mapi.PrivateFIDTasks),
	"notes":                int64(mapi.PrivateFIDNotes),
	"journal":              int64(mapi.PrivateFIDJournal),
	"conversation history": int64(mapi.PrivateFIDConversationHistory),
}

// EnsureMigrationFolder maps special-use tags or standard top-level names to built-in
// PrivateFID_* constants, or creates nested subfolders with optional PrContainerClass.
func (s *Store) EnsureMigrationFolder(parts []string, specialUse, containerClass string) (int64, error) {
	clean, err := validateFolderParts(parts)
	if err != nil {
		return 0, err
	}
	if len(clean) == 1 {
		if fid, ok := matchSpecialOrRoot(clean[0], specialUse); ok {
			return fid, nil
		}
	}
	fid, err := s.EnsureFolderPath(strings.Join(clean, "/"))
	if err != nil {
		return 0, err
	}
	if cc := strings.TrimSpace(containerClass); cc != "" && cc != mapi.ContainerClassNote {
		if serr := s.SetFolderProperties(fid, mapi.PropertyValues{{Tag: mapi.PrContainerClass, Value: cc}}); serr != nil {
			return 0, serr
		}
	}
	return fid, nil
}

func validateFolderParts(parts []string) ([]string, error) {
	if len(parts) == 0 {
		return nil, fmt.Errorf("objectstore: empty folder path")
	}
	out := make([]string, len(parts))
	for i, seg := range parts {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" || trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\x00") {
			return nil, fmt.Errorf("objectstore: invalid folder segment %q", seg)
		}
		out[i] = trimmed
	}
	return out, nil
}

func matchSpecialOrRoot(name, specialUse string) (int64, bool) {
	if fid, ok := SpecialUseFolderID(specialUse); ok {
		return fid, true
	}
	if strings.EqualFold(strings.TrimSpace(specialUse), `\Archive`) {
		return int64(mapi.PrivateFIDArchive), true
	}
	fid, ok := migrationRootMap[strings.ToLower(strings.TrimSpace(name))]
	return fid, ok
}

// IsMailFolder reports whether folderID holds RFC 5322 mail messages rather than PIM items.
func (s *Store) IsMailFolder(folderID int64) (bool, error) {
	props, err := s.GetFolderProperties(folderID, mapi.PrContainerClass)
	if err != nil {
		return false, err
	}
	class, _ := stringProp(props, mapi.PrContainerClass)
	return class == "" || class == mapi.ContainerClassNote, nil
}

// MailFolderIDs returns all client-visible mail folders in hierarchical order.
func (s *Store) MailFolderIDs() ([]FolderPathInfo, error) {
	all, err := s.FolderPaths()
	if err != nil {
		return nil, err
	}
	var out []FolderPathInfo
	for _, fp := range all {
		ok, err := s.IsMailFolder(fp.ID)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, fp)
		}
	}
	return out, nil
}

// NormalizeDedupMessageID canonicalizes a Message-ID value for cross-protocol dedup.
func NormalizeDedupMessageID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return "msgid:" + s
}

// FolderDedupKeys builds a lookup set of Message-ID and fallback metadata keys for items in folderID.
func (s *Store) FolderDedupKeys(folderID int64) (map[string]bool, error) {
	keys := map[string]bool{}
	objs, err := s.ListFolderObjects(folderID)
	if err != nil {
		return nil, err
	}
	if len(objs) > MaxDedupFolderScan {
		objs = objs[:MaxDedupFolderScan]
	}
	for _, obj := range objs {
		if err := s.addObjectDedupKeys(keys, obj.ID); err != nil {
			return nil, err
		}
	}
	if err := s.addIndexFallbackKeys(keys, folderID); err != nil {
		return nil, err
	}
	return keys, nil
}

func (s *Store) addObjectDedupKeys(keys map[string]bool, msgID int64) error {
	props, err := s.GetMessageProperties(msgID, mapi.PrInternetMessageID, mapi.PrSubject, mapi.PrMessageClass, mapi.PrDisplayName)
	if err != nil {
		return err
	}
	if mid, ok := stringProp(props, mapi.PrInternetMessageID); ok {
		if norm := NormalizeDedupMessageID(mid); norm != "" {
			keys[norm] = true
		}
	}
	cls, _ := stringProp(props, mapi.PrMessageClass)
	subj, _ := stringProp(props, mapi.PrSubject)
	disp, _ := stringProp(props, mapi.PrDisplayName)
	if cls != "" && cls != "IPM.Note" && (subj != "" || disp != "") {
		keys["pim:"+strings.ToLower(cls)+"|"+subj+"|"+disp] = true
	}
	return nil
}

func (s *Store) addIndexFallbackKeys(keys map[string]bool, folderID int64) error {
	msgs, err := s.ListMessages(folderID)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		keys[fmt.Sprintf("meta:%d:%d", m.InternalDate.UTC().Unix(), m.Size)] = true
	}
	return nil
}

func (s *Store) importMailOptions(internalDate time.Time) oxcmail.Options {
	return oxcmail.Options{
		Resolver:        s.GetNamedPropIDs,
		PropName:        s.NamedPropName,
		ForeignResolver: s.GetForeignNamedPropIDs,
		ContactFromCard: oxvcard.CardContact,
		ContactCard:     oxvcard.EmbeddedCard,
		ArrivalTime:     internalDate,
		CalendarImporter: func(ical []byte) (mapi.PropertyValues, error) {
			var zones oxcical.ZoneLosses
			m, err := oxcical.Import(ical, oxcical.Options{
				Resolver:         s.GetNamedPropIDs,
				OnUnresolvedZone: zones.Add,
				DefaultZone:      s.defaultZone,
			})
			if err != nil {
				return nil, err
			}
			s.logZoneLosses(&zones)
			return m.Props, nil
		},
	}
}

// ImportMAPIMessage writes a decoded MAPI message or PIM item into folderID.
// Mail folders also synthesize an EML cache and index into IMAP/POP3; PIM folders stay object-only.
func (s *Store) ImportMAPIMessage(folderID int64, msg *oxcmail.Message, internalDate time.Time, flags int64) (int64, error) {
	if msg == nil {
		return 0, fmt.Errorf("objectstore: nil MAPI message")
	}
	if !msg.Props.Has(mapi.PrMessageDeliveryTime) && !internalDate.IsZero() {
		msg.Props.Set(mapi.PrMessageDeliveryTime, mapi.UnixToNTTime(internalDate))
	}
	if bits := appendMsgFlags(flags); bits != 0 {
		addMessageFlags(&msg.Props, bits)
	}
	eid, err := s.CreateMessage(folderID, msg)
	if err != nil {
		return 0, err
	}
	isMail, err := s.IsMailFolder(folderID)
	if err != nil {
		return 0, err
	}
	if !isMail || isPIMMessageClass(msg.Props) {
		return eid, nil
	}
	if err := s.indexImportedMail(folderID, eid, msg, internalDate, flags); err != nil {
		return 0, err
	}
	return eid, nil
}

func isPIMMessageClass(props mapi.PropertyValues) bool {
	v, ok := props.Get(mapi.PrMessageClass)
	if !ok {
		return false
	}
	cls, _ := v.(string)
	for _, prefix := range []string{"IPM.Contact", "IPM.Appointment", "IPM.Task", "IPM.StickyNote"} {
		if strings.HasPrefix(cls, prefix) {
			return true
		}
	}
	return false
}

func (s *Store) indexImportedMail(folderID, eid int64, msg *oxcmail.Message, internalDate time.Time, flags int64) error {
	// #nosec G115 -- store ID crosses SQLite signed 64-bit column cleanly
	mid := midString(uint64(eid))
	eml, err := oxcmail.Export(msg, s.importMailOptions(internalDate))
	if err != nil {
		return fmt.Errorf("objectstore: export imported mail: %w", err)
	}
	if err := s.writeEML(mid, eml); err != nil {
		return err
	}
	if _, err := s.indexMessage(folderID, eid, mid, msg, int64(len(eml)), internalDate, flags); err != nil {
		return err
	}
	s.publishChange("create", 0, mid)
	return nil
}
