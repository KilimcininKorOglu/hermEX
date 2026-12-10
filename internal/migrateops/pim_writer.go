package migrateops

import (
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/oxtask"
	"hermex/internal/oxvcard"
	"hermex/internal/publicfolder"
)

// SyncScope controls which workloads and conflict policies a migration run executes.
type SyncScope struct {
	Mail           bool
	Calendar       bool
	Contacts       bool
	Tasks          bool
	Rules          bool
	Permissions    bool
	PublicFolders  bool
	MirrorDeletes  bool
	UpdateExisting bool
	DryRun         bool
}

// MigrationReport summarizes per-workload counts and non-fatal warnings for one sync pass.
type MigrationReport struct {
	Phase               string   `json:"phase"`
	Provider            string   `json:"provider"`
	MailCopied          int64    `json:"mail_copied"`
	CalendarCopied      int64    `json:"calendar_copied"`
	ContactsCopied      int64    `json:"contacts_copied"`
	TasksCopied         int64    `json:"tasks_copied"`
	RulesCopied         int64    `json:"rules_copied"`
	PermissionsApplied  int64    `json:"permissions_applied"`
	PublicFoldersCopied int64    `json:"public_folders_copied"`
	UpdatedItems        int64    `json:"updated_items"`
	DeletedItems        int64    `json:"deleted_items"`
	Warnings            []string `json:"warnings,omitempty"`
}

// ItemMapStore persists source->destination object mappings for idempotent delta/update passes.
type ItemMapStore interface {
	LookupMigrationItem(jobID int64, kind, sourceID string) (folderID, destObjectID int64, found bool, err error)
	UpsertMigrationItem(jobID int64, kind, sourceID string, folderID, destObjectID int64) error
	DeleteMigrationItem(jobID int64, kind, sourceID string) error
}

// UserResolver resolves local hermEX recipient accounts for ACL/delegate verification.
type UserResolver interface {
	GetUser(email string) (directory.UserDetail, bool, error)
}

// SyncWriterDeps aggregates stores and context required by connector writers.
type SyncWriterDeps struct {
	JobID        int64
	DomainName   string
	Dst          *objectstore.Store
	ItemMap      ItemMapStore
	Users        UserResolver
	PublicFolder *publicfolder.Service
	Scope        SyncScope
	Report       *MigrationReport
	Progress     *directory.MigrationProgress
	OnProgress   func(directory.MigrationProgress)
}

// SourceEvent represents a normalized remote calendar event or synthesized iCalendar entry.
type SourceEvent struct {
	SourceID       string
	ICalUID        string
	Subject        string
	Body           string
	Location       string
	Start          time.Time
	End            time.Time
	AllDay         bool
	Organizer      string
	Attendees      []string
	RecurrenceRule string
	RawICal        []byte
	FolderName     string
}

// SourceContact represents a normalized remote contact or raw vCard.
type SourceContact struct {
	SourceID    string
	DisplayName string
	GivenName   string
	Surname     string
	MiddleName  string
	Nickname    string
	Company     string
	Department  string
	Title       string
	Emails      []string
	WorkPhones  []string
	HomePhones  []string
	MobilePhone string
	Street      string
	City        string
	State       string
	PostalCode  string
	Country     string
	Notes       string
	RawVCard    []byte
}

// SourceRule represents a normalized remote inbox filter/rule.
type SourceRule struct {
	Name             string
	Enabled          bool
	StopProcessing   bool
	FromContains     []string
	SubjectContains  []string
	BodyContains     []string
	ToContains       []string
	HasAttachment    bool
	MoveToFolderPath []string
	MarkRead         bool
	Delete           bool
	PermanentDelete  bool
	ForwardTo        []string
	Importance       string
}

// SourcePermission represents one folder ACL member grant.
type SourcePermission struct {
	FolderPath []string
	Grantee    string
	Role       string
}

// SourceDelegate represents a mailbox delegate and/or SendAs grant.
type SourceDelegate struct {
	Email      string
	SendAs     bool
	ReceiveAs  bool
	FolderRole string
}

func (r *MigrationReport) addWarning(msg string) {
	if r == nil || strings.TrimSpace(msg) == "" {
		return
	}
	if len(r.Warnings) >= 100 {
		return
	}
	r.Warnings = append(r.Warnings, msg)
}

func (d *SyncWriterDeps) emit() {
	if d.Progress != nil && d.OnProgress != nil {
		d.OnProgress(*d.Progress)
	}
}

func (d *SyncWriterDeps) writeMailItem(srcID string, folderSegs []string, specialUse string, rawMIME []byte, receivedAt time.Time, flags int64) error {
	if !d.Scope.Mail || len(rawMIME) == 0 {
		return nil
	}
	d.Progress.TotalItems++
	fid, mappedID, mapped, err := d.lookupMapped("mail", srcID)
	if err != nil {
		return err
	}
	if mapped && !d.Scope.UpdateExisting {
		d.Progress.SkippedItems++
		return nil
	}
	if d.Scope.DryRun {
		d.Progress.CopiedItems++
		return nil
	}
	dstFID, err := d.prepareMailDestFolder(folderSegs, specialUse, mapped, rawMIME)
	if err != nil || dstFID == 0 {
		return err
	}
	return d.persistMailItem(srcID, dstFID, fid, mappedID, mapped, rawMIME, receivedAt, flags)
}

func (d *SyncWriterDeps) prepareMailDestFolder(folderSegs []string, specialUse string, mapped bool, rawMIME []byte) (int64, error) {
	dstFID, err := d.ensureMailFolder(folderSegs, specialUse)
	if err != nil {
		d.Progress.FailedItems++
		return 0, err
	}
	if !mapped {
		if skipped, sErr := d.alreadyInFolderByMsgID(dstFID, rawMIME); sErr == nil && skipped {
			d.Progress.SkippedItems++
			return 0, nil
		}
	}
	return dstFID, nil
}

func (d *SyncWriterDeps) ensureMailFolder(folderSegs []string, specialUse string) (int64, error) {
	if len(folderSegs) == 0 {
		return int64(mapi.PrivateFIDInbox), nil
	}
	return d.Dst.EnsureMigrationFolder(folderSegs, specialUse, "")
}

func (d *SyncWriterDeps) alreadyInFolderByMsgID(dstFID int64, rawMIME []byte) (bool, error) {
	msg, err := mail.ReadMessage(strings.NewReader(string(rawMIME)))
	if err != nil {
		return false, nil
	}
	norm := objectstore.NormalizeDedupMessageID(msg.Header.Get("Message-ID"))
	if norm == "" {
		return false, nil
	}
	keys, err := d.Dst.FolderDedupKeys(dstFID)
	if err != nil {
		return false, err
	}
	return keys[norm], nil
}

func (d *SyncWriterDeps) persistMailItem(srcID string, dstFID, oldFID, mappedID int64, mapped bool, rawMIME []byte, receivedAt time.Time, flags int64) error {
	ts := receivedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	info, err := d.Dst.AppendMessage(dstFID, rawMIME, ts, flags)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	d.replaceOldMappedMail(dstFID, oldFID, mappedID, mapped)
	d.recordMappedMail(srcID, dstFID, info.ID)
	d.Progress.CopiedItems++
	d.Report.MailCopied++
	return nil
}

func (d *SyncWriterDeps) replaceOldMappedMail(dstFID, oldFID, mappedID int64, mapped bool) {
	if !mapped || mappedID <= 0 {
		return
	}
	if oldFID == dstFID && !d.Scope.UpdateExisting {
		return
	}
	if delErr := d.Dst.DeleteObject(mappedID); delErr != nil {
		d.Report.addWarning(fmt.Sprintf("mail replace delete old %d: %v", mappedID, delErr))
	}
	d.Report.UpdatedItems++
}

func (d *SyncWriterDeps) recordMappedMail(srcID string, dstFID, objID int64) {
	if d.ItemMap == nil || srcID == "" {
		return
	}
	if uErr := d.ItemMap.UpsertMigrationItem(d.JobID, "mail", srcID, dstFID, objID); uErr != nil {
		d.Report.addWarning(fmt.Sprintf("item map mail %s: %v", srcID, uErr))
	}
}

func (d *SyncWriterDeps) deleteMappedItem(kind, srcID string) error {
	if !d.Scope.MirrorDeletes || srcID == "" || d.ItemMap == nil {
		return nil
	}
	_, destID, found, err := d.ItemMap.LookupMigrationItem(d.JobID, kind, srcID)
	if err != nil || !found || destID <= 0 {
		return err
	}
	if d.Scope.DryRun {
		d.Report.DeletedItems++
		return nil
	}
	if delErr := d.Dst.DeleteObject(destID); delErr != nil {
		return delErr
	}
	if err := d.ItemMap.DeleteMigrationItem(d.JobID, kind, srcID); err != nil {
		return err
	}
	d.Report.DeletedItems++
	return nil
}

func (d *SyncWriterDeps) lookupMapped(kind, srcID string) (folderID, destObjectID int64, found bool, err error) {
	if d.ItemMap == nil || srcID == "" {
		return 0, 0, false, nil
	}
	return d.ItemMap.LookupMigrationItem(d.JobID, kind, srcID)
}

func (d *SyncWriterDeps) writeCalendarEvent(ev SourceEvent) error {
	if !d.Scope.Calendar {
		return nil
	}
	d.Progress.TotalItems++
	_, mappedID, mapped, err := d.lookupMapped("event", ev.SourceID)
	if err != nil {
		return err
	}
	if mapped && !d.Scope.UpdateExisting {
		d.Progress.SkippedItems++
		return nil
	}
	if d.Scope.DryRun {
		d.Progress.CopiedItems++
		return nil
	}
	dstFID, err := d.resolveCalendarFolder(ev.FolderName)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	msg, err := d.buildCalendarMAPIMessage(ev)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	return d.persistPIMItem("event", ev.SourceID, dstFID, mappedID, mapped, msg, &d.Report.CalendarCopied)
}

func (d *SyncWriterDeps) resolveCalendarFolder(name string) (int64, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.EqualFold(trimmed, "calendar") {
		return int64(mapi.PrivateFIDCalendar), nil
	}
	return d.Dst.EnsureMigrationFolder([]string{"Calendar", trimmed}, "", mapi.ContainerClassAppointment)
}

func (d *SyncWriterDeps) buildCalendarMAPIMessage(ev SourceEvent) (*oxcmail.Message, error) {
	icalBytes := ev.RawICal
	if len(icalBytes) == 0 {
		icalBytes = synthesizeEventICal(ev)
	}
	return oxcical.Import(icalBytes, oxcical.Options{
		Resolver:    d.Dst.GetNamedPropIDs,
		DefaultZone: time.UTC,
	})
}

func synthesizeEventICal(ev SourceEvent) []byte {
	uid := strings.TrimSpace(ev.ICalUID)
	if uid == "" {
		uid = strings.TrimSpace(ev.SourceID)
	}
	if uid == "" {
		uid = fmt.Sprintf("mig-ev-%d@hermex.local", time.Now().UnixNano())
	}
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//hermEX//CloudMigration//EN\r\nBEGIN:VEVENT\r\n")
	b.WriteString("UID:" + escapeICalText(uid) + "\r\n")
	b.WriteString("SUMMARY:" + escapeICalText(ev.Subject) + "\r\n")
	if ev.Location != "" {
		b.WriteString("LOCATION:" + escapeICalText(ev.Location) + "\r\n")
	}
	if ev.Body != "" {
		b.WriteString("DESCRIPTION:" + escapeICalText(ev.Body) + "\r\n")
	}
	writeICalTimes(&b, ev)
	if ev.Organizer != "" {
		b.WriteString("ORGANIZER:mailto:" + strings.TrimSpace(ev.Organizer) + "\r\n")
	}
	for _, att := range ev.Attendees {
		if a := strings.TrimSpace(att); a != "" {
			b.WriteString("ATTENDEE:mailto:" + a + "\r\n")
		}
	}
	if ev.RecurrenceRule != "" {
		b.WriteString("RRULE:" + strings.TrimPrefix(strings.TrimSpace(ev.RecurrenceRule), "RRULE:") + "\r\n")
	}
	b.WriteString("END:VEVENT\r\nEND:VCALENDAR\r\n")
	return []byte(b.String())
}

func writeICalTimes(b *strings.Builder, ev SourceEvent) {
	start := ev.Start
	if start.IsZero() {
		start = time.Now().UTC()
	}
	end := ev.End
	if end.IsZero() {
		if ev.AllDay {
			end = start.Add(24 * time.Hour)
		} else {
			end = start.Add(time.Hour)
		}
	}
	if ev.AllDay {
		b.WriteString("DTSTART;VALUE=DATE:" + start.UTC().Format("20060102") + "\r\n")
		b.WriteString("DTEND;VALUE=DATE:" + end.UTC().Format("20060102") + "\r\n")
		return
	}
	b.WriteString("DTSTART:" + start.UTC().Format("20060102T150405Z") + "\r\n")
	b.WriteString("DTEND:" + end.UTC().Format("20060102T150405Z") + "\r\n")
}

func escapeICalText(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "\r\n", `\n`, "\n", `\n`, ",", `\,`, ";", `\;`)
	return r.Replace(strings.TrimSpace(s))
}

func (d *SyncWriterDeps) writeContact(c SourceContact) error {
	if !d.Scope.Contacts {
		return nil
	}
	d.Progress.TotalItems++
	_, mappedID, mapped, err := d.lookupMapped("contact", c.SourceID)
	if err != nil {
		return err
	}
	if mapped && !d.Scope.UpdateExisting {
		d.Progress.SkippedItems++
		return nil
	}
	if d.Scope.DryRun {
		d.Progress.CopiedItems++
		return nil
	}
	raw := c.RawVCard
	if len(raw) == 0 {
		raw = synthesizeContactVCard(c)
	}
	msg, err := oxvcard.Import(raw, oxvcard.Options{Resolver: d.Dst.GetNamedPropIDs})
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	return d.persistPIMItem("contact", c.SourceID, int64(mapi.PrivateFIDContacts), mappedID, mapped, msg, &d.Report.ContactsCopied)
}

func synthesizeContactVCard(c SourceContact) []byte {
	fn := strings.TrimSpace(c.DisplayName)
	if fn == "" {
		fn = strings.TrimSpace(c.GivenName + " " + c.Surname)
	}
	if fn == "" && len(c.Emails) > 0 {
		fn = c.Emails[0]
	}
	var b strings.Builder
	b.WriteString("BEGIN:VCARD\r\nVERSION:4.0\r\n")
	b.WriteString("FN:" + escapeICalText(fn) + "\r\n")
	fmt.Fprintf(&b, "N:%s;%s;%s;;\r\n", escapeICalText(c.Surname), escapeICalText(c.GivenName), escapeICalText(c.MiddleName))
	if c.SourceID != "" {
		b.WriteString("UID:" + escapeICalText(c.SourceID) + "\r\n")
	}
	if c.Nickname != "" {
		b.WriteString("NICKNAME:" + escapeICalText(c.Nickname) + "\r\n")
	}
	if c.Company != "" || c.Department != "" {
		b.WriteString("ORG:" + escapeICalText(c.Company) + ";" + escapeICalText(c.Department) + "\r\n")
	}
	if c.Title != "" {
		b.WriteString("TITLE:" + escapeICalText(c.Title) + "\r\n")
	}
	appendVCardContactPoints(&b, c)
	if c.Notes != "" {
		b.WriteString("NOTE:" + escapeICalText(c.Notes) + "\r\n")
	}
	b.WriteString("END:VCARD\r\n")
	return []byte(b.String())
}

func appendVCardContactPoints(b *strings.Builder, c SourceContact) {
	appendVCardValues(b, "EMAIL:", c.Emails)
	appendVCardValues(b, "TEL;TYPE=work:", c.WorkPhones)
	appendVCardValues(b, "TEL;TYPE=home:", c.HomePhones)
	if m := strings.TrimSpace(c.MobilePhone); m != "" {
		b.WriteString("TEL;TYPE=cell:" + m + "\r\n")
	}
	if c.Street != "" || c.City != "" || c.Country != "" {
		fmt.Fprintf(b, "ADR;TYPE=work:;;%s;%s;%s;%s;%s\r\n",
			escapeICalText(c.Street), escapeICalText(c.City), escapeICalText(c.State),
			escapeICalText(c.PostalCode), escapeICalText(c.Country))
	}
}

func appendVCardValues(b *strings.Builder, prefix string, vals []string) {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			b.WriteString(prefix + trimmed + "\r\n")
		}
	}
}

func (d *SyncWriterDeps) writeTask(srcID string, tk oxtask.Task) error {
	if !d.Scope.Tasks {
		return nil
	}
	d.Progress.TotalItems++
	_, mappedID, mapped, err := d.lookupMapped("task", srcID)
	if err != nil {
		return err
	}
	if mapped && !d.Scope.UpdateExisting {
		d.Progress.SkippedItems++
		return nil
	}
	if d.Scope.DryRun {
		d.Progress.CopiedItems++
		return nil
	}
	props, err := oxtask.ToProps(tk, d.Dst.GetNamedPropIDs)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	msg := &oxcmail.Message{Props: props}
	return d.persistPIMItem("task", srcID, int64(mapi.PrivateFIDTasks), mappedID, mapped, msg, &d.Report.TasksCopied)
}

func (d *SyncWriterDeps) persistPIMItem(kind, srcID string, dstFID, oldMappedID int64, mapped bool, msg *oxcmail.Message, counter *int64) error {
	eid, err := d.Dst.ImportMAPIMessage(dstFID, msg, time.Now().UTC(), 0)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	if mapped && oldMappedID > 0 {
		if delErr := d.Dst.DeleteObject(oldMappedID); delErr != nil {
			d.Report.addWarning(fmt.Sprintf("%s replace delete old %d: %v", kind, oldMappedID, delErr))
		}
		d.Report.UpdatedItems++
	}
	if d.ItemMap != nil && srcID != "" {
		if uErr := d.ItemMap.UpsertMigrationItem(d.JobID, kind, srcID, dstFID, eid); uErr != nil {
			d.Report.addWarning(fmt.Sprintf("item map %s %s: %v", kind, srcID, uErr))
		}
	}
	d.Progress.CopiedItems++
	*counter++
	return nil
}

func (d *SyncWriterDeps) applyRules(rules []SourceRule) error {
	if !d.Scope.Rules || len(rules) == 0 {
		return nil
	}
	existing, err := d.Dst.ListRules(mapi.PrivateFIDInbox)
	if err != nil {
		return err
	}
	existingNames := map[string]bool{}
	for i := range existing {
		existingNames[strings.ToLower(strings.TrimSpace(existing[i].Name))] = true
	}
	for i := range rules {
		if err := d.applyOneRule(rules[i], existingNames); err != nil {
			d.Report.addWarning(fmt.Sprintf("rule %q: %v", rules[i].Name, err))
		}
	}
	return nil
}

func (d *SyncWriterDeps) applyOneRule(sr SourceRule, existingNames map[string]bool) error {
	name := strings.TrimSpace(sr.Name)
	if name == "" {
		return nil
	}
	key := strings.ToLower(name)
	if existingNames[key] {
		return nil
	}
	if d.Scope.DryRun {
		d.Report.RulesCopied++
		existingNames[key] = true
		return nil
	}
	cond := compileSourceRuleCondition(sr)
	acts, err := d.compileSourceRuleActions(sr)
	if err != nil || len(acts.Blocks) == 0 {
		return err
	}
	state := uint32(0)
	if sr.Enabled {
		state |= mapi.RuleStateEnabled
	}
	if sr.StopProcessing {
		state |= mapi.RuleStateExitLevel
	}
	ruleID, err := d.Dst.AddRule(objectstore.Rule{
		FolderID:  mapi.PrivateFIDInbox,
		Name:      name,
		State:     state,
		Condition: cond,
		Actions:   acts,
	})
	if err != nil || ruleID <= 0 {
		return err
	}
	existingNames[key] = true
	d.Report.RulesCopied++
	return nil
}

func compileSourceRuleCondition(sr SourceRule) mapi.Restriction {
	var conds []mapi.Restriction
	conds = appendRuleTextConds(conds, sr.FromContains, objectstore.RuleFromContains)
	conds = appendRuleTextConds(conds, sr.SubjectContains, objectstore.RuleSubjectContains)
	conds = appendRuleTextConds(conds, sr.BodyContains, objectstore.RuleBodyContains)
	conds = appendRuleTextConds(conds, sr.ToContains, objectstore.RuleToContains)
	if sr.HasAttachment {
		conds = append(conds, objectstore.RuleHasAttachments())
	}
	if len(conds) == 0 {
		return objectstore.RuleImportanceIs(0)
	}
	if len(conds) == 1 {
		return conds[0]
	}
	return objectstore.RuleAll(conds...)
}

func appendRuleTextConds(conds []mapi.Restriction, vals []string, makeCond func(string) mapi.Restriction) []mapi.Restriction {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			conds = append(conds, makeCond(t))
		}
	}
	return conds
}

func (d *SyncWriterDeps) compileSourceRuleActions(sr SourceRule) (mapi.RuleActions, error) {
	var blocks []mapi.ActionBlock
	if len(sr.MoveToFolderPath) > 0 {
		fid, err := d.Dst.EnsureMigrationFolder(sr.MoveToFolderPath, "", "")
		if err != nil {
			return mapi.RuleActions{}, err
		}
		blocks = append(blocks, objectstore.RuleMoveAction(fid))
	}
	if sr.MarkRead {
		blocks = append(blocks, objectstore.RuleMarkReadAction())
	}
	if sr.PermanentDelete {
		blocks = append(blocks, objectstore.RulePermanentDeleteAction())
	} else if sr.Delete {
		blocks = append(blocks, objectstore.RuleDeleteAction())
	}
	if len(sr.ForwardTo) > 0 {
		blocks = append(blocks, objectstore.RuleForwardAction(sr.ForwardTo...))
	}
	if len(blocks) == 0 {
		blocks = append(blocks, objectstore.RuleNoopAction())
	}
	return mapi.RuleActions{Blocks: blocks}, nil
}

func (d *SyncWriterDeps) applyPermissions(perms []SourcePermission, delegates []SourceDelegate) error {
	if !d.Scope.Permissions {
		return nil
	}
	for i := range perms {
		if err := d.applyOneFolderPerm(perms[i]); err != nil {
			d.Report.addWarning(fmt.Sprintf("permission %s: %v", perms[i].Grantee, err))
		}
	}
	return d.applyDelegatesAndSendAs(delegates)
}

func (d *SyncWriterDeps) applyOneFolderPerm(p SourcePermission) error {
	username, special := d.resolveGranteeUsername(p.Grantee)
	if username == "" && !special {
		d.Report.addWarning(fmt.Sprintf("skipped folder ACL grantee %q: user does not exist in hermEX", p.Grantee))
		return nil
	}
	rights := mapRoleToMAPIRights(p.Role)
	if d.Scope.DryRun {
		d.Report.PermissionsApplied++
		return nil
	}
	fid, err := d.resolvePermFolderID(p.FolderPath)
	if err != nil {
		return err
	}
	ch := buildPermissionChange(username, rights)
	if err := d.Dst.ModifyPermissions(fid, false, []objectstore.PermissionChange{ch}); err != nil {
		return err
	}
	d.Report.PermissionsApplied++
	return nil
}

func buildPermissionChange(username string, rights uint32) objectstore.PermissionChange {
	norm := mapi.NormalizeRights(rights&mapi.RightsMaxROP, false)
	switch username {
	case "default":
		return objectstore.PermissionChange{Op: objectstore.PermModify, MemberID: 0, Rights: norm}
	case "anonymous":
		return objectstore.PermissionChange{Op: objectstore.PermModify, MemberID: -1, Rights: norm}
	default:
		return objectstore.PermissionChange{Op: objectstore.PermAdd, Username: username, Rights: norm}
	}
}

func (d *SyncWriterDeps) resolvePermFolderID(path []string) (int64, error) {
	if len(path) == 0 {
		return int64(mapi.PrivateFIDCalendar), nil
	}
	if len(path) == 1 && strings.EqualFold(path[0], "calendar") {
		return int64(mapi.PrivateFIDCalendar), nil
	}
	return d.Dst.EnsureMigrationFolder(path, "", "")
}

func (d *SyncWriterDeps) resolveGranteeUsername(raw string) (string, bool) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || trimmed == "anonymous" || trimmed == "anyone" {
		return "anonymous", true
	}
	if trimmed == "default" {
		return "default", true
	}
	if d.Users == nil {
		return trimmed, false
	}
	u, found, err := d.Users.GetUser(trimmed)
	if err != nil || !found {
		return "", false
	}
	return u.Username, false
}

func mapRoleToMAPIRights(role string) uint32 {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "owner", "fullaccess", "full_access", "editor_owner":
		return mapi.RightsOwner
	case "publishingeditor", "publishing_editor":
		return mapi.RightsPublishingEditor
	case "editor", "write", "readwrite", "writer":
		return mapi.RightsEditor
	case "author":
		return mapi.RightsAuthor
	case "none":
		return mapi.RightsNone
	default:
		return mapi.RightsReviewer
	}
}

func (d *SyncWriterDeps) applyDelegatesAndSendAs(delegates []SourceDelegate) error {
	if len(delegates) == 0 {
		return nil
	}
	var validDelegates []string
	var validSendAs []string
	for _, del := range delegates {
		addr, special := d.resolveGranteeUsername(del.Email)
		if addr == "" || special {
			d.Report.addWarning(fmt.Sprintf("skipped delegate %q: user does not exist in hermEX", del.Email))
			continue
		}
		validDelegates = append(validDelegates, addr)
		if del.SendAs {
			validSendAs = append(validSendAs, addr)
		}
	}
	if d.Scope.DryRun {
		d.Report.PermissionsApplied += int64(len(validDelegates))
		return nil
	}
	return d.mergeDelegatesAndSendAs(validDelegates, validSendAs)
}

func (d *SyncWriterDeps) mergeDelegatesAndSendAs(delegates, sendAs []string) error {
	if len(delegates) > 0 {
		if err := d.Dst.UpdatePublicDelegates(func(cur []string) []string {
			return mergeUniqueLower(cur, delegates)
		}); err != nil {
			return err
		}
		d.Report.PermissionsApplied += int64(len(delegates))
	}
	if len(sendAs) > 0 {
		if err := d.Dst.SetSendAs(sendAs); err != nil {
			return err
		}
	}
	return nil
}

func mergeUniqueLower(cur, add []string) []string {
	out := slices.Clone(cur)
	seen := map[string]bool{}
	for _, s := range out {
		seen[strings.ToLower(strings.TrimSpace(s))] = true
	}
	for _, a := range add {
		norm := strings.ToLower(strings.TrimSpace(a))
		if norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}

func (d *SyncWriterDeps) writePublicFolderMessage(folderPath []string, rawMIME []byte, receivedAt time.Time, perms []SourcePermission) error {
	if !d.Scope.PublicFolders || d.PublicFolder == nil || d.DomainName == "" {
		return nil
	}
	d.Progress.TotalItems++
	if d.Scope.DryRun {
		d.Progress.CopiedItems++
		return nil
	}
	if err := d.PublicFolder.Provision(d.DomainName); err != nil {
		d.Progress.FailedItems++
		return err
	}
	fid, err := d.ensurePublicFolderChain(folderPath)
	if err != nil {
		d.Progress.FailedItems++
		return err
	}
	if err := d.appendPublicMessage(fid, rawMIME, receivedAt); err != nil {
		d.Progress.FailedItems++
		return err
	}
	d.applyPublicFolderGrants(fid, perms)
	d.Progress.CopiedItems++
	d.Report.PublicFoldersCopied++
	return nil
}

func (d *SyncWriterDeps) ensurePublicFolderChain(folderPath []string) (int64, error) {
	if len(folderPath) == 0 {
		folderPath = []string{"Migrated"}
	}
	var parentID *int64
	var curID int64
	for _, seg := range folderPath {
		name := strings.TrimSpace(seg)
		if name == "" {
			continue
		}
		existingID, found, err := d.findPublicSubfolder(parentID, name)
		if err != nil {
			return 0, err
		}
		if found {
			curID = existingID
			idCopy := curID
			parentID = &idCopy
			continue
		}
		curID, err = d.PublicFolder.CreateSubfolder(d.DomainName, parentID, name)
		if err != nil {
			return 0, err
		}
		idCopy := curID
		parentID = &idCopy
	}
	return curID, nil
}

func (d *SyncWriterDeps) findPublicSubfolder(parentID *int64, name string) (int64, bool, error) {
	all, err := d.PublicFolder.Folders(d.DomainName)
	if err != nil {
		return 0, false, err
	}
	for i := range all {
		f := all[i]
		if !sameParentPtr(f.ParentID, parentID) {
			continue
		}
		if strings.EqualFold(f.DisplayName, name) {
			return f.ID, true, nil
		}
	}
	return 0, false, nil
}

func sameParentPtr(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a != nil && b != nil {
		return *a == *b
	}
	return false
}

func (d *SyncWriterDeps) appendPublicMessage(fid int64, rawMIME []byte, receivedAt time.Time) error {
	if len(rawMIME) == 0 {
		return nil
	}
	st, err := d.PublicFolder.OpenForDomain(d.DomainName)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	ts := receivedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	info, err := st.AppendMessage(fid, rawMIME, ts, 0)
	if err != nil {
		return err
	}
	if info.ID <= 0 {
		return fmt.Errorf("publicfolder append returned invalid id %d", info.ID)
	}
	return nil
}

func (d *SyncWriterDeps) applyPublicFolderGrants(fid int64, perms []SourcePermission) {
	for i := range perms {
		username, special := d.resolveGranteeUsername(perms[i].Grantee)
		if username == "" && !special {
			d.Report.addWarning(fmt.Sprintf("skipped public folder grantee %q", perms[i].Grantee))
			continue
		}
		ch := buildPermissionChange(username, mapRoleToMAPIRights(perms[i].Role))
		if err := d.PublicFolder.Grant(d.DomainName, fid, ch); err != nil {
			d.Report.addWarning(fmt.Sprintf("public folder grant %q: %v", perms[i].Grantee, err))
		}
	}
}
