package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Canonical mailbox audit action names stored in audit_events (category = "mailbox").
const (
	MailboxAuditActionRead         = "mailbox.read"
	MailboxAuditActionMove         = "mailbox.move"
	MailboxAuditActionDelete       = "mailbox.delete"
	MailboxAuditActionExport       = "mailbox.export"
	MailboxAuditActionSendAs       = "mailbox.send_as"
	MailboxAuditActionSendOnBehalf = "mailbox.send_on_behalf"

	maxAuditSubjectLen = 256
	maxAuditFieldLen   = 512
)

// MailboxAuditSettings configures which mailbox access events are recorded into audit_events.
type MailboxAuditSettings struct {
	Enabled        bool  `json:"enabled"`
	DelegateRead   bool  `json:"delegate_read"`
	DelegateMove   bool  `json:"delegate_move"`
	DelegateDelete bool  `json:"delegate_delete"`
	DelegateExport bool  `json:"delegate_export"`
	DelegateSend   bool  `json:"delegate_send"`
	AdminAccess    bool  `json:"admin_access"`
	OwnerAccess    bool  `json:"owner_access"`
	OwnerRead      bool  `json:"owner_read"`
	OwnerMove      bool  `json:"owner_move"`
	OwnerDelete    bool  `json:"owner_delete"`
	OwnerExport    bool  `json:"owner_export"`
	UpdatedAt      int64 `json:"updated_at"`
}

// MailboxAuditEntry is an AuditEvent enriched with parsed mailbox action metadata.
type MailboxAuditEntry struct {
	AuditEvent
	MessageID   string `json:"message_id,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Folder      string `json:"folder,omitempty"`
	Destination string `json:"destination,omitempty"`
	Format      string `json:"format,omitempty"`
	Count       int    `json:"count,omitempty"`
}

// MailboxAuditSettingsProvider optionally exposes live mailbox audit settings.
type MailboxAuditSettingsProvider interface {
	GetMailboxAuditSettings() (MailboxAuditSettings, bool, error)
}

// DefaultMailboxAuditSettings returns the recommended defaults: delegate and admin
// access enabled, owner access disabled to avoid high-volume noise.
func DefaultMailboxAuditSettings() MailboxAuditSettings {
	return MailboxAuditSettings{
		Enabled:        true,
		DelegateRead:   true,
		DelegateMove:   true,
		DelegateDelete: true,
		DelegateExport: true,
		DelegateSend:   true,
		AdminAccess:    true,
	}
}

// ShouldRecord reports whether an event for actorType and action is enabled.
func (s MailboxAuditSettings) ShouldRecord(actorType, action string) bool {
	if !s.Enabled {
		return false
	}
	switch actorType {
	case AuditActorAdmin, AuditActorImpersonation:
		return s.AdminAccess
	case AuditActorOwner:
		return s.ownerActionEnabled(action)
	default:
		return s.delegateActionEnabled(action)
	}
}

func (s MailboxAuditSettings) ownerActionEnabled(action string) bool {
	if !s.OwnerAccess {
		return false
	}
	switch action {
	case MailboxAuditActionRead:
		return s.OwnerRead
	case MailboxAuditActionMove:
		return s.OwnerMove
	case MailboxAuditActionDelete:
		return s.OwnerDelete
	case MailboxAuditActionExport:
		return s.OwnerExport
	default:
		return false
	}
}

func (s MailboxAuditSettings) delegateActionEnabled(action string) bool {
	switch action {
	case MailboxAuditActionRead, "mailbox.delegate_read":
		return s.DelegateRead
	case MailboxAuditActionMove:
		return s.DelegateMove
	case MailboxAuditActionDelete:
		return s.DelegateDelete
	case MailboxAuditActionExport:
		return s.DelegateExport
	case MailboxAuditActionSendAs, MailboxAuditActionSendOnBehalf:
		return s.DelegateSend
	default:
		return true
	}
}

// GetMailboxAuditSettings reads the global mailbox_audit_settings singleton.
func (d *SQLDirectory) GetMailboxAuditSettings() (MailboxAuditSettings, bool, error) {
	var s MailboxAuditSettings
	var en, dr, dm, dd, de, ds, aa, oa, or, om, od, oe int
	err := d.db.QueryRow(
		`SELECT enabled, delegate_read, delegate_move, delegate_delete, delegate_export,
		        delegate_send, admin_access, owner_access, owner_read, owner_move,
		        owner_delete, owner_export, updated_at
		   FROM mailbox_audit_settings WHERE id = 1`,
	).Scan(&en, &dr, &dm, &dd, &de, &ds, &aa, &oa, &or, &om, &od, &oe, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMailboxAuditSettings(), false, nil
	}
	if err != nil {
		return MailboxAuditSettings{}, false, err
	}
	s.Enabled = en != 0
	s.DelegateRead = dr != 0
	s.DelegateMove = dm != 0
	s.DelegateDelete = dd != 0
	s.DelegateExport = de != 0
	s.DelegateSend = ds != 0
	s.AdminAccess = aa != 0
	s.OwnerAccess = oa != 0
	s.OwnerRead = or != 0
	s.OwnerMove = om != 0
	s.OwnerDelete = od != 0
	s.OwnerExport = oe != 0
	return s, true, nil
}

// SetMailboxAuditSettings persists the global mailbox_audit_settings singleton.
func (d *SQLDirectory) SetMailboxAuditSettings(s MailboxAuditSettings) error {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO mailbox_audit_settings (
			id, enabled, delegate_read, delegate_move, delegate_delete,
			delegate_export, delegate_send, admin_access,
			owner_access, owner_read, owner_move, owner_delete, owner_export, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			delegate_read = VALUES(delegate_read),
			delegate_move = VALUES(delegate_move),
			delegate_delete = VALUES(delegate_delete),
			delegate_export = VALUES(delegate_export),
			delegate_send = VALUES(delegate_send),
			admin_access = VALUES(admin_access),
			owner_access = VALUES(owner_access),
			owner_read = VALUES(owner_read),
			owner_move = VALUES(owner_move),
			owner_delete = VALUES(owner_delete),
			owner_export = VALUES(owner_export),
			updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), boolToInt(s.DelegateRead), boolToInt(s.DelegateMove),
		boolToInt(s.DelegateDelete), boolToInt(s.DelegateExport), boolToInt(s.DelegateSend),
		boolToInt(s.AdminAccess), boolToInt(s.OwnerAccess), boolToInt(s.OwnerRead),
		boolToInt(s.OwnerMove), boolToInt(s.OwnerDelete), boolToInt(s.OwnerExport), now,
	)
	if err == nil && res == nil {
		return errors.New("directory: unexpected nil exec result")
	}
	return err
}

// ShouldRecordMailboxAudit checks live policy when accounts provides settings.
// Lookup errors fail open so security audit records are not silently dropped.
func ShouldRecordMailboxAudit(accounts any, actorType, action string) bool {
	prov, ok := accounts.(MailboxAuditSettingsProvider)
	if !ok {
		return DefaultMailboxAuditSettings().ShouldRecord(actorType, action)
	}
	cfg, _, err := prov.GetMailboxAuditSettings()
	if err != nil {
		return DefaultMailboxAuditSettings().ShouldRecord(actorType, action)
	}
	return cfg.ShouldRecord(actorType, action)
}

// SanitizeMailboxAuditDetails strips forbidden body/secret keys and truncates strings.
func SanitizeMailboxAuditDetails(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isForbiddenMailboxAuditKey(k) {
			continue
		}
		out[k] = clampMailboxAuditVal(k, v)
	}
	return out
}

func isForbiddenMailboxAuditKey(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "body", "html", "text", "raw", "eml", "content", "password", "token", "secret", "authorization":
		return true
	}
	return false
}

func clampMailboxAuditVal(k string, v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
	limit := maxAuditFieldLen
	if strings.EqualFold(k, "subject") {
		limit = maxAuditSubjectLen
	}
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

// RecordMailboxAudit enforces mailbox_audit_settings (always logging denied outcomes),
// strips body/secret fields, fills domain/org scope, and appends to audit_events.
func RecordMailboxAudit(accounts any, ev AuditEvent, details map[string]any, scopeAddr string) (bool, error) {
	if ev.Category == "" {
		ev.Category = "mailbox"
	}
	if ev.TargetType == "" {
		ev.TargetType = "mailbox"
	}
	if ev.ActorType == "" {
		ev.ActorType = AuditActorDelegate
	}
	if ev.Outcome == "" {
		ev.Outcome = AuditOutcomeSuccess
	}
	if ev.Outcome != AuditOutcomeDenied && !ShouldRecordMailboxAudit(accounts, ev.ActorType, ev.Action) {
		return false, nil
	}
	clean := SanitizeMailboxAuditDetails(details)
	raw, err := json.Marshal(clean)
	if err != nil {
		raw = []byte("{}")
	}
	ev.DetailsJSON = string(raw)
	if scopeAddr == "" {
		scopeAddr = ev.Target
	}
	return RecordScopedAudit(accounts, ev, scopeAddr)
}

// ListMailboxAuditEntries queries audit_events restricted to category="mailbox"
// and projects message metadata fields out of details_json.
func (d *SQLDirectory) ListMailboxAuditEntries(f AuditFilter) ([]MailboxAuditEntry, int, error) {
	f.Category = "mailbox"
	items, total, err := d.ListAuditEvents(f)
	if err != nil {
		return nil, 0, err
	}
	out := make([]MailboxAuditEntry, 0, len(items))
	for i := range items {
		out = append(out, EnrichMailboxAuditEntry(items[i]))
	}
	return out, total, nil
}

// EnrichMailboxAuditEntry extracts structured mailbox metadata from DetailsJSON.
func EnrichMailboxAuditEntry(ev AuditEvent) MailboxAuditEntry {
	entry := MailboxAuditEntry{AuditEvent: ev}
	if ev.DetailsJSON == "" || ev.DetailsJSON == "{}" {
		return entry
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(ev.DetailsJSON), &m); err != nil {
		return entry
	}
	entry.MessageID = stringFromMap(m, "message_id")
	entry.Subject = stringFromMap(m, "subject")
	entry.Folder = stringFromMap(m, "folder")
	entry.Destination = stringFromMap(m, "destination")
	entry.Format = stringFromMap(m, "format")
	if raw, ok := m["count"].(float64); ok && raw > 0 {
		entry.Count = int(raw)
	}
	return entry
}

func stringFromMap(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}
