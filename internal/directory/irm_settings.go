package directory

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IRM policy constants and defaults.
const (
	// MaxActiveIRMTemplates caps the number of enabled IRM templates returned in
	// Exchange ActiveSync Settings > RightsManagementInformation responses per [MS-ASRM].
	MaxActiveIRMTemplates = 20

	// IRMExternalAllowHeaders allows IRM-protected messages to leave the server
	// with canonical X-Hermex-IRM-* policy headers attached.
	IRMExternalAllowHeaders = "allow_with_headers"
	// IRMExternalBlock rejects IRM-protected messages addressed to external domains.
	IRMExternalBlock = "block_external"

	// DefaultIRMWatermarkText is the global dynamic watermark template pattern.
	DefaultIRMWatermarkText = "{email} | {template} | {date}"
	// DefaultIRMWatermarkOpacity is the default watermark opacity percentage (5..50).
	DefaultIRMWatermarkOpacity = 14
	// MinIRMWatermarkOpacity is the lowest accepted watermark opacity percentage.
	MinIRMWatermarkOpacity = 5
	// MaxIRMWatermarkOpacity is the highest accepted watermark opacity percentage.
	MaxIRMWatermarkOpacity = 50

	// BuiltinDoNotForwardUUID is the standard Exchange ActiveSync "Do Not Forward"
	// template identifier per [MS-ASRM] section 2.2.2.19.2.
	BuiltinDoNotForwardUUID = "00000000-0000-0000-0000-000000000000"
)

// ErrBuiltinIRMTemplate is returned when callers attempt to delete a built-in IRM template.
var ErrBuiltinIRMTemplate = errors.New("directory: built-in IRM template cannot be deleted")

// IRMSettings holds system-wide Information Rights Management configuration.
type IRMSettings struct {
	Enabled             bool   `json:"enabled"`
	ExternalPolicy      string `json:"external_policy"`
	EnforceIMAPPOP3JMAP bool   `json:"enforce_imap_pop3_jmap"`
	WatermarkEnabled    bool   `json:"watermark_enabled"`
	WatermarkText       string `json:"watermark_text"`
	WatermarkOpacity    int    `json:"watermark_opacity"`
	UpdatedAt           int64  `json:"updated_at"`
}

// DefaultIRMSettings returns the default system-wide IRM configuration.
func DefaultIRMSettings() IRMSettings {
	return IRMSettings{
		Enabled:             false,
		ExternalPolicy:      IRMExternalAllowHeaders,
		EnforceIMAPPOP3JMAP: true,
		WatermarkEnabled:    true,
		WatermarkText:       DefaultIRMWatermarkText,
		WatermarkOpacity:    DefaultIRMWatermarkOpacity,
	}
}

// IRMTemplate defines one rights-management template advertised to ActiveSync,
// EWS, MAPI, and Webmail clients.
type IRMTemplate struct {
	ID                        int64  `json:"id"`
	TemplateUUID              string `json:"template_uuid"`
	Name                      string `json:"name"`
	Description               string `json:"description"`
	EditAllowed               bool   `json:"edit_allowed"`
	ReplyAllowed              bool   `json:"reply_allowed"`
	ReplyAllAllowed           bool   `json:"reply_all_allowed"`
	ForwardAllowed            bool   `json:"forward_allowed"`
	ModifyRecipientsAllowed   bool   `json:"modify_recipients_allowed"`
	ExtractAllowed            bool   `json:"extract_allowed"`
	PrintAllowed              bool   `json:"print_allowed"`
	ExportAllowed             bool   `json:"export_allowed"`
	ProgrammaticAccessAllowed bool   `json:"programmatic_access_allowed"`
	ContentExpiryDays         int    `json:"content_expiry_days"`
	WatermarkEnabled          bool   `json:"watermark_enabled"`
	WatermarkText             string `json:"watermark_text"`
	IsBuiltin                 bool   `json:"is_builtin"`
	Enabled                   bool   `json:"enabled"`
	CreatedAt                 int64  `json:"created_at"`
	UpdatedAt                 int64  `json:"updated_at"`
}

// GetIRMSettings reads the singleton system IRM settings row (id = 1).
func (d *SQLDirectory) GetIRMSettings() (IRMSettings, bool, error) {
	var s IRMSettings
	var enabled, enforceClassic, wmEnabled int
	err := d.db.QueryRow(
		`SELECT enabled, external_policy, enforce_imap_pop3_jmap,
		        watermark_enabled, watermark_text, watermark_opacity, updated_at
		   FROM irm_settings WHERE id = 1`,
	).Scan(
		&enabled, &s.ExternalPolicy, &enforceClassic,
		&wmEnabled, &s.WatermarkText, &s.WatermarkOpacity, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultIRMSettings(), false, nil
	}
	if err != nil {
		return IRMSettings{}, false, err
	}
	s.Enabled = enabled != 0
	s.EnforceIMAPPOP3JMAP = enforceClassic != 0
	s.WatermarkEnabled = wmEnabled != 0
	if s.ExternalPolicy == "" {
		s.ExternalPolicy = IRMExternalAllowHeaders
	}
	if s.WatermarkText == "" {
		s.WatermarkText = DefaultIRMWatermarkText
	}
	if s.WatermarkOpacity < MinIRMWatermarkOpacity || s.WatermarkOpacity > MaxIRMWatermarkOpacity {
		s.WatermarkOpacity = DefaultIRMWatermarkOpacity
	}
	return s, true, nil
}

// SetIRMSettings validates and persists the singleton system IRM settings row (id = 1).
func (d *SQLDirectory) SetIRMSettings(s IRMSettings) error {
	norm, err := normalizeIRMSettings(s)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO irm_settings
		   (id, enabled, external_policy, enforce_imap_pop3_jmap,
		    watermark_enabled, watermark_text, watermark_opacity, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   external_policy = VALUES(external_policy),
		   enforce_imap_pop3_jmap = VALUES(enforce_imap_pop3_jmap),
		   watermark_enabled = VALUES(watermark_enabled),
		   watermark_text = VALUES(watermark_text),
		   watermark_opacity = VALUES(watermark_opacity),
		   updated_at = VALUES(updated_at)`,
		boolToInt(norm.Enabled), norm.ExternalPolicy, boolToInt(norm.EnforceIMAPPOP3JMAP),
		boolToInt(norm.WatermarkEnabled), norm.WatermarkText, norm.WatermarkOpacity, now,
	)
	return err
}

func normalizeIRMSettings(s IRMSettings) (IRMSettings, error) {
	s.ExternalPolicy = strings.ToLower(strings.TrimSpace(s.ExternalPolicy))
	if s.ExternalPolicy == "" {
		s.ExternalPolicy = IRMExternalAllowHeaders
	}
	if s.ExternalPolicy != IRMExternalAllowHeaders && s.ExternalPolicy != IRMExternalBlock {
		return IRMSettings{}, fmt.Errorf("directory: invalid irm external_policy %q", s.ExternalPolicy)
	}
	s.WatermarkText = strings.TrimSpace(s.WatermarkText)
	if s.WatermarkText == "" {
		s.WatermarkText = DefaultIRMWatermarkText
	}
	if len(s.WatermarkText) > 255 || containsControlBreak(s.WatermarkText) {
		return IRMSettings{}, errors.New("directory: invalid irm watermark_text")
	}
	if s.WatermarkOpacity == 0 {
		s.WatermarkOpacity = DefaultIRMWatermarkOpacity
	}
	if s.WatermarkOpacity < MinIRMWatermarkOpacity || s.WatermarkOpacity > MaxIRMWatermarkOpacity {
		return IRMSettings{}, fmt.Errorf("directory: irm watermark_opacity must be between %d and %d", MinIRMWatermarkOpacity, MaxIRMWatermarkOpacity)
	}
	return s, nil
}

const irmTemplateSelectCols = `id, template_uuid, name, description,
	edit_allowed, reply_allowed, reply_all_allowed, forward_allowed,
	modify_recipients_allowed, extract_allowed, print_allowed, export_allowed,
	programmatic_access_allowed, content_expiry_days,
	watermark_enabled, watermark_text, is_builtin, enabled, created_at, updated_at`

// ListIRMTemplates returns all configured IRM templates ordered by id.
func (d *SQLDirectory) ListIRMTemplates() ([]IRMTemplate, error) {
	return d.queryIRMTemplates(`SELECT ` + irmTemplateSelectCols + ` FROM irm_templates ORDER BY id ASC`)
}

// ListEnabledIRMTemplates returns up to MaxActiveIRMTemplates enabled IRM
// templates ordered by id.
func (d *SQLDirectory) ListEnabledIRMTemplates() ([]IRMTemplate, error) {
	return d.queryIRMTemplates(fmt.Sprintf(`SELECT %s FROM irm_templates WHERE enabled = 1 ORDER BY id ASC LIMIT %d`, irmTemplateSelectCols, MaxActiveIRMTemplates))
}

func (d *SQLDirectory) queryIRMTemplates(query string, args ...any) (out []IRMTemplate, err error) {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		tpl, scanErr := scanIRMTemplate(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, tpl)
	}
	return out, rows.Err()
}

func scanIRMTemplate(sc rowScanner) (IRMTemplate, error) {
	var t IRMTemplate
	var edit, reply, replyAll, fwd, modRcpt, extract, prn, exp, prog, wmEn, builtin, en int
	err := sc.Scan(
		&t.ID, &t.TemplateUUID, &t.Name, &t.Description,
		&edit, &reply, &replyAll, &fwd, &modRcpt, &extract, &prn, &exp, &prog,
		&t.ContentExpiryDays, &wmEn, &t.WatermarkText, &builtin, &en, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		return IRMTemplate{}, err
	}
	t.EditAllowed = edit != 0
	t.ReplyAllowed = reply != 0
	t.ReplyAllAllowed = replyAll != 0
	t.ForwardAllowed = fwd != 0
	t.ModifyRecipientsAllowed = modRcpt != 0
	t.ExtractAllowed = extract != 0
	t.PrintAllowed = prn != 0
	t.ExportAllowed = exp != 0
	t.ProgrammaticAccessAllowed = prog != 0
	t.WatermarkEnabled = wmEn != 0
	t.IsBuiltin = builtin != 0
	t.Enabled = en != 0
	return t, nil
}

// GetIRMTemplate fetches one IRM template by numeric primary key.
func (d *SQLDirectory) GetIRMTemplate(id int64) (IRMTemplate, bool, error) {
	row := d.db.QueryRow(`SELECT `+irmTemplateSelectCols+` FROM irm_templates WHERE id = ?`, id)
	return scanSingleIRMTemplate(row)
}

// GetIRMTemplateByUUID fetches one IRM template by its TemplateUUID (case-insensitive).
func (d *SQLDirectory) GetIRMTemplateByUUID(uuid string) (IRMTemplate, bool, error) {
	clean := strings.TrimSpace(uuid)
	if clean == "" {
		return IRMTemplate{}, false, nil
	}
	row := d.db.QueryRow(`SELECT `+irmTemplateSelectCols+` FROM irm_templates WHERE LOWER(template_uuid) = LOWER(?)`, clean)
	return scanSingleIRMTemplate(row)
}

func scanSingleIRMTemplate(row *sql.Row) (IRMTemplate, bool, error) {
	tpl, err := scanIRMTemplate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return IRMTemplate{}, false, nil
	}
	if err != nil {
		return IRMTemplate{}, false, err
	}
	return tpl, true, nil
}

// CreateIRMTemplate validates and inserts a new IRM template, generating a UUID
// if TemplateUUID is empty and enforcing MaxActiveIRMTemplates when enabled.
func (d *SQLDirectory) CreateIRMTemplate(t IRMTemplate) (int64, error) {
	norm, err := normalizeIRMTemplate(t)
	if err != nil {
		return 0, err
	}
	if norm.TemplateUUID == "" {
		u, genErr := newIRMUUID()
		if genErr != nil {
			return 0, genErr
		}
		norm.TemplateUUID = u
	}
	if norm.Enabled {
		if err := d.checkEnabledIRMTemplateQuota(0); err != nil {
			return 0, err
		}
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO irm_templates
		   (template_uuid, name, description,
		    edit_allowed, reply_allowed, reply_all_allowed, forward_allowed,
		    modify_recipients_allowed, extract_allowed, print_allowed, export_allowed,
		    programmatic_access_allowed, content_expiry_days,
		    watermark_enabled, watermark_text, is_builtin, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
		norm.TemplateUUID, norm.Name, norm.Description,
		boolToInt(norm.EditAllowed), boolToInt(norm.ReplyAllowed), boolToInt(norm.ReplyAllAllowed),
		boolToInt(norm.ForwardAllowed), boolToInt(norm.ModifyRecipientsAllowed), boolToInt(norm.ExtractAllowed),
		boolToInt(norm.PrintAllowed), boolToInt(norm.ExportAllowed), boolToInt(norm.ProgrammaticAccessAllowed),
		norm.ContentExpiryDays, boolToInt(norm.WatermarkEnabled), norm.WatermarkText,
		boolToInt(norm.Enabled), now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *SQLDirectory) prepareIRMTemplateUpdate(t IRMTemplate) (IRMTemplate, bool, error) {
	if t.ID <= 0 {
		return IRMTemplate{}, false, errors.New("directory: irm template id must be positive")
	}
	norm, err := normalizeIRMTemplate(t)
	if err != nil {
		return IRMTemplate{}, false, err
	}
	cur, found, err := d.GetIRMTemplate(norm.ID)
	if err != nil || !found {
		return IRMTemplate{}, false, err
	}
	if cur.IsBuiltin {
		norm.TemplateUUID = cur.TemplateUUID
		norm.IsBuiltin = true
	} else if norm.TemplateUUID == "" {
		norm.TemplateUUID = cur.TemplateUUID
	}
	if norm.Enabled && !cur.Enabled {
		if qErr := d.checkEnabledIRMTemplateQuota(norm.ID); qErr != nil {
			return IRMTemplate{}, false, qErr
		}
	}
	return norm, true, nil
}

// UpdateIRMTemplate updates an existing IRM template, enforcing template limits.
func (d *SQLDirectory) UpdateIRMTemplate(t IRMTemplate) (bool, error) {
	norm, found, err := d.prepareIRMTemplateUpdate(t)
	if err != nil || !found {
		return false, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE irm_templates SET
		   template_uuid = ?, name = ?, description = ?,
		   edit_allowed = ?, reply_allowed = ?, reply_all_allowed = ?, forward_allowed = ?,
		   modify_recipients_allowed = ?, extract_allowed = ?, print_allowed = ?, export_allowed = ?,
		   programmatic_access_allowed = ?, content_expiry_days = ?,
		   watermark_enabled = ?, watermark_text = ?, enabled = ?, updated_at = ?
		 WHERE id = ?`,
		norm.TemplateUUID, norm.Name, norm.Description,
		boolToInt(norm.EditAllowed), boolToInt(norm.ReplyAllowed), boolToInt(norm.ReplyAllAllowed),
		boolToInt(norm.ForwardAllowed), boolToInt(norm.ModifyRecipientsAllowed), boolToInt(norm.ExtractAllowed),
		boolToInt(norm.PrintAllowed), boolToInt(norm.ExportAllowed), boolToInt(norm.ProgrammaticAccessAllowed),
		norm.ContentExpiryDays, boolToInt(norm.WatermarkEnabled), norm.WatermarkText,
		boolToInt(norm.Enabled), now, norm.ID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0 || err == nil, err
}

// DeleteIRMTemplate removes one non-built-in IRM template by id.
func (d *SQLDirectory) DeleteIRMTemplate(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	cur, found, err := d.GetIRMTemplate(id)
	if err != nil || !found {
		return false, err
	}
	if cur.IsBuiltin {
		return false, ErrBuiltinIRMTemplate
	}
	res, err := d.db.Exec(`DELETE FROM irm_templates WHERE id = ? AND is_builtin = 0`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (d *SQLDirectory) checkEnabledIRMTemplateQuota(excludeID int64) error {
	var count int
	err := d.db.QueryRow(
		`SELECT COUNT(*) FROM irm_templates WHERE enabled = 1 AND id <> ?`, excludeID,
	).Scan(&count)
	if err != nil {
		return err
	}
	if count >= MaxActiveIRMTemplates {
		return fmt.Errorf("directory: maximum %d enabled IRM templates reached", MaxActiveIRMTemplates)
	}
	return nil
}

func normalizeIRMTemplate(t IRMTemplate) (IRMTemplate, error) {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return IRMTemplate{}, errors.New("directory: irm template name cannot be empty")
	}
	if len(t.Name) > 255 {
		return IRMTemplate{}, errors.New("directory: irm template name exceeds 255 characters")
	}
	t.Description = strings.TrimSpace(t.Description)
	if t.ContentExpiryDays < 0 {
		return IRMTemplate{}, errors.New("directory: irm content_expiry_days cannot be negative")
	}
	t.WatermarkText = strings.TrimSpace(t.WatermarkText)
	if len(t.WatermarkText) > 255 || containsControlBreak(t.WatermarkText) {
		return IRMTemplate{}, errors.New("directory: invalid irm watermark_text")
	}
	t.TemplateUUID = strings.TrimSpace(t.TemplateUUID)
	if t.TemplateUUID != "" && !validIRMUUID(t.TemplateUUID) {
		return IRMTemplate{}, errors.New("directory: invalid irm template_uuid")
	}
	return t, nil
}

// ValidIRMUUID reports whether s is a valid IRM template identifier string.
func ValidIRMUUID(s string) bool {
	return validIRMUUID(strings.TrimSpace(s))
}

func isASCIIHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func validIRMUUID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isASCIIHexByte(c) && c != '-' {
			return false
		}
	}
	return true
}

func newIRMUUID() (string, error) {
	var b [16]byte
	if n, err := rand.Read(b[:]); err != nil || n != len(b) {
		if err != nil {
			return "", err
		}
		return "", errors.New("directory: short random read")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
