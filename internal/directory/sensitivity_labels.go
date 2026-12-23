package directory

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Sensitivity label encryption and external-delivery policy constants.
const (
	SensitivityEncryptNone      = "none"
	SensitivityEncryptPreferred = "preferred"
	SensitivityEncryptRequired  = "required"

	SensitivityExternalAllow          = "allow"
	SensitivityExternalWarn           = "warn"
	SensitivityExternalRequireEncrypt = "require_encrypt"
	SensitivityExternalBlock          = "block"

	BuiltinLabelPublicUUID               = "11111111-1111-4111-8111-000000000001"
	BuiltinLabelInternalUUID             = "11111111-1111-4111-8111-000000000002"
	BuiltinLabelConfidentialUUID         = "11111111-1111-4111-8111-000000000003"
	BuiltinLabelStrictlyConfidentialUUID = "11111111-1111-4111-8111-000000000004"
)

// ErrBuiltinSensitivityLabel prevents deleting system-seeded labels.
var ErrBuiltinSensitivityLabel = errors.New("directory: built-in sensitivity label cannot be deleted")

// SensitivityLabelSettings stores singleton classification policy settings.
type SensitivityLabelSettings struct {
	Enabled            bool   `json:"enabled"`
	RequireLabel       bool   `json:"require_label"`
	DefaultLabelID     string `json:"default_label_id"`
	AutoEncryptEnabled bool   `json:"auto_encrypt_enabled"`
	UpdatedAt          int64  `json:"updated_at"`
}

// SensitivityLabel defines one enterprise data classification label.
type SensitivityLabel struct {
	ID               int64  `json:"id"`
	LabelUUID        string `json:"label_uuid"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Level            int    `json:"level"`
	Color            string `json:"color"`
	MAPISensitivity  int    `json:"mapi_sensitivity"`
	IRMTemplateUUID  string `json:"irm_template_uuid"`
	AutoEncryptMode  string `json:"auto_encrypt_mode"`
	WatermarkEnabled bool   `json:"watermark_enabled"`
	WatermarkText    string `json:"watermark_text"`
	ExternalPolicy   string `json:"external_policy"`
	IsBuiltin        bool   `json:"is_builtin"`
	Enabled          bool   `json:"enabled"`
	SortOrder        int    `json:"sort_order"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
}

// DefaultSensitivityLabelSettings returns safe default classification settings.
func DefaultSensitivityLabelSettings() SensitivityLabelSettings {
	return SensitivityLabelSettings{
		Enabled:            true,
		RequireLabel:       false,
		DefaultLabelID:     "",
		AutoEncryptEnabled: true,
	}
}

// ValidateSensitivityLabel validates label fields and policy enums.
func ValidateSensitivityLabel(l SensitivityLabel) error {
	if err := validateSensitivityText(l); err != nil {
		return err
	}
	if l.Level < 0 || l.Level > 10 {
		return errors.New("level must be 0..10")
	}
	if l.MAPISensitivity < 0 || l.MAPISensitivity > 3 {
		return errors.New("mapi_sensitivity must be 0..3")
	}
	return validateSensitivityPolicy(l)
}

func validateSensitivityText(l SensitivityLabel) error {
	name := strings.TrimSpace(l.Name)
	if name == "" || len([]rune(name)) > 128 {
		return errors.New("name must be 1..128 characters")
	}
	if anyControlBreak(l.Name, l.Description, l.WatermarkText, l.Color, l.LabelUUID, l.IRMTemplateUUID) {
		return errors.New("label text fields cannot contain control characters")
	}
	return nil
}

func validateSensitivityPolicy(l SensitivityLabel) error {
	if !validEncryptMode(l.AutoEncryptMode) {
		return fmt.Errorf("invalid auto_encrypt_mode %q", l.AutoEncryptMode)
	}
	if !validExternalPolicy(l.ExternalPolicy) {
		return fmt.Errorf("invalid external_policy %q", l.ExternalPolicy)
	}
	if l.Color != "" && !validHexColor(l.Color) {
		return fmt.Errorf("invalid hex color %q", l.Color)
	}
	return nil
}

func validEncryptMode(mode string) bool {
	switch mode {
	case SensitivityEncryptNone, SensitivityEncryptPreferred, SensitivityEncryptRequired:
		return true
	}
	return false
}

func validExternalPolicy(p string) bool {
	switch p {
	case SensitivityExternalAllow, SensitivityExternalWarn, SensitivityExternalRequireEncrypt, SensitivityExternalBlock:
		return true
	}
	return false
}

func validHexColor(c string) bool {
	if len(c) != 7 || c[0] != '#' {
		return false
	}
	for i := 1; i < len(c); i++ {
		ch := c[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return false
		}
	}
	return true
}

func normalizeSensitivityLabel(l SensitivityLabel) SensitivityLabel {
	l.Name = strings.TrimSpace(l.Name)
	l.Description = strings.TrimSpace(l.Description)
	l.LabelUUID = strings.ToLower(strings.TrimSpace(l.LabelUUID))
	l.IRMTemplateUUID = strings.ToLower(strings.TrimSpace(l.IRMTemplateUUID))
	l.WatermarkText = strings.TrimSpace(l.WatermarkText)
	if l.Color == "" {
		l.Color = "#2563eb"
	}
	if l.AutoEncryptMode == "" {
		l.AutoEncryptMode = SensitivityEncryptNone
	}
	if l.ExternalPolicy == "" {
		l.ExternalPolicy = SensitivityExternalAllow
	}
	return l
}

// GetSensitivityLabelSettings loads the singleton classification settings row.
func (d *SQLDirectory) GetSensitivityLabelSettings() (SensitivityLabelSettings, bool, error) {
	var s SensitivityLabelSettings
	err := d.db.QueryRow(`
		SELECT enabled, require_label, default_label_id, auto_encrypt_enabled, updated_at
		  FROM sensitivity_label_settings WHERE id = 1`,
	).Scan(&s.Enabled, &s.RequireLabel, &s.DefaultLabelID, &s.AutoEncryptEnabled, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSensitivityLabelSettings(), false, nil
	}
	if err != nil {
		return SensitivityLabelSettings{}, false, err
	}
	return s, true, nil
}

// SetSensitivityLabelSettings validates and persists singleton classification settings.
func (d *SQLDirectory) SetSensitivityLabelSettings(s SensitivityLabelSettings) error {
	s.DefaultLabelID = strings.ToLower(strings.TrimSpace(s.DefaultLabelID))
	if s.DefaultLabelID != "" {
		if _, ok, err := d.GetSensitivityLabelByUUID(s.DefaultLabelID); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("default_label_id %q not found", s.DefaultLabelID)
		}
	}
	now := time.Now().UTC().Unix()
	_, err := d.db.Exec(`
		INSERT INTO sensitivity_label_settings (id, enabled, require_label, default_label_id, auto_encrypt_enabled, updated_at)
		VALUES (1, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			require_label = VALUES(require_label),
			default_label_id = VALUES(default_label_id),
			auto_encrypt_enabled = VALUES(auto_encrypt_enabled),
			updated_at = VALUES(updated_at)`,
		s.Enabled, s.RequireLabel, s.DefaultLabelID, s.AutoEncryptEnabled, now)
	return err
}

// ListSensitivityLabels returns all sensitivity labels ordered by sort_order, level, id.
func (d *SQLDirectory) ListSensitivityLabels() ([]SensitivityLabel, error) {
	return d.querySensitivityLabels(false)
}

// ListEnabledSensitivityLabels returns active sensitivity labels ordered for pickers.
func (d *SQLDirectory) ListEnabledSensitivityLabels() ([]SensitivityLabel, error) {
	return d.querySensitivityLabels(true)
}

func (d *SQLDirectory) querySensitivityLabels(onlyEnabled bool) (out []SensitivityLabel, err error) {
	q := `SELECT id, label_uuid, name, description, level, color, mapi_sensitivity,
	             irm_template_uuid, auto_encrypt_mode, watermark_enabled, watermark_text,
	             external_policy, is_builtin, enabled, sort_order, created_at, updated_at
	        FROM sensitivity_labels`
	if onlyEnabled {
		q += ` WHERE enabled = 1`
	}
	q += ` ORDER BY sort_order ASC, level ASC, id ASC`
	rows, err := d.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SensitivityLabel{}
	for rows.Next() {
		l, scanErr := scanSensitivityLabel(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func scanSensitivityLabel(s rowScanner) (SensitivityLabel, error) {
	var l SensitivityLabel
	err := s.Scan(
		&l.ID, &l.LabelUUID, &l.Name, &l.Description, &l.Level, &l.Color, &l.MAPISensitivity,
		&l.IRMTemplateUUID, &l.AutoEncryptMode, &l.WatermarkEnabled, &l.WatermarkText,
		&l.ExternalPolicy, &l.IsBuiltin, &l.Enabled, &l.SortOrder, &l.CreatedAt, &l.UpdatedAt,
	)
	return l, err
}

// GetSensitivityLabel fetches one label by numeric ID.
func (d *SQLDirectory) GetSensitivityLabel(id int64) (SensitivityLabel, bool, error) {
	row := d.db.QueryRow(`
		SELECT id, label_uuid, name, description, level, color, mapi_sensitivity,
		       irm_template_uuid, auto_encrypt_mode, watermark_enabled, watermark_text,
		       external_policy, is_builtin, enabled, sort_order, created_at, updated_at
		  FROM sensitivity_labels WHERE id = ?`, id)
	l, err := scanSensitivityLabel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SensitivityLabel{}, false, nil
	}
	if err != nil {
		return SensitivityLabel{}, false, err
	}
	return l, true, nil
}

// GetSensitivityLabelByUUID fetches one label by UUID (case-insensitive).
func (d *SQLDirectory) GetSensitivityLabelByUUID(uuid string) (SensitivityLabel, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(uuid))
	if clean == "" {
		return SensitivityLabel{}, false, nil
	}
	row := d.db.QueryRow(`
		SELECT id, label_uuid, name, description, level, color, mapi_sensitivity,
		       irm_template_uuid, auto_encrypt_mode, watermark_enabled, watermark_text,
		       external_policy, is_builtin, enabled, sort_order, created_at, updated_at
		  FROM sensitivity_labels WHERE label_uuid = ?`, clean)
	l, err := scanSensitivityLabel(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SensitivityLabel{}, false, nil
	}
	if err != nil {
		return SensitivityLabel{}, false, err
	}
	return l, true, nil
}

// CreateSensitivityLabel creates a custom sensitivity label and assigns a UUID if omitted.
func (d *SQLDirectory) CreateSensitivityLabel(in SensitivityLabel) (SensitivityLabel, error) {
	l := normalizeSensitivityLabel(in)
	if l.LabelUUID == "" {
		u, err := newLabelUUIDv4()
		if err != nil {
			return SensitivityLabel{}, err
		}
		l.LabelUUID = u
	}
	if err := ValidateSensitivityLabel(l); err != nil {
		return SensitivityLabel{}, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(`
		INSERT INTO sensitivity_labels (
			label_uuid, name, description, level, color, mapi_sensitivity,
			irm_template_uuid, auto_encrypt_mode, watermark_enabled, watermark_text,
			external_policy, is_builtin, enabled, sort_order, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
		l.LabelUUID, l.Name, l.Description, l.Level, l.Color, l.MAPISensitivity,
		l.IRMTemplateUUID, l.AutoEncryptMode, l.WatermarkEnabled, l.WatermarkText,
		l.ExternalPolicy, l.Enabled, l.SortOrder, now, now)
	if err != nil {
		return SensitivityLabel{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SensitivityLabel{}, err
	}
	saved, _, err := d.GetSensitivityLabel(id)
	return saved, err
}

// UpdateSensitivityLabel updates an existing label's metadata, priority, and policy.
func (d *SQLDirectory) UpdateSensitivityLabel(in SensitivityLabel) (SensitivityLabel, bool, error) {
	if in.ID <= 0 {
		return SensitivityLabel{}, false, errors.New("label id must be positive")
	}
	l := normalizeSensitivityLabel(in)
	if err := ValidateSensitivityLabel(l); err != nil {
		return SensitivityLabel{}, false, err
	}
	now := time.Now().UTC().Unix()
	res, err := d.db.Exec(`
		UPDATE sensitivity_labels
		   SET name = ?, description = ?, level = ?, color = ?, mapi_sensitivity = ?,
		       irm_template_uuid = ?, auto_encrypt_mode = ?, watermark_enabled = ?,
		       watermark_text = ?, external_policy = ?, enabled = ?, sort_order = ?, updated_at = ?
		 WHERE id = ?`,
		l.Name, l.Description, l.Level, l.Color, l.MAPISensitivity,
		l.IRMTemplateUUID, l.AutoEncryptMode, l.WatermarkEnabled,
		l.WatermarkText, l.ExternalPolicy, l.Enabled, l.SortOrder, now, l.ID)
	if err != nil {
		return SensitivityLabel{}, false, err
	}
	if _, err := res.RowsAffected(); err != nil {
		return SensitivityLabel{}, false, err
	}
	return d.GetSensitivityLabel(l.ID)
}

// DeleteSensitivityLabel removes a non-builtin sensitivity label by ID.
func (d *SQLDirectory) DeleteSensitivityLabel(id int64) (bool, error) {
	cur, found, err := d.GetSensitivityLabel(id)
	if err != nil || !found {
		return false, err
	}
	if cur.IsBuiltin {
		return false, ErrBuiltinSensitivityLabel
	}
	res, err := d.db.Exec(`DELETE FROM sensitivity_labels WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func newLabelUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
