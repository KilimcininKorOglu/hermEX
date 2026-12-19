package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Policy bounds for server-side document preview and ONLYOFFICE integration.
const (
	DefaultDocPreviewMaxBytes     = 10 << 20
	MinDocPreviewMaxBytes         = 1 << 20
	MaxDocPreviewMaxBytes         = 50 << 20
	DefaultDocPreviewMaxCodeLines = 2000
	MinDocPreviewMaxCodeLines     = 50
	MaxDocPreviewMaxCodeLines     = 20000
	MaxDocPreviewURLLen           = 512
	MaxDocPreviewJWTSecretLen     = 512
)

// DocumentPreviewSettings stores global operator controls for Webmail document
// previewing, format group toggles, and optional external ONLYOFFICE Docs settings.
type DocumentPreviewSettings struct {
	Enabled                  bool   `json:"enabled"`
	MaxFileBytes             int    `json:"max_file_bytes"`
	AllowPDF                 bool   `json:"allow_pdf"`
	AllowOffice              bool   `json:"allow_office"`
	AllowEML                 bool   `json:"allow_eml"`
	AllowCalendarContact     bool   `json:"allow_calendar_contact"`
	AllowCode                bool   `json:"allow_code"`
	AllowImages              bool   `json:"allow_images"`
	MaxCodeLines             int    `json:"max_code_lines"`
	OnlyOfficeEnabled        bool   `json:"onlyoffice_enabled"`
	OnlyOfficeURL            string `json:"onlyoffice_url"`
	OnlyOfficeJWTSecret      string `json:"-"`
	OnlyOfficeJWTSecretSet   bool   `json:"onlyoffice_jwt_secret_set"`
	OnlyOfficePublicBaseURL  string `json:"onlyoffice_public_base_url"`
	OnlyOfficeAllowInternal  bool   `json:"onlyoffice_allow_internal"`
	UpdatedAt                int64  `json:"updated_at"`
	OnlyOfficeJWTSecretInput string `json:"onlyoffice_jwt_secret,omitempty"`
	ClearOnlyOfficeJWTSecret bool   `json:"clear_onlyoffice_jwt_secret,omitempty"`
}

// DefaultDocumentPreviewSettings returns the built-in pure-Go preview defaults.
func DefaultDocumentPreviewSettings() DocumentPreviewSettings {
	return DocumentPreviewSettings{
		Enabled:                 true,
		MaxFileBytes:            DefaultDocPreviewMaxBytes,
		AllowPDF:                true,
		AllowOffice:             true,
		AllowEML:                true,
		AllowCalendarContact:    true,
		AllowCode:               true,
		AllowImages:             true,
		MaxCodeLines:            DefaultDocPreviewMaxCodeLines,
		OnlyOfficeEnabled:       false,
		OnlyOfficeAllowInternal: false,
	}
}

// Redacted returns a copy safe for API, CLI, and MCP responses without secret material.
func (s DocumentPreviewSettings) Redacted() DocumentPreviewSettings {
	s.OnlyOfficeJWTSecretSet = s.OnlyOfficeJWTSecretSet || s.OnlyOfficeJWTSecret != ""
	s.OnlyOfficeJWTSecret = ""
	s.OnlyOfficeJWTSecretInput = ""
	s.ClearOnlyOfficeJWTSecret = false
	return s
}

// ValidateDocumentPreviewSettings checks bounds and URL syntax for document preview policy.
func ValidateDocumentPreviewSettings(s DocumentPreviewSettings) error {
	if s.MaxFileBytes < MinDocPreviewMaxBytes || s.MaxFileBytes > MaxDocPreviewMaxBytes {
		return fmt.Errorf("directory: max_file_bytes must be between %d and %d", MinDocPreviewMaxBytes, MaxDocPreviewMaxBytes)
	}
	if s.MaxCodeLines < MinDocPreviewMaxCodeLines || s.MaxCodeLines > MaxDocPreviewMaxCodeLines {
		return fmt.Errorf("directory: max_code_lines must be between %d and %d", MinDocPreviewMaxCodeLines, MaxDocPreviewMaxCodeLines)
	}
	return validateDocPreviewOnlyOffice(s)
}

func validateDocPreviewOnlyOffice(s DocumentPreviewSettings) error {
	if err := validateDocPreviewURL("onlyoffice_url", s.OnlyOfficeURL); err != nil {
		return err
	}
	if err := validateDocPreviewURL("onlyoffice_public_base_url", s.OnlyOfficePublicBaseURL); err != nil {
		return err
	}
	if s.OnlyOfficeEnabled && strings.TrimSpace(s.OnlyOfficeURL) == "" {
		return errors.New("directory: onlyoffice_url is required when onlyoffice_enabled is true")
	}
	secret := s.OnlyOfficeJWTSecretInput
	if secret == "" {
		secret = s.OnlyOfficeJWTSecret
	}
	if len(secret) > MaxDocPreviewJWTSecretLen {
		return fmt.Errorf("directory: onlyoffice_jwt_secret exceeds %d bytes", MaxDocPreviewJWTSecretLen)
	}
	return nil
}

func validateDocPreviewURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if len(trimmed) > MaxDocPreviewURLLen || strings.ContainsAny(trimmed, " \t\r\n") {
		return fmt.Errorf("directory: invalid %s", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("directory: %s must be an http:// or https:// URL", field)
	}
	return nil
}

// GetDocumentPreviewSettings reads the global document preview policy row,
// unwrapping the stored ONLYOFFICE JWT secret for internal runtime callers.
func (d *SQLDirectory) GetDocumentPreviewSettings() (DocumentPreviewSettings, bool, error) {
	var s DocumentPreviewSettings
	var wrappedSecret string
	err := d.db.QueryRow(
		`SELECT enabled, max_file_bytes, allow_pdf, allow_office, allow_eml,
		        allow_calendar_contact, allow_code, allow_images, max_code_lines,
		        onlyoffice_enabled, onlyoffice_url, onlyoffice_jwt_secret,
		        onlyoffice_public_base_url, onlyoffice_allow_internal, updated_at
		   FROM document_preview_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.MaxFileBytes, &s.AllowPDF, &s.AllowOffice, &s.AllowEML,
		&s.AllowCalendarContact, &s.AllowCode, &s.AllowImages, &s.MaxCodeLines,
		&s.OnlyOfficeEnabled, &s.OnlyOfficeURL, &wrappedSecret,
		&s.OnlyOfficePublicBaseURL, &s.OnlyOfficeAllowInternal, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultDocumentPreviewSettings(), false, nil
	}
	if err != nil {
		return DefaultDocumentPreviewSettings(), false, err
	}
	if wrappedSecret != "" {
		unw, err := d.unwrapKey(wrapDocPreviewOnlyOfficeJWT, wrappedSecret)
		if err != nil {
			return DefaultDocumentPreviewSettings(), false, fmt.Errorf("directory: unwrap onlyoffice jwt secret: %w", err)
		}
		s.OnlyOfficeJWTSecret = unw.plain
		s.OnlyOfficeJWTSecretSet = unw.plain != ""
	}
	return s, true, nil
}

// SetDocumentPreviewSettings validates and persists the global document preview policy.
// An empty OnlyOfficeJWTSecretInput preserves any stored secret unless ClearOnlyOfficeJWTSecret is true.
func (d *SQLDirectory) SetDocumentPreviewSettings(s DocumentPreviewSettings) error {
	s.OnlyOfficeURL = strings.TrimRight(strings.TrimSpace(s.OnlyOfficeURL), "/")
	s.OnlyOfficePublicBaseURL = strings.TrimRight(strings.TrimSpace(s.OnlyOfficePublicBaseURL), "/")
	if err := ValidateDocumentPreviewSettings(s); err != nil {
		return err
	}
	secretToStore, err := d.resolveDocPreviewSecret(s)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO document_preview_settings (
		   id, enabled, max_file_bytes, allow_pdf, allow_office, allow_eml,
		   allow_calendar_contact, allow_code, allow_images, max_code_lines,
		   onlyoffice_enabled, onlyoffice_url, onlyoffice_jwt_secret,
		   onlyoffice_public_base_url, onlyoffice_allow_internal, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   max_file_bytes = VALUES(max_file_bytes),
		   allow_pdf = VALUES(allow_pdf),
		   allow_office = VALUES(allow_office),
		   allow_eml = VALUES(allow_eml),
		   allow_calendar_contact = VALUES(allow_calendar_contact),
		   allow_code = VALUES(allow_code),
		   allow_images = VALUES(allow_images),
		   max_code_lines = VALUES(max_code_lines),
		   onlyoffice_enabled = VALUES(onlyoffice_enabled),
		   onlyoffice_url = VALUES(onlyoffice_url),
		   onlyoffice_jwt_secret = VALUES(onlyoffice_jwt_secret),
		   onlyoffice_public_base_url = VALUES(onlyoffice_public_base_url),
		   onlyoffice_allow_internal = VALUES(onlyoffice_allow_internal),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.MaxFileBytes, s.AllowPDF, s.AllowOffice, s.AllowEML,
		s.AllowCalendarContact, s.AllowCode, s.AllowImages, s.MaxCodeLines,
		s.OnlyOfficeEnabled, s.OnlyOfficeURL, secretToStore,
		s.OnlyOfficePublicBaseURL, s.OnlyOfficeAllowInternal, time.Now().Unix(),
	)
	return err
}

func (d *SQLDirectory) resolveDocPreviewSecret(s DocumentPreviewSettings) (string, error) {
	if s.ClearOnlyOfficeJWTSecret {
		return "", nil
	}
	nextPlain := strings.TrimSpace(s.OnlyOfficeJWTSecretInput)
	if nextPlain == "" {
		nextPlain = strings.TrimSpace(s.OnlyOfficeJWTSecret)
	}
	if nextPlain != "" {
		return d.wrapKey(wrapDocPreviewOnlyOfficeJWT, nextPlain)
	}
	var existing string
	err := d.db.QueryRow(`SELECT onlyoffice_jwt_secret FROM document_preview_settings WHERE id = 1`).Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return existing, err
}
