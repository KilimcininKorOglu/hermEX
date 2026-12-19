package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Policy bounds for Webmail schema.org structured email card extraction.
const (
	DefaultStructuredCardMaxCards     = 4
	MinStructuredCardMaxCards         = 1
	MaxStructuredCardMaxCards         = 10
	DefaultStructuredCardMaxHTMLBytes = 512 << 10
	MinStructuredCardMaxHTMLBytes     = 32 << 10
	MaxStructuredCardMaxHTMLBytes     = 2 << 20
)

// StructuredCardSettings stores global operator controls for extracting
// schema.org JSON-LD and Microdata summary cards inside Webmail.
type StructuredCardSettings struct {
	Enabled              bool  `json:"enabled"`
	AllowJSONLD          bool  `json:"allow_jsonld"`
	AllowMicrodata       bool  `json:"allow_microdata"`
	RequireAuthPass      bool  `json:"require_auth_pass"`
	AllowExternalActions bool  `json:"allow_external_actions"`
	MaxCardsPerMessage   int   `json:"max_cards_per_message"`
	MaxHTMLBytes         int   `json:"max_html_bytes"`
	UpdatedAt            int64 `json:"updated_at"`
}

// DefaultStructuredCardSettings returns balanced defaults for structured card
// extraction with JSON-LD and Microdata enabled and hybrid auth warnings.
func DefaultStructuredCardSettings() StructuredCardSettings {
	return StructuredCardSettings{
		Enabled:              true,
		AllowJSONLD:          true,
		AllowMicrodata:       true,
		RequireAuthPass:      false,
		AllowExternalActions: true,
		MaxCardsPerMessage:   DefaultStructuredCardMaxCards,
		MaxHTMLBytes:         DefaultStructuredCardMaxHTMLBytes,
	}
}

// ValidateStructuredCardSettings verifies numeric policy bounds.
func ValidateStructuredCardSettings(s StructuredCardSettings) error {
	if s.MaxCardsPerMessage < MinStructuredCardMaxCards || s.MaxCardsPerMessage > MaxStructuredCardMaxCards {
		return fmt.Errorf("directory: max_cards_per_message must be between %d and %d", MinStructuredCardMaxCards, MaxStructuredCardMaxCards)
	}
	if s.MaxHTMLBytes < MinStructuredCardMaxHTMLBytes || s.MaxHTMLBytes > MaxStructuredCardMaxHTMLBytes {
		return fmt.Errorf("directory: max_html_bytes must be between %d and %d", MinStructuredCardMaxHTMLBytes, MaxStructuredCardMaxHTMLBytes)
	}
	return nil
}

// GetStructuredCardSettings reads the singleton structured card policy row.
func (d *SQLDirectory) GetStructuredCardSettings() (StructuredCardSettings, bool, error) {
	var s StructuredCardSettings
	err := d.db.QueryRow(
		`SELECT enabled, allow_jsonld, allow_microdata, require_auth_pass,
		        allow_external_actions, max_cards_per_message, max_html_bytes, updated_at
		   FROM structured_card_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowJSONLD, &s.AllowMicrodata, &s.RequireAuthPass,
		&s.AllowExternalActions, &s.MaxCardsPerMessage, &s.MaxHTMLBytes, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultStructuredCardSettings(), false, nil
	}
	if err != nil {
		return StructuredCardSettings{}, false, fmt.Errorf("directory: get structured_card_settings: %w", err)
	}
	return s, true, nil
}

// SetStructuredCardSettings validates and persists the singleton policy row.
func (d *SQLDirectory) SetStructuredCardSettings(s StructuredCardSettings) error {
	if err := ValidateStructuredCardSettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO structured_card_settings
		    (id, enabled, allow_jsonld, allow_microdata, require_auth_pass,
		     allow_external_actions, max_cards_per_message, max_html_bytes, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    enabled = VALUES(enabled),
		    allow_jsonld = VALUES(allow_jsonld),
		    allow_microdata = VALUES(allow_microdata),
		    require_auth_pass = VALUES(require_auth_pass),
		    allow_external_actions = VALUES(allow_external_actions),
		    max_cards_per_message = VALUES(max_cards_per_message),
		    max_html_bytes = VALUES(max_html_bytes),
		    updated_at = VALUES(updated_at)`,
		s.Enabled, s.AllowJSONLD, s.AllowMicrodata, s.RequireAuthPass,
		s.AllowExternalActions, s.MaxCardsPerMessage, s.MaxHTMLBytes, now,
	); err != nil {
		return fmt.Errorf("directory: set structured_card_settings: %w", err)
	}
	return nil
}
