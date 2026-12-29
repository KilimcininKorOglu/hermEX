package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Archive policy enforcement actions.
const (
	ArchiveActionAllow      = "allow"
	ArchiveActionWarn       = "warn"
	ArchiveActionQuarantine = "quarantine"
	ArchiveActionReject     = "reject"
)

// Default and bounding constants for archive policy limits.
const (
	DefaultArchiveMaxRatio             = 100
	DefaultArchiveMaxUncompressedBytes = int64(100 * 1024 * 1024)
	DefaultArchiveMaxEntries           = 1000
	DefaultArchiveMaxDepth             = 3

	MinArchiveMaxRatio             = 2
	MaxArchiveMaxRatio             = 10000
	MinArchiveMaxUncompressedBytes = int64(64 * 1024)
	MaxArchiveMaxUncompressedBytes = int64(2 * 1024 * 1024 * 1024)
	MinArchiveMaxEntries           = 1
	MaxArchiveMaxEntries           = 100000
	MinArchiveMaxDepth             = 1
	MaxArchiveMaxDepth             = 16
)

// ArchivePolicySettings holds global or per-domain archive inspection settings.
type ArchivePolicySettings struct {
	Enabled               bool   `json:"enabled"`
	EncryptedAction       string `json:"encrypted_action"`
	BombAction            string `json:"bomb_action"`
	MaxRatio              int    `json:"max_ratio"`
	MaxUncompressedBytes  int64  `json:"max_uncompressed_bytes"`
	MaxEntries            int    `json:"max_entries"`
	MaxDepth              int    `json:"max_depth"`
	ExemptOfficeEncrypted bool   `json:"exempt_office_encrypted"`
	UpdatedAt             int64  `json:"updated_at"`
}

// DefaultArchivePolicySettings returns the default warn-mode archive policy.
func DefaultArchivePolicySettings() ArchivePolicySettings {
	return ArchivePolicySettings{
		Enabled:              true,
		EncryptedAction:      ArchiveActionWarn,
		BombAction:           ArchiveActionWarn,
		MaxRatio:             DefaultArchiveMaxRatio,
		MaxUncompressedBytes: DefaultArchiveMaxUncompressedBytes,
		MaxEntries:           DefaultArchiveMaxEntries,
		MaxDepth:             DefaultArchiveMaxDepth,
	}
}

// ValidArchiveAction reports whether action is a supported archive policy action.
func ValidArchiveAction(action string) bool {
	switch action {
	case ArchiveActionAllow, ArchiveActionWarn, ArchiveActionQuarantine, ArchiveActionReject:
		return true
	default:
		return false
	}
}

// NormalizeArchivePolicy canonicalizes action strings on s.
func NormalizeArchivePolicy(s ArchivePolicySettings) ArchivePolicySettings {
	s.EncryptedAction = strings.ToLower(strings.TrimSpace(s.EncryptedAction))
	s.BombAction = strings.ToLower(strings.TrimSpace(s.BombAction))
	return s
}

// ValidateArchivePolicy checks actions and numeric thresholds on s.
func ValidateArchivePolicy(s ArchivePolicySettings) error {
	s = NormalizeArchivePolicy(s)
	if !ValidArchiveAction(s.EncryptedAction) {
		return fmt.Errorf("directory: invalid archive encrypted_action %q", s.EncryptedAction)
	}
	if !ValidArchiveAction(s.BombAction) {
		return fmt.Errorf("directory: invalid archive bomb_action %q", s.BombAction)
	}
	return validateArchiveBounds(s)
}

func validateArchiveBounds(s ArchivePolicySettings) error {
	if s.MaxRatio < MinArchiveMaxRatio || s.MaxRatio > MaxArchiveMaxRatio {
		return fmt.Errorf("directory: max_ratio %d must be between %d and %d", s.MaxRatio, MinArchiveMaxRatio, MaxArchiveMaxRatio)
	}
	if s.MaxUncompressedBytes < MinArchiveMaxUncompressedBytes || s.MaxUncompressedBytes > MaxArchiveMaxUncompressedBytes {
		return fmt.Errorf("directory: max_uncompressed_bytes %d must be between %d and %d", s.MaxUncompressedBytes, MinArchiveMaxUncompressedBytes, MaxArchiveMaxUncompressedBytes)
	}
	if s.MaxEntries < MinArchiveMaxEntries || s.MaxEntries > MaxArchiveMaxEntries {
		return fmt.Errorf("directory: max_entries %d must be between %d and %d", s.MaxEntries, MinArchiveMaxEntries, MaxArchiveMaxEntries)
	}
	if s.MaxDepth < MinArchiveMaxDepth || s.MaxDepth > MaxArchiveMaxDepth {
		return fmt.Errorf("directory: max_depth %d must be between %d and %d", s.MaxDepth, MinArchiveMaxDepth, MaxArchiveMaxDepth)
	}
	return nil
}

// GetArchivePolicySettings returns the global archive policy row (defaulting to
// warn mode when absent).
func (d *SQLDirectory) GetArchivePolicySettings() (ArchivePolicySettings, error) {
	out := DefaultArchivePolicySettings()
	var enabled, exempt int
	err := d.db.QueryRow(
		`SELECT enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes,
		        max_entries, max_depth, exempt_office_encrypted, updated_at
		   FROM archive_policy_settings WHERE id = 1`,
	).Scan(&enabled, &out.EncryptedAction, &out.BombAction, &out.MaxRatio, &out.MaxUncompressedBytes,
		&out.MaxEntries, &out.MaxDepth, &exempt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.Enabled = enabled != 0
	out.ExemptOfficeEncrypted = exempt != 0
	return sanitizeLoadedArchivePolicy(out), nil
}

// SetArchivePolicySettings validates and persists the global archive policy row.
func (d *SQLDirectory) SetArchivePolicySettings(s ArchivePolicySettings) error {
	s = NormalizeArchivePolicy(s)
	if err := ValidateArchivePolicy(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO archive_policy_settings
		   (id, enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes,
		    max_entries, max_depth, exempt_office_encrypted, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   encrypted_action = VALUES(encrypted_action),
		   bomb_action = VALUES(bomb_action),
		   max_ratio = VALUES(max_ratio),
		   max_uncompressed_bytes = VALUES(max_uncompressed_bytes),
		   max_entries = VALUES(max_entries),
		   max_depth = VALUES(max_depth),
		   exempt_office_encrypted = VALUES(exempt_office_encrypted),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), s.EncryptedAction, s.BombAction, s.MaxRatio,
		s.MaxUncompressedBytes, s.MaxEntries, s.MaxDepth, boolToInt(s.ExemptOfficeEncrypted), now)
	return err
}

// GetDomainArchivePolicy fetches a domain's explicit archive policy override
// (found=false when the domain inherits global settings).
func (d *SQLDirectory) GetDomainArchivePolicy(domainID int64) (ArchivePolicySettings, bool, error) {
	if domainID <= 0 {
		return ArchivePolicySettings{}, false, nil
	}
	var out ArchivePolicySettings
	var enabled, exempt int
	err := d.db.QueryRow(
		`SELECT enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes,
		        max_entries, max_depth, exempt_office_encrypted, updated_at
		   FROM domain_archive_policies WHERE domain_id = ?`,
		domainID,
	).Scan(&enabled, &out.EncryptedAction, &out.BombAction, &out.MaxRatio, &out.MaxUncompressedBytes,
		&out.MaxEntries, &out.MaxDepth, &exempt, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ArchivePolicySettings{}, false, nil
	}
	if err != nil {
		return ArchivePolicySettings{}, false, err
	}
	out.Enabled = enabled != 0
	out.ExemptOfficeEncrypted = exempt != 0
	return sanitizeLoadedArchivePolicy(out), true, nil
}

// SetDomainArchivePolicy validates and stores an explicit archive policy override for domainID.
func (d *SQLDirectory) SetDomainArchivePolicy(domainID int64, s ArchivePolicySettings) error {
	if domainID <= 0 {
		return errors.New("directory: domain_id must be positive")
	}
	s = NormalizeArchivePolicy(s)
	if err := ValidateArchivePolicy(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err := d.db.Exec(
		`INSERT INTO domain_archive_policies
		   (domain_id, enabled, encrypted_action, bomb_action, max_ratio, max_uncompressed_bytes,
		    max_entries, max_depth, exempt_office_encrypted, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   encrypted_action = VALUES(encrypted_action),
		   bomb_action = VALUES(bomb_action),
		   max_ratio = VALUES(max_ratio),
		   max_uncompressed_bytes = VALUES(max_uncompressed_bytes),
		   max_entries = VALUES(max_entries),
		   max_depth = VALUES(max_depth),
		   exempt_office_encrypted = VALUES(exempt_office_encrypted),
		   updated_at = VALUES(updated_at)`,
		domainID, boolToInt(s.Enabled), s.EncryptedAction, s.BombAction, s.MaxRatio,
		s.MaxUncompressedBytes, s.MaxEntries, s.MaxDepth, boolToInt(s.ExemptOfficeEncrypted), now)
	return err
}

// DeleteDomainArchivePolicy removes a domain override so it inherits global settings.
func (d *SQLDirectory) DeleteDomainArchivePolicy(domainID int64) (bool, error) {
	if domainID <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM domain_archive_policies WHERE domain_id = ?`, domainID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// EffectiveDomainArchivePolicy resolves domain's effective policy (override when
// present, otherwise the global setting).
func (d *SQLDirectory) EffectiveDomainArchivePolicy(domain string) (ArchivePolicySettings, int64, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom != "" {
		id, found, err := d.resolveDomainIDCanonical(dom)
		if err != nil {
			return DefaultArchivePolicySettings(), 0, err
		}
		if found {
			pol, hasOverride, oErr := d.GetDomainArchivePolicy(id)
			if oErr != nil {
				return DefaultArchivePolicySettings(), id, oErr
			}
			if hasOverride {
				return pol, id, nil
			}
			global, gErr := d.GetArchivePolicySettings()
			return global, id, gErr
		}
	}
	global, err := d.GetArchivePolicySettings()
	return global, 0, err
}

func (d *SQLDirectory) resolveDomainIDCanonical(domain string) (int64, bool, error) {
	id, found, err := d.DomainID(domain)
	if err != nil || found {
		return id, found, err
	}
	canon, ok, cErr := d.resolveCanonicalDomain(domain)
	if cErr != nil || !ok || strings.EqualFold(canon, domain) {
		return 0, false, cErr
	}
	return d.DomainID(canon)
}

func sanitizeLoadedArchivePolicy(s ArchivePolicySettings) ArchivePolicySettings {
	def := DefaultArchivePolicySettings()
	if !ValidArchiveAction(s.EncryptedAction) {
		s.EncryptedAction = def.EncryptedAction
	}
	if !ValidArchiveAction(s.BombAction) {
		s.BombAction = def.BombAction
	}
	if s.MaxRatio < MinArchiveMaxRatio {
		s.MaxRatio = def.MaxRatio
	}
	if s.MaxUncompressedBytes < MinArchiveMaxUncompressedBytes {
		s.MaxUncompressedBytes = def.MaxUncompressedBytes
	}
	if s.MaxEntries < MinArchiveMaxEntries {
		s.MaxEntries = def.MaxEntries
	}
	if s.MaxDepth < MinArchiveMaxDepth {
		s.MaxDepth = def.MaxDepth
	}
	return s
}
