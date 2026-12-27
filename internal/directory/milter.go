package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// MilterNetTCP identifies a TCP Milter socket address (host:port).
	MilterNetTCP = "tcp"
	// MilterNetUnix identifies a Unix domain Milter socket path.
	MilterNetUnix = "unix"

	// MilterFailOpen allows mail through when a Milter filter errors or times out.
	MilterFailOpen = "open"
	// MilterFailTempfail returns a 4xx temporary error when a Milter filter fails.
	MilterFailTempfail = "tempfail"
	// MilterFailClosed returns a 5xx permanent rejection when a Milter filter fails.
	MilterFailClosed = "closed"

	// MaxMilterAllowedCIDRs bounds allowed_cidrs entries in milter_server_settings.
	MaxMilterAllowedCIDRs = 256
	// MinMilterTimeoutMS is the lower bound for per-filter timeouts.
	MinMilterTimeoutMS = 100
	// MaxMilterTimeoutMS is the upper bound for per-filter timeouts.
	MaxMilterTimeoutMS = 60000
	// MaxMilterNameLen bounds a filter name length.
	MaxMilterNameLen = 64
)

// AllMilterActions lists every supported Milter v6 message modification action name.
var AllMilterActions = []string{
	"add_header",
	"ins_header",
	"chg_header",
	"chg_body",
	"add_rcpt",
	"del_rcpt",
	"quarantine",
	"chg_from",
}

// MilterServerSettings holds DB-backed runtime policy for the Milter server listener.
type MilterServerSettings struct {
	Enabled           bool     `json:"enabled"`
	AllowedCIDRs      []string `json:"allowed_cidrs"`
	RunAntispam       bool     `json:"run_antispam"`
	RunAntivirus      bool     `json:"run_antivirus"`
	RunDLP            bool     `json:"run_dlp"`
	RunAntiBEC        bool     `json:"run_antibec"`
	RunTransportRules bool     `json:"run_transport_rules"`
}

// DefaultMilterServerSettings returns fail-closed defaults for the Milter server listener.
func DefaultMilterServerSettings() MilterServerSettings {
	return MilterServerSettings{
		Enabled:           false,
		AllowedCIDRs:      []string{},
		RunAntispam:       true,
		RunAntivirus:      true,
		RunDLP:            true,
		RunAntiBEC:        true,
		RunTransportRules: true,
	}
}

// MilterFilter describes one external Milter filter dialed by hermex-mta as a client.
type MilterFilter struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	Network         string   `json:"network"`
	Address         string   `json:"address"`
	Priority        int      `json:"priority"`
	TimeoutMS       int      `json:"timeout_ms"`
	FailMode        string   `json:"fail_mode"`
	ApplyInbound    bool     `json:"apply_inbound"`
	ApplySubmission bool     `json:"apply_submission"`
	Enabled         bool     `json:"enabled"`
	AllowedActions  []string `json:"allowed_actions"`
	Notes           string   `json:"notes"`
	CreatedAt       int64    `json:"created_at"`
	UpdatedAt       int64    `json:"updated_at"`
}

// MilterFilterInput carries create/update inputs for an external Milter filter.
type MilterFilterInput struct {
	Name            string   `json:"name"`
	Network         string   `json:"network"`
	Address         string   `json:"address"`
	Priority        int      `json:"priority"`
	TimeoutMS       int      `json:"timeout_ms"`
	FailMode        string   `json:"fail_mode"`
	ApplyInbound    bool     `json:"apply_inbound"`
	ApplySubmission bool     `json:"apply_submission"`
	Enabled         bool     `json:"enabled"`
	AllowedActions  []string `json:"allowed_actions"`
	Notes           string   `json:"notes"`
}

// NormalizeMilterServerSettings trims CIDRs, removes duplicates, and avoids nil slices.
func NormalizeMilterServerSettings(s MilterServerSettings) MilterServerSettings {
	s.AllowedCIDRs = dedupTrimStrings(s.AllowedCIDRs)
	return s
}

// ValidateMilterServerSettings validates CIDR entries and allowlist bounds.
func ValidateMilterServerSettings(s MilterServerSettings) error {
	s = NormalizeMilterServerSettings(s)
	if len(s.AllowedCIDRs) > MaxMilterAllowedCIDRs {
		return fmt.Errorf("directory: milter allowed_cidrs exceeds maximum of %d", MaxMilterAllowedCIDRs)
	}
	for _, raw := range s.AllowedCIDRs {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			return fmt.Errorf("directory: invalid milter allowed CIDR %q", raw)
		}
	}
	return nil
}

// NormalizeMilterFilterInput normalizes string fields, defaults, and action slices.
func NormalizeMilterFilterInput(in MilterFilterInput) MilterFilterInput {
	in.Name = strings.TrimSpace(in.Name)
	in.Network = strings.ToLower(strings.TrimSpace(in.Network))
	in.Address = strings.TrimSpace(in.Address)
	in.FailMode = strings.ToLower(strings.TrimSpace(in.FailMode))
	in.Notes = strings.TrimSpace(in.Notes)
	if len(in.Notes) > 255 {
		in.Notes = in.Notes[:255]
	}
	if in.FailMode == "" {
		in.FailMode = MilterFailOpen
	}
	if in.TimeoutMS == 0 {
		in.TimeoutMS = 5000
	}
	if in.Priority == 0 {
		in.Priority = 100
	}
	in.AllowedActions = dedupLowerStrings(in.AllowedActions)
	return in
}

// ValidateMilterFilterInput verifies filter identity, endpoint, timeout, fail mode, and actions.
func ValidateMilterFilterInput(in MilterFilterInput) error {
	in = NormalizeMilterFilterInput(in)
	if err := validateMilterName(in.Name); err != nil {
		return err
	}
	if err := validateMilterEndpoint(in.Network, in.Address); err != nil {
		return err
	}
	if in.TimeoutMS < MinMilterTimeoutMS || in.TimeoutMS > MaxMilterTimeoutMS {
		return fmt.Errorf("directory: milter timeout_ms must be %d..%d", MinMilterTimeoutMS, MaxMilterTimeoutMS)
	}
	if in.Priority < 1 || in.Priority > 10000 {
		return errors.New("directory: milter priority must be 1..10000")
	}
	if in.FailMode != MilterFailOpen && in.FailMode != MilterFailTempfail && in.FailMode != MilterFailClosed {
		return fmt.Errorf("directory: invalid milter fail_mode %q", in.FailMode)
	}
	return validateMilterActions(in.AllowedActions)
}

func validateMilterName(name string) error {
	if len(name) == 0 || len(name) > MaxMilterNameLen {
		return errors.New("directory: milter filter name must be 1..64 characters")
	}
	for i := range len(name) {
		c := name[i]
		if !isLDAPBindNameChar(c) {
			return fmt.Errorf("directory: invalid character %q in milter filter name", c)
		}
	}
	return nil
}

func validateMilterEndpoint(network, address string) error {
	if len(address) == 0 || len(address) > 255 {
		return errors.New("directory: milter address must be 1..255 characters")
	}
	switch network {
	case MilterNetTCP:
		return validateMilterTCP(address)
	case MilterNetUnix:
		return validateMilterUnix(address)
	default:
		return fmt.Errorf("directory: invalid milter network %q (use tcp or unix)", network)
	}
}

func validateMilterTCP(address string) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("directory: invalid milter tcp address %q", address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("directory: invalid milter tcp port in %q", address)
	}
	return nil
}

func validateMilterUnix(address string) error {
	clean := filepath.Clean(address)
	if !strings.HasPrefix(clean, "/") || strings.Contains(address, "..") {
		return fmt.Errorf("directory: invalid milter unix socket path %q", address)
	}
	return nil
}

func validateMilterActions(actions []string) error {
	valid := make(map[string]bool, len(AllMilterActions))
	for _, a := range AllMilterActions {
		valid[a] = true
	}
	for _, a := range actions {
		if !valid[a] {
			return fmt.Errorf("directory: invalid milter action %q", a)
		}
	}
	return nil
}

func dedupTrimStrings(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		t := strings.TrimSpace(entry)
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func dedupLowerStrings(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		t := strings.ToLower(strings.TrimSpace(entry))
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

// GetMilterServerSettings reads the singleton Milter server runtime policy row.
func (d *SQLDirectory) GetMilterServerSettings() (MilterServerSettings, bool, error) {
	var s MilterServerSettings
	var en, spam, av, dlp, bec, tr int
	var cidrsJSON string
	err := d.db.QueryRow(
		`SELECT enabled, allowed_cidrs_json, run_antispam, run_antivirus, run_dlp, run_antibec, run_transport_rules
		   FROM milter_server_settings WHERE id = 1`,
	).Scan(&en, &cidrsJSON, &spam, &av, &dlp, &bec, &tr)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultMilterServerSettings(), false, nil
	}
	if err != nil {
		return MilterServerSettings{}, false, err
	}
	s.Enabled = en != 0
	s.RunAntispam = spam != 0
	s.RunAntivirus = av != 0
	s.RunDLP = dlp != 0
	s.RunAntiBEC = bec != 0
	s.RunTransportRules = tr != 0
	s.AllowedCIDRs = []string{}
	if strings.TrimSpace(cidrsJSON) != "" {
		if err := json.Unmarshal([]byte(cidrsJSON), &s.AllowedCIDRs); err != nil {
			return MilterServerSettings{}, false, fmt.Errorf("directory: parse milter allowed_cidrs: %w", err)
		}
	}
	return NormalizeMilterServerSettings(s), true, nil
}

// SetMilterServerSettings validates and persists the singleton Milter server policy row.
func (d *SQLDirectory) SetMilterServerSettings(s MilterServerSettings) error {
	s = NormalizeMilterServerSettings(s)
	if err := ValidateMilterServerSettings(s); err != nil {
		return err
	}
	raw, err := json.Marshal(s.AllowedCIDRs)
	if err != nil {
		return fmt.Errorf("directory: encode milter allowed_cidrs: %w", err)
	}
	_, err = d.db.Exec(
		`INSERT INTO milter_server_settings
		   (id, enabled, allowed_cidrs_json, run_antispam, run_antivirus, run_dlp, run_antibec, run_transport_rules, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   allowed_cidrs_json = VALUES(allowed_cidrs_json),
		   run_antispam = VALUES(run_antispam),
		   run_antivirus = VALUES(run_antivirus),
		   run_dlp = VALUES(run_dlp),
		   run_antibec = VALUES(run_antibec),
		   run_transport_rules = VALUES(run_transport_rules),
		   updated_at = VALUES(updated_at)`,
		boolToInt(s.Enabled), string(raw), boolToInt(s.RunAntispam), boolToInt(s.RunAntivirus),
		boolToInt(s.RunDLP), boolToInt(s.RunAntiBEC), boolToInt(s.RunTransportRules), time.Now().UnixMilli(),
	)
	return err
}

const milterFilterSelectCols = `id, name, network, address, priority, timeout_ms, fail_mode,
	apply_inbound, apply_submission, enabled, allowed_actions_json, notes, created_at, updated_at`

func scanMilterFilter(scan func(dest ...any) error) (MilterFilter, error) {
	var f MilterFilter
	var inb, sub, en int
	var actionsJSON string
	err := scan(
		&f.ID, &f.Name, &f.Network, &f.Address, &f.Priority, &f.TimeoutMS, &f.FailMode,
		&inb, &sub, &en, &actionsJSON, &f.Notes, &f.CreatedAt, &f.UpdatedAt,
	)
	if err != nil {
		return MilterFilter{}, err
	}
	f.ApplyInbound = inb != 0
	f.ApplySubmission = sub != 0
	f.Enabled = en != 0
	f.AllowedActions = []string{}
	if strings.TrimSpace(actionsJSON) != "" {
		if err := json.Unmarshal([]byte(actionsJSON), &f.AllowedActions); err != nil {
			return MilterFilter{}, fmt.Errorf("directory: parse milter allowed_actions: %w", err)
		}
	}
	f.AllowedActions = dedupLowerStrings(f.AllowedActions)
	return f, nil
}

// ListMilterFilters returns all external Milter client filters ordered by priority and ID.
func (d *SQLDirectory) ListMilterFilters() (out []MilterFilter, err error) {
	out = []MilterFilter{}
	rows, err := d.db.Query(`SELECT ` + milterFilterSelectCols + ` FROM milter_filters ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		item, serr := scanMilterFilter(rows.Scan)
		if serr != nil {
			return nil, serr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetMilterFilter returns one external Milter client filter by ID.
func (d *SQLDirectory) GetMilterFilter(id int64) (MilterFilter, bool, error) {
	row := d.db.QueryRow(`SELECT `+milterFilterSelectCols+` FROM milter_filters WHERE id = ?`, id)
	item, err := scanMilterFilter(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return MilterFilter{}, false, nil
	}
	if err != nil {
		return MilterFilter{}, false, err
	}
	return item, true, nil
}

// CreateMilterFilter validates and inserts a new external Milter filter.
func (d *SQLDirectory) CreateMilterFilter(in MilterFilterInput) (MilterFilter, error) {
	in = NormalizeMilterFilterInput(in)
	if err := ValidateMilterFilterInput(in); err != nil {
		return MilterFilter{}, err
	}
	rawActions, err := json.Marshal(in.AllowedActions)
	if err != nil {
		return MilterFilter{}, fmt.Errorf("directory: encode milter allowed_actions: %w", err)
	}
	now := time.Now().UnixMilli()
	res, err := d.db.Exec(
		`INSERT INTO milter_filters
		   (name, network, address, priority, timeout_ms, fail_mode,
		    apply_inbound, apply_submission, enabled, allowed_actions_json, notes, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.Network, in.Address, in.Priority, in.TimeoutMS, in.FailMode,
		boolToInt(in.ApplyInbound), boolToInt(in.ApplySubmission), boolToInt(in.Enabled),
		string(rawActions), in.Notes, now, now,
	)
	if err != nil {
		return MilterFilter{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return MilterFilter{}, err
	}
	created, found, err := d.GetMilterFilter(id)
	if err != nil || !found {
		return MilterFilter{}, fmt.Errorf("directory: created milter filter missing: %w", err)
	}
	return created, nil
}

// UpdateMilterFilter validates and updates an existing external Milter filter.
func (d *SQLDirectory) UpdateMilterFilter(id int64, in MilterFilterInput) (MilterFilter, bool, error) {
	if _, found, err := d.GetMilterFilter(id); err != nil || !found {
		return MilterFilter{}, false, err
	}
	in = NormalizeMilterFilterInput(in)
	if err := ValidateMilterFilterInput(in); err != nil {
		return MilterFilter{}, false, err
	}
	rawActions, err := json.Marshal(in.AllowedActions)
	if err != nil {
		return MilterFilter{}, false, fmt.Errorf("directory: encode milter allowed_actions: %w", err)
	}
	_, err = d.db.Exec(
		`UPDATE milter_filters
		    SET name = ?, network = ?, address = ?, priority = ?, timeout_ms = ?, fail_mode = ?,
		        apply_inbound = ?, apply_submission = ?, enabled = ?, allowed_actions_json = ?, notes = ?, updated_at = ?
		  WHERE id = ?`,
		in.Name, in.Network, in.Address, in.Priority, in.TimeoutMS, in.FailMode,
		boolToInt(in.ApplyInbound), boolToInt(in.ApplySubmission), boolToInt(in.Enabled),
		string(rawActions), in.Notes, time.Now().UnixMilli(), id,
	)
	if err != nil {
		return MilterFilter{}, false, err
	}
	updated, found, err := d.GetMilterFilter(id)
	return updated, found, err
}

// DeleteMilterFilter removes one external Milter filter.
func (d *SQLDirectory) DeleteMilterFilter(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM milter_filters WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
