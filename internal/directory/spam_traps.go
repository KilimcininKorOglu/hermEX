package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Spam trap types and SMTP disposition actions.
const (
	SpamTrapTypePristine = "pristine"
	SpamTrapTypeRecycled = "recycled"

	SpamTrapActionSink   = "sink"
	SpamTrapActionReject = "reject"

	LockSpamTrapPrune = "hermex_spam_trap_prune"
	LockBayesUpdate   = "hermex_bayes_update"
)

var spamTrapFreeProviders = map[string]bool{
	"gmail.com":      true,
	"googlemail.com": true,
	"outlook.com":    true,
	"hotmail.com":    true,
	"live.com":       true,
	"yahoo.com":      true,
	"icloud.com":     true,
	"me.com":         true,
	"proton.me":      true,
	"protonmail.com": true,
	"yandex.com":     true,
	"yandex.ru":      true,
	"aol.com":        true,
	"mail.com":       true,
	"gmx.com":        true,
	"gmx.net":        true,
	"zoho.com":       true,
}

// SpamTrapSettings stores singleton policy settings for SMTP honeypot / spam traps.
type SpamTrapSettings struct {
	Enabled              bool     `json:"enabled"`
	DefaultSMTPAction    string   `json:"default_smtp_action"`
	DropMixedRecipients  bool     `json:"drop_mixed_recipients"`
	AutoTrainBayes       bool     `json:"auto_train_bayes"`
	BayesWeight          int      `json:"bayes_weight"`
	BayesDedupHours      int      `json:"bayes_dedup_hours"`
	AutoBlockIP          bool     `json:"auto_block_ip"`
	BlockIPThreshold     int      `json:"block_ip_threshold"`
	BlockIPTTLHours      int      `json:"block_ip_ttl_hours"`
	AutoBlockDomain      bool     `json:"auto_block_domain"`
	BlockDomainThreshold int      `json:"block_domain_threshold"`
	BlockWindowMinutes   int      `json:"block_window_minutes"`
	ProtectFreeProviders bool     `json:"protect_free_providers"`
	ExemptIPs            []string `json:"exempt_ips"`
	ExemptDomains        []string `json:"exempt_domains"`
	AlertTargetIDs       []int64  `json:"alert_target_ids"`
	HitRetentionDays     int      `json:"hit_retention_days"`
	UpdatedAt            int64    `json:"updated_at"`
}

// SpamTrap represents one configured spam trap address on a hosted domain.
type SpamTrap struct {
	ID         int64  `json:"id"`
	DomainID   int64  `json:"domain_id"`
	DomainName string `json:"domain_name,omitempty"`
	Address    string `json:"address"`
	TrapType   string `json:"trap_type"`
	SMTPAction string `json:"smtp_action"`
	Enabled    bool   `json:"enabled"`
	Note       string `json:"note"`
	HitCount   int64  `json:"hit_count"`
	LastHitAt  int64  `json:"last_hit_at"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}

// SpamTrapBlockedIP represents a temporarily or manually blocked client IP.
type SpamTrapBlockedIP struct {
	ID         int64  `json:"id"`
	IP         string `json:"ip"`
	Reason     string `json:"reason"`
	HitCount   int    `json:"hit_count"`
	FirstHitAt int64  `json:"first_hit_at"`
	LastHitAt  int64  `json:"last_hit_at"`
	ExpiresAt  int64  `json:"expires_at"`
	CreatedBy  string `json:"created_by"`
}

// SpamTrapHit records one inbound SMTP hit against a spam trap address.
type SpamTrapHit struct {
	ID                 int64  `json:"id"`
	TrapID             int64  `json:"trap_id"`
	DomainID           int64  `json:"domain_id"`
	TrapAddress        string `json:"trap_address"`
	TrapType           string `json:"trap_type"`
	RemoteIP           string `json:"remote_ip"`
	HELO               string `json:"helo"`
	MailFrom           string `json:"mail_from"`
	SenderDomain       string `json:"sender_domain"`
	Subject            string `json:"subject"`
	MessageID          string `json:"message_id"`
	BodySHA256         string `json:"body_sha256"`
	MessageSize        int    `json:"message_size"`
	SMTPAction         string `json:"smtp_action"`
	BayesTrained       bool   `json:"bayes_trained"`
	BayesSkippedReason string `json:"bayes_skipped_reason"`
	IPBlocked          bool   `json:"ip_blocked"`
	DomainBlocked      bool   `json:"domain_blocked"`
	BlockedPattern     string `json:"blocked_pattern"`
	MixedRecipients    bool   `json:"mixed_recipients"`
	OccurredAt         int64  `json:"occurred_at"`
}

// SpamTrapHitFilter filters spam trap hit queries.
type SpamTrapHitFilter struct {
	AllScopes    bool
	DomainIDs    []int64
	TrapID       int64
	RemoteIP     string
	SenderDomain string
	Limit        int
	Offset       int
}

// SpamTrapStats aggregates spam trap counters for dashboards and CLI/MCP summaries.
type SpamTrapStats struct {
	TotalTraps      int64 `json:"total_traps"`
	EnabledTraps    int64 `json:"enabled_traps"`
	RecentHits      int64 `json:"recent_hits"`
	BayesTrained    int64 `json:"bayes_trained"`
	ActiveBlockedIP int64 `json:"active_blocked_ips"`
	DomainBlocks    int64 `json:"domain_blocks"`
}

// DefaultSpamTrapSettings returns safe default spam trap policy settings.
func DefaultSpamTrapSettings() SpamTrapSettings {
	return SpamTrapSettings{
		Enabled:              true,
		DefaultSMTPAction:    SpamTrapActionSink,
		AutoTrainBayes:       true,
		BayesWeight:          2,
		BayesDedupHours:      24,
		AutoBlockIP:          true,
		BlockIPThreshold:     1,
		BlockIPTTLHours:      24,
		AutoBlockDomain:      true,
		BlockDomainThreshold: 2,
		BlockWindowMinutes:   60,
		ProtectFreeProviders: true,
		ExemptIPs:            []string{},
		ExemptDomains:        []string{},
		AlertTargetIDs:       []int64{},
		HitRetentionDays:     90,
	}
}

// IsSpamTrapFreeProvider reports whether domain is a major consumer mail provider.
func IsSpamTrapFreeProvider(domain string) bool {
	return spamTrapFreeProviders[strings.ToLower(strings.TrimSpace(domain))]
}

// IsSpamTrapIPExempt reports whether ip is loopback or matches any configured exempt IP or CIDR.
func IsSpamTrapIPExempt(ip string, exempt []string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for i := range exempt {
		if spamTrapIPMatchesEntry(addr, exempt[i]) {
			return true
		}
	}
	return false
}

func spamTrapIPMatchesEntry(addr netip.Addr, raw string) bool {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return false
	}
	if pfx, err := netip.ParsePrefix(entry); err == nil {
		return pfx.Contains(addr)
	}
	target, err := netip.ParseAddr(entry)
	if err != nil {
		return false
	}
	return target.Unmap() == addr
}

// IsSpamTrapDomainExempt reports whether domain matches any exempt domain entry.
func IsSpamTrapDomainExempt(domain string, exempt []string) bool {
	clean := strings.ToLower(strings.TrimSpace(domain))
	if clean == "" {
		return false
	}
	for i := range exempt {
		if strings.ToLower(strings.TrimSpace(exempt[i])) == clean {
			return true
		}
	}
	return false
}

// ValidateSpamTrapSettings validates and normalizes spam trap settings.
func ValidateSpamTrapSettings(in SpamTrapSettings) (SpamTrapSettings, error) {
	out := in
	out.DefaultSMTPAction = strings.ToLower(strings.TrimSpace(out.DefaultSMTPAction))
	if out.DefaultSMTPAction == "" {
		out.DefaultSMTPAction = SpamTrapActionSink
	}
	if out.DefaultSMTPAction != SpamTrapActionSink && out.DefaultSMTPAction != SpamTrapActionReject {
		return out, fmt.Errorf("directory: invalid spam trap default_smtp_action %q", out.DefaultSMTPAction)
	}
	if err := validateSpamTrapRanges(out); err != nil {
		return out, err
	}
	exemptIPs, err := normalizeExemptIPs(out.ExemptIPs)
	if err != nil {
		return out, err
	}
	exemptDomains, err := normalizeExemptDomains(out.ExemptDomains)
	if err != nil {
		return out, err
	}
	out.ExemptIPs = exemptIPs
	out.ExemptDomains = exemptDomains
	out.AlertTargetIDs = normalizeTargetIDs(out.AlertTargetIDs)
	return out, nil
}

func validateSpamTrapRanges(s SpamTrapSettings) error {
	checks := []struct {
		val, minVal, maxVal int
		msg                 string
	}{
		{s.BayesWeight, 1, 5, "directory: bayes_weight must be between 1 and 5"},
		{s.BayesDedupHours, 0, 720, "directory: bayes_dedup_hours must be between 0 and 720"},
		{s.BlockIPThreshold, 1, 100, "directory: block_ip_threshold must be between 1 and 100"},
		{s.BlockIPTTLHours, 1, 8760, "directory: block_ip_ttl_hours must be between 1 and 8760"},
		{s.BlockDomainThreshold, 1, 100, "directory: block_domain_threshold must be between 1 and 100"},
		{s.BlockWindowMinutes, 5, 10080, "directory: block_window_minutes must be between 5 and 10080"},
		{s.HitRetentionDays, 1, 3650, "directory: hit_retention_days must be between 1 and 3650"},
	}
	for i := range checks {
		c := checks[i]
		if c.val < c.minVal || c.val > c.maxVal {
			return errors.New(c.msg)
		}
	}
	return nil
}

func normalizeExemptIPs(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for i := range in {
		entry := strings.TrimSpace(in[i])
		if entry == "" {
			continue
		}
		canon, err := parseExemptIPOrCIDR(entry)
		if err != nil {
			return nil, err
		}
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	return out, nil
}

func parseExemptIPOrCIDR(entry string) (string, error) {
	if pfx, err := netip.ParsePrefix(entry); err == nil {
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return "", fmt.Errorf("directory: invalid exempt IP or CIDR %q", entry)
	}
	return addr.Unmap().String(), nil
}

func normalizeExemptDomains(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for i := range in {
		dom := strings.ToLower(strings.TrimSpace(in[i]))
		if dom == "" {
			continue
		}
		if strings.ContainsAny(dom, "@ /\\") || !strings.Contains(dom, ".") {
			return nil, fmt.Errorf("directory: invalid exempt domain %q", dom)
		}
		if !seen[dom] {
			seen[dom] = true
			out = append(out, dom)
		}
	}
	return out, nil
}

func normalizeTargetIDs(in []int64) []int64 {
	out := make([]int64, 0, len(in))
	seen := map[int64]bool{}
	for i := range in {
		if in[i] > 0 && !seen[in[i]] {
			seen[in[i]] = true
			out = append(out, in[i])
		}
	}
	return out
}

func validateSpamTrapAddressAndType(addr, trapType, smtpAction string) (string, string, string, error) {
	cleanAddr := strings.ToLower(strings.TrimSpace(addr))
	at := strings.LastIndexByte(cleanAddr, '@')
	if at <= 0 || at == len(cleanAddr)-1 || strings.ContainsAny(cleanAddr, " \t\r\n") {
		return "", "", "", fmt.Errorf("directory: invalid spam trap email address %q", addr)
	}
	cleanType := strings.ToLower(strings.TrimSpace(trapType))
	if cleanType == "" {
		cleanType = SpamTrapTypePristine
	}
	if cleanType != SpamTrapTypePristine && cleanType != SpamTrapTypeRecycled {
		return "", "", "", fmt.Errorf("directory: invalid spam trap type %q", trapType)
	}
	cleanAction := strings.ToLower(strings.TrimSpace(smtpAction))
	if cleanAction != "" && cleanAction != SpamTrapActionSink && cleanAction != SpamTrapActionReject {
		return "", "", "", fmt.Errorf("directory: invalid spam trap smtp_action %q", smtpAction)
	}
	return cleanAddr, cleanType, cleanAction, nil
}

// GetSpamTrapSettings reads the singleton spam trap settings row.
func (d *SQLDirectory) GetSpamTrapSettings() (SpamTrapSettings, error) {
	out := DefaultSpamTrapSettings()
	var ipsJSON, domsJSON, targetsJSON string
	err := d.db.QueryRow(`
		SELECT enabled, default_smtp_action, drop_mixed_recipients,
		       auto_train_bayes, bayes_weight, bayes_dedup_hours,
		       auto_block_ip, block_ip_threshold, block_ip_ttl_hours,
		       auto_block_domain, block_domain_threshold, block_window_minutes,
		       protect_free_providers, exempt_ips_json, exempt_domains_json,
		       alert_target_ids_json, hit_retention_days, updated_at
		FROM spam_trap_settings WHERE id = 1`).Scan(
		&out.Enabled, &out.DefaultSMTPAction, &out.DropMixedRecipients,
		&out.AutoTrainBayes, &out.BayesWeight, &out.BayesDedupHours,
		&out.AutoBlockIP, &out.BlockIPThreshold, &out.BlockIPTTLHours,
		&out.AutoBlockDomain, &out.BlockDomainThreshold, &out.BlockWindowMinutes,
		&out.ProtectFreeProviders, &ipsJSON, &domsJSON,
		&targetsJSON, &out.HitRetentionDays, &out.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	decodeSpamTrapJSONSlices(ipsJSON, domsJSON, targetsJSON, &out)
	return out, nil
}

func decodeSpamTrapJSONSlices(ipsJSON, domsJSON, targetsJSON string, out *SpamTrapSettings) {
	out.ExemptIPs = decodeSpamTrapStringSlice(ipsJSON)
	out.ExemptDomains = decodeSpamTrapStringSlice(domsJSON)
	if targetsJSON != "" {
		if err := json.Unmarshal([]byte(targetsJSON), &out.AlertTargetIDs); err != nil {
			out.AlertTargetIDs = []int64{}
		}
	}
	if out.AlertTargetIDs == nil {
		out.AlertTargetIDs = []int64{}
	}
}

func decodeSpamTrapStringSlice(raw string) []string {
	var out []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			return []string{}
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

// SetSpamTrapSettings validates and persists singleton spam trap settings.
func (d *SQLDirectory) SetSpamTrapSettings(in SpamTrapSettings) error {
	clean, err := ValidateSpamTrapSettings(in)
	if err != nil {
		return err
	}
	ipsJSON, err := json.Marshal(clean.ExemptIPs)
	if err != nil {
		return err
	}
	domsJSON, err := json.Marshal(clean.ExemptDomains)
	if err != nil {
		return err
	}
	targetsJSON, err := json.Marshal(clean.AlertTargetIDs)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	return execDBNoResult(d.db, `
		INSERT INTO spam_trap_settings (
			id, enabled, default_smtp_action, drop_mixed_recipients,
			auto_train_bayes, bayes_weight, bayes_dedup_hours,
			auto_block_ip, block_ip_threshold, block_ip_ttl_hours,
			auto_block_domain, block_domain_threshold, block_window_minutes,
			protect_free_providers, exempt_ips_json, exempt_domains_json,
			alert_target_ids_json, hit_retention_days, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			enabled = VALUES(enabled),
			default_smtp_action = VALUES(default_smtp_action),
			drop_mixed_recipients = VALUES(drop_mixed_recipients),
			auto_train_bayes = VALUES(auto_train_bayes),
			bayes_weight = VALUES(bayes_weight),
			bayes_dedup_hours = VALUES(bayes_dedup_hours),
			auto_block_ip = VALUES(auto_block_ip),
			block_ip_threshold = VALUES(block_ip_threshold),
			block_ip_ttl_hours = VALUES(block_ip_ttl_hours),
			auto_block_domain = VALUES(auto_block_domain),
			block_domain_threshold = VALUES(block_domain_threshold),
			block_window_minutes = VALUES(block_window_minutes),
			protect_free_providers = VALUES(protect_free_providers),
			exempt_ips_json = VALUES(exempt_ips_json),
			exempt_domains_json = VALUES(exempt_domains_json),
			alert_target_ids_json = VALUES(alert_target_ids_json),
			hit_retention_days = VALUES(hit_retention_days),
			updated_at = VALUES(updated_at)`,
		clean.Enabled, clean.DefaultSMTPAction, clean.DropMixedRecipients,
		clean.AutoTrainBayes, clean.BayesWeight, clean.BayesDedupHours,
		clean.AutoBlockIP, clean.BlockIPThreshold, clean.BlockIPTTLHours,
		clean.AutoBlockDomain, clean.BlockDomainThreshold, clean.BlockWindowMinutes,
		clean.ProtectFreeProviders, string(ipsJSON), string(domsJSON),
		string(targetsJSON), clean.HitRetentionDays, now,
	)
}

const spamTrapSelectCols = `t.id, t.domain_id, COALESCE(d.domainname, ''), t.address, t.trap_type, t.smtp_action,
	t.enabled, t.note, t.hit_count, t.last_hit_at, t.created_by, t.created_at, t.updated_at`

func scanSpamTrap(scan func(dest ...any) error) (SpamTrap, error) {
	var t SpamTrap
	err := scan(
		&t.ID, &t.DomainID, &t.DomainName, &t.Address, &t.TrapType, &t.SMTPAction,
		&t.Enabled, &t.Note, &t.HitCount, &t.LastHitAt, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt,
	)
	return t, err
}

// ListSpamTraps lists spam traps across all domains or within domainIDs.
func (d *SQLDirectory) ListSpamTraps(all bool, domainIDs []int64) (out []SpamTrap, err error) {
	if !all && len(domainIDs) == 0 {
		return []SpamTrap{}, nil
	}
	var rows *sql.Rows
	if all {
		rows, err = d.db.Query(`SELECT ` + spamTrapSelectCols + `
			FROM spam_traps t LEFT JOIN domains d ON d.id = t.domain_id
			ORDER BY t.address`)
	} else {
		ph, args := int64InClause(domainIDs)
		// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
		rows, err = d.db.Query(`SELECT `+spamTrapSelectCols+`
			FROM spam_traps t LEFT JOIN domains d ON d.id = t.domain_id
			WHERE t.domain_id IN (`+ph+`) ORDER BY t.address`, args...)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SpamTrap{}
	for rows.Next() {
		item, sErr := scanSpamTrap(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetSpamTrap returns one spam trap by id.
func (d *SQLDirectory) GetSpamTrap(id int64) (SpamTrap, bool, error) {
	item, err := scanSpamTrap(d.db.QueryRow(`SELECT `+spamTrapSelectCols+`
		FROM spam_traps t LEFT JOIN domains d ON d.id = t.domain_id
		WHERE t.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SpamTrap{}, false, nil
	}
	if err != nil {
		return SpamTrap{}, false, err
	}
	return item, true, nil
}

// LookupActiveSpamTrap finds an enabled spam trap matching address (case-insensitive).
func (d *SQLDirectory) LookupActiveSpamTrap(address string) (SpamTrap, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(address))
	if clean == "" {
		return SpamTrap{}, false, nil
	}
	item, err := scanSpamTrap(d.db.QueryRow(`SELECT `+spamTrapSelectCols+`
		FROM spam_traps t LEFT JOIN domains d ON d.id = t.domain_id
		WHERE t.address = ? AND t.enabled = 1`, clean).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return SpamTrap{}, false, nil
	}
	if err != nil {
		return SpamTrap{}, false, err
	}
	return item, true, nil
}

// CreateSpamTrap validates and inserts a new spam trap after verifying no account, alias, list, or masked email collides.
func (d *SQLDirectory) CreateSpamTrap(in SpamTrap) (out SpamTrap, err error) {
	addr, trapType, action, err := validateSpamTrapAddressAndType(in.Address, in.TrapType, in.SMTPAction)
	if err != nil {
		return SpamTrap{}, err
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 512 {
		return SpamTrap{}, errors.New("directory: spam trap note exceeds 512 bytes")
	}
	domName := domainFromEmail(addr)
	var domainID int64
	if err := d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`, domName).Scan(&domainID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SpamTrap{}, fmt.Errorf("directory: domain %q not found", domName)
		}
		return SpamTrap{}, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return SpamTrap{}, err
	}
	defer rollbackTx(tx, &err)
	if err := checkAliasFree(tx, addr); err != nil {
		return SpamTrap{}, err
	}
	now := time.Now().UTC().Unix()
	res, err := tx.Exec(`INSERT INTO spam_traps (
		domain_id, address, trap_type, smtp_action, enabled, note, created_by, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		domainID, addr, trapType, action, in.Enabled, note, strings.TrimSpace(in.CreatedBy), now, now)
	if err != nil {
		return SpamTrap{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return SpamTrap{}, err
	}
	if err := tx.Commit(); err != nil {
		return SpamTrap{}, err
	}
	return SpamTrap{
		ID: id, DomainID: domainID, DomainName: domName, Address: addr,
		TrapType: trapType, SMTPAction: action, Enabled: in.Enabled, Note: note,
		CreatedBy: strings.TrimSpace(in.CreatedBy), CreatedAt: now, UpdatedAt: now,
	}, nil
}

// UpdateSpamTrap modifies mutable fields (trap_type, smtp_action, enabled, note) of an existing spam trap.
func (d *SQLDirectory) UpdateSpamTrap(in SpamTrap) (SpamTrap, bool, error) {
	cur, found, err := d.GetSpamTrap(in.ID)
	if err != nil || !found {
		return SpamTrap{}, found, err
	}
	_, trapType, action, err := validateSpamTrapAddressAndType(cur.Address, in.TrapType, in.SMTPAction)
	if err != nil {
		return SpamTrap{}, false, err
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 512 {
		return SpamTrap{}, false, errors.New("directory: spam trap note exceeds 512 bytes")
	}
	now := time.Now().UTC().Unix()
	if err := execDBNoResult(d.db, `UPDATE spam_traps SET trap_type = ?, smtp_action = ?, enabled = ?, note = ?, updated_at = ? WHERE id = ?`,
		trapType, action, in.Enabled, note, now, in.ID); err != nil {
		return SpamTrap{}, false, err
	}
	cur.TrapType = trapType
	cur.SMTPAction = action
	cur.Enabled = in.Enabled
	cur.Note = note
	cur.UpdatedAt = now
	return cur, true, nil
}

// DeleteSpamTrap deletes one spam trap by id.
func (d *SQLDirectory) DeleteSpamTrap(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM spam_traps WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RecordSpamTrapHit logs a hit and increments aggregate counters on the trap row.
func (d *SQLDirectory) RecordSpamTrapHit(hit SpamTrapHit) (id int64, err error) {
	now := hit.OccurredAt
	if now == 0 {
		now = time.Now().UTC().Unix()
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	res, err := tx.Exec(`INSERT INTO spam_trap_hits (
		trap_id, domain_id, trap_address, trap_type, remote_ip, helo, mail_from, sender_domain,
		subject, message_id, body_sha256, message_size, smtp_action,
		bayes_trained, bayes_skipped_reason, ip_blocked, domain_blocked, blocked_pattern,
		mixed_recipients, occurred_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hit.TrapID, hit.DomainID, strings.ToLower(strings.TrimSpace(hit.TrapAddress)), hit.TrapType,
		truncateString(strings.TrimSpace(hit.RemoteIP), 64),
		truncateString(strings.TrimSpace(hit.HELO), 255),
		truncateString(strings.ToLower(strings.TrimSpace(hit.MailFrom)), 255),
		truncateString(strings.ToLower(strings.TrimSpace(hit.SenderDomain)), 255),
		truncateString(strings.TrimSpace(hit.Subject), 512),
		truncateString(strings.TrimSpace(hit.MessageID), 255),
		truncateString(strings.ToLower(strings.TrimSpace(hit.BodySHA256)), 64),
		hit.MessageSize, hit.SMTPAction,
		hit.BayesTrained, truncateString(hit.BayesSkippedReason, 64),
		hit.IPBlocked, hit.DomainBlocked, truncateString(hit.BlockedPattern, 255),
		hit.MixedRecipients, now,
	)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE spam_traps SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?`, now, hit.TrapID); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

// ListSpamTrapHits queries spam trap hits ordered newest first.
func (d *SQLDirectory) ListSpamTrapHits(f SpamTrapHitFilter) (out []SpamTrapHit, err error) {
	if !f.AllScopes && len(f.DomainIDs) == 0 {
		return []SpamTrapHit{}, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	where, args := buildSpamTrapHitWhere(f)
	args = append(args, limit, max(f.Offset, 0))
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	query := `SELECT id, trap_id, domain_id, trap_address, trap_type, remote_ip, helo, mail_from, sender_domain,
		subject, message_id, body_sha256, message_size, smtp_action,
		bayes_trained, bayes_skipped_reason, ip_blocked, domain_blocked, blocked_pattern,
		mixed_recipients, occurred_at
		FROM spam_trap_hits ` + where + ` ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SpamTrapHit{}
	for rows.Next() {
		item, sErr := scanSpamTrapHit(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func buildSpamTrapHitWhere(f SpamTrapHitFilter) (string, []any) {
	var parts []string
	var args []any
	if !f.AllScopes {
		ph, domArgs := int64InClause(f.DomainIDs)
		parts = append(parts, "domain_id IN ("+ph+")")
		args = append(args, domArgs...)
	}
	if f.TrapID > 0 {
		parts = append(parts, "trap_id = ?")
		args = append(args, f.TrapID)
	}
	if ip := strings.TrimSpace(f.RemoteIP); ip != "" {
		parts = append(parts, "remote_ip = ?")
		args = append(args, ip)
	}
	if dom := strings.ToLower(strings.TrimSpace(f.SenderDomain)); dom != "" {
		parts = append(parts, "sender_domain = ?")
		args = append(args, dom)
	}
	if len(parts) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(parts, " AND "), args
}

func scanSpamTrapHit(scan func(dest ...any) error) (SpamTrapHit, error) {
	var h SpamTrapHit
	err := scan(
		&h.ID, &h.TrapID, &h.DomainID, &h.TrapAddress, &h.TrapType, &h.RemoteIP, &h.HELO, &h.MailFrom, &h.SenderDomain,
		&h.Subject, &h.MessageID, &h.BodySHA256, &h.MessageSize, &h.SMTPAction,
		&h.BayesTrained, &h.BayesSkippedReason, &h.IPBlocked, &h.DomainBlocked, &h.BlockedPattern,
		&h.MixedRecipients, &h.OccurredAt,
	)
	return h, err
}

// HasRecentSpamTrapBodyHash reports whether sha256Hex was already trained on a spam trap hit since sinceUnix.
func (d *SQLDirectory) HasRecentSpamTrapBodyHash(sha256Hex string, sinceUnix int64) (bool, error) {
	clean := strings.ToLower(strings.TrimSpace(sha256Hex))
	if clean == "" {
		return false, nil
	}
	var one int
	err := d.db.QueryRow(`SELECT 1 FROM spam_trap_hits WHERE body_sha256 = ? AND bayes_trained = 1 AND occurred_at >= ? LIMIT 1`,
		clean, sinceUnix).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// CountRecentSpamTrapHitsByIP counts hits from ip since sinceUnix.
func (d *SQLDirectory) CountRecentSpamTrapHitsByIP(ip string, sinceUnix int64) (int, error) {
	clean := strings.TrimSpace(ip)
	if clean == "" {
		return 0, nil
	}
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM spam_trap_hits WHERE remote_ip = ? AND occurred_at >= ?`,
		clean, sinceUnix).Scan(&cnt)
	return cnt, err
}

// CountRecentSpamTrapHitsBySenderDomain counts hits from senderDomain since sinceUnix.
func (d *SQLDirectory) CountRecentSpamTrapHitsBySenderDomain(senderDomain string, sinceUnix int64) (int, error) {
	clean := strings.ToLower(strings.TrimSpace(senderDomain))
	if clean == "" {
		return 0, nil
	}
	var cnt int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM spam_trap_hits WHERE sender_domain = ? AND occurred_at >= ?`,
		clean, sinceUnix).Scan(&cnt)
	return cnt, err
}

// IsSpamTrapIPBlocked reports whether ip has an active (unexpired or permanent) block entry.
func (d *SQLDirectory) IsSpamTrapIPBlocked(ip string, nowUnix int64) (SpamTrapBlockedIP, bool, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return SpamTrapBlockedIP{}, false, nil
	}
	var b SpamTrapBlockedIP
	err = d.db.QueryRow(`SELECT id, ip, reason, hit_count, first_hit_at, last_hit_at, expires_at, created_by
		FROM spam_trap_blocked_ips
		WHERE ip = ? AND (expires_at = 0 OR expires_at > ?)`, addr.Unmap().String(), nowUnix).Scan(
		&b.ID, &b.IP, &b.Reason, &b.HitCount, &b.FirstHitAt, &b.LastHitAt, &b.ExpiresAt, &b.CreatedBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SpamTrapBlockedIP{}, false, nil
	}
	if err != nil {
		return SpamTrapBlockedIP{}, false, err
	}
	return b, true, nil
}

// UpsertSpamTrapBlockedIP creates or refreshes a blocked IP row.
func (d *SQLDirectory) UpsertSpamTrapBlockedIP(in SpamTrapBlockedIP) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		return fmt.Errorf("directory: invalid IP address %q", in.IP)
	}
	cleanIP := addr.Unmap().String()
	now := in.LastHitAt
	if now == 0 {
		now = time.Now().UTC().Unix()
	}
	first := in.FirstHitAt
	if first == 0 {
		first = now
	}
	hits := max(in.HitCount, 1)
	return execDBNoResult(d.db, `
		INSERT INTO spam_trap_blocked_ips (ip, reason, hit_count, first_hit_at, last_hit_at, expires_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			reason = VALUES(reason),
			hit_count = GREATEST(hit_count + 1, VALUES(hit_count)),
			last_hit_at = VALUES(last_hit_at),
			expires_at = CASE
				WHEN expires_at = 0 OR VALUES(expires_at) = 0 THEN 0
				ELSE GREATEST(expires_at, VALUES(expires_at))
			END`,
		cleanIP, truncateString(strings.TrimSpace(in.Reason), 512), hits, first, now, in.ExpiresAt, truncateString(strings.TrimSpace(in.CreatedBy), 255),
	)
}

// ListSpamTrapBlockedIPs lists active (and optionally expired) blocked IP records.
func (d *SQLDirectory) ListSpamTrapBlockedIPs(includeExpired bool, nowUnix int64) (out []SpamTrapBlockedIP, err error) {
	var rows *sql.Rows
	if includeExpired {
		rows, err = d.db.Query(`SELECT id, ip, reason, hit_count, first_hit_at, last_hit_at, expires_at, created_by
			FROM spam_trap_blocked_ips ORDER BY last_hit_at DESC, id DESC`)
	} else {
		rows, err = d.db.Query(`SELECT id, ip, reason, hit_count, first_hit_at, last_hit_at, expires_at, created_by
			FROM spam_trap_blocked_ips WHERE expires_at = 0 OR expires_at > ? ORDER BY last_hit_at DESC, id DESC`, nowUnix)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = []SpamTrapBlockedIP{}
	for rows.Next() {
		var b SpamTrapBlockedIP
		if sErr := rows.Scan(&b.ID, &b.IP, &b.Reason, &b.HitCount, &b.FirstHitAt, &b.LastHitAt, &b.ExpiresAt, &b.CreatedBy); sErr != nil {
			return nil, sErr
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteSpamTrapBlockedIP removes an IP block entry.
func (d *SQLDirectory) DeleteSpamTrapBlockedIP(ip string) (bool, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, fmt.Errorf("directory: invalid IP address %q", ip)
	}
	res, err := d.db.Exec(`DELETE FROM spam_trap_blocked_ips WHERE ip = ?`, addr.Unmap().String())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneSpamTrapData deletes expired temporary IP blocks and hit records older than hitCutoffUnix.
func (d *SQLDirectory) PruneSpamTrapData(nowUnix, hitCutoffUnix int64) (expiredIPs, prunedHits int64, err error) {
	resIP, err := d.db.Exec(`DELETE FROM spam_trap_blocked_ips WHERE expires_at > 0 AND expires_at <= ?`, nowUnix)
	if err != nil {
		return 0, 0, err
	}
	expiredIPs, err = resIP.RowsAffected()
	if err != nil {
		return 0, 0, err
	}
	resHits, err := d.db.Exec(`DELETE FROM spam_trap_hits WHERE occurred_at < ?`, hitCutoffUnix)
	if err != nil {
		return expiredIPs, 0, err
	}
	prunedHits, err = resHits.RowsAffected()
	return expiredIPs, prunedHits, err
}

// GetSpamTrapStats returns aggregate counts scoped to all domains or domainIDs.
func (d *SQLDirectory) GetSpamTrapStats(all bool, domainIDs []int64, sinceUnix int64) (SpamTrapStats, error) {
	var st SpamTrapStats
	now := time.Now().UTC().Unix()
	if !all && len(domainIDs) == 0 {
		return st, nil
	}
	if err := d.queryTrapCounts(&st, all, domainIDs); err != nil {
		return st, err
	}
	if err := d.queryHitStats(&st, all, domainIDs, sinceUnix); err != nil {
		return st, err
	}
	if all {
		if err := d.db.QueryRow(`SELECT COUNT(*) FROM spam_trap_blocked_ips WHERE expires_at = 0 OR expires_at > ?`, now).Scan(&st.ActiveBlockedIP); err != nil {
			return st, err
		}
	}
	return st, nil
}

func (d *SQLDirectory) queryTrapCounts(st *SpamTrapStats, all bool, domainIDs []int64) error {
	if all {
		return d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(enabled), 0) FROM spam_traps`).Scan(&st.TotalTraps, &st.EnabledTraps)
	}
	ph, args := int64InClause(domainIDs)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	return d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(enabled), 0) FROM spam_traps WHERE domain_id IN (`+ph+`)`, args...).Scan(&st.TotalTraps, &st.EnabledTraps)
}

func (d *SQLDirectory) queryHitStats(st *SpamTrapStats, all bool, domainIDs []int64, sinceUnix int64) error {
	if all {
		return d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(bayes_trained), 0), COALESCE(SUM(domain_blocked), 0) FROM spam_trap_hits WHERE occurred_at >= ?`, sinceUnix).
			Scan(&st.RecentHits, &st.BayesTrained, &st.DomainBlocks)
	}
	ph, domArgs := int64InClause(domainIDs)
	args := append([]any{sinceUnix}, domArgs...)
	// #nosec G202 -- ph is a list of "?" placeholders matching domainIDs
	return d.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(bayes_trained), 0), COALESCE(SUM(domain_blocked), 0) FROM spam_trap_hits WHERE occurred_at >= ? AND domain_id IN (`+ph+`)`, args...).
		Scan(&st.RecentHits, &st.BayesTrained, &st.DomainBlocks)
}

func int64InClause(ids []int64) (string, []any) {
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		ph[i] = "?"
		args[i] = ids[i]
	}
	return strings.Join(ph, ","), args
}
