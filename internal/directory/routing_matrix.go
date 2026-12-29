package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Domain matching modes, local-part matching modes, delivery dispositions, and target types
// for wildcard subdomain and regex recipient routing matrix rules.
const (
	RoutingDomainModeExact          = "exact"
	RoutingDomainModeWildcardSingle = "wildcard_single"
	RoutingDomainModeWildcardMulti  = "wildcard_multi"
	RoutingDomainModeRegex          = "regex"

	RoutingLocalModeAny   = "any"
	RoutingLocalModeExact = "exact"
	RoutingLocalModeGlob  = "glob"
	RoutingLocalModeRegex = "regex"

	RoutingDeliveryOverride = "override"
	RoutingDeliveryCopy     = "copy"
	RoutingDeliveryConsume  = "consume"

	RoutingTargetMailbox        = "mailbox"
	RoutingTargetMList          = "mlist"
	RoutingTargetInboundWebhook = "inbound_webhook"
	RoutingTargetRelay          = "relay"
	RoutingTargetReject         = "reject"
	RoutingTargetDrop           = "drop"

	RoutingDefaultRejectReason = "recipient rejected by routing policy"
	LockRoutingMatrixPrune     = "hermex_routing_matrix_prune"

	maxRoutingPatternLen = 256
	maxRoutingFolderLen  = 128
	maxRoutingHeaderCnt  = 10
	maxParentDomainDepth = 8
)

var (
	validRoutingDomainModes = []string{
		RoutingDomainModeExact,
		RoutingDomainModeWildcardSingle,
		RoutingDomainModeWildcardMulti,
		RoutingDomainModeRegex,
	}
	validRoutingLocalModes = []string{
		RoutingLocalModeAny,
		RoutingLocalModeExact,
		RoutingLocalModeGlob,
		RoutingLocalModeRegex,
	}
	validRoutingDeliveryModes = []string{
		RoutingDeliveryOverride,
		RoutingDeliveryCopy,
		RoutingDeliveryConsume,
	}
	validRoutingTargetTypes = []string{
		RoutingTargetMailbox,
		RoutingTargetMList,
		RoutingTargetInboundWebhook,
		RoutingTargetRelay,
		RoutingTargetReject,
		RoutingTargetDrop,
	}
	routingHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	routingDNSLabelRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// RecipientRoutingRule defines one wildcard subdomain or regex recipient routing rule.
type RecipientRoutingRule struct {
	ID                   int64  `json:"id"`
	DomainID             int64  `json:"domain_id"`
	DomainName           string `json:"domain_name"`
	Name                 string `json:"name"`
	Priority             int    `json:"priority"`
	Enabled              bool   `json:"enabled"`
	DomainMatchMode      string `json:"domain_match_mode"`
	DomainPattern        string `json:"domain_pattern"`
	LocalMatchMode       string `json:"local_match_mode"`
	LocalPattern         string `json:"local_pattern"`
	SenderPattern        string `json:"sender_pattern"`
	ApplyToExisting      bool   `json:"apply_to_existing"`
	DeliveryMode         string `json:"delivery_mode"`
	TargetType           string `json:"target_type"`
	TargetValue          string `json:"target_value"`
	TargetFolder         string `json:"target_folder"`
	TargetInboundRouteID *int64 `json:"target_inbound_route_id,omitempty"`
	RelayPriority        *int   `json:"relay_priority,omitempty"`
	RejectReason         string `json:"reject_reason"`
	AddHeadersJSON       string `json:"add_headers_json"`
	StopProcessing       bool   `json:"stop_processing"`
	HitCount             int64  `json:"hit_count"`
	LastHitAt            int64  `json:"last_hit_at"`
	Note                 string `json:"note"`
	CreatedAt            int64  `json:"created_at"`
	UpdatedAt            int64  `json:"updated_at"`
}

// RecipientRoutingHit records one matched recipient routing matrix event.
type RecipientRoutingHit struct {
	ID                int64  `json:"id"`
	RuleID            int64  `json:"rule_id"`
	RuleName          string `json:"rule_name"`
	DomainID          int64  `json:"domain_id"`
	DomainName        string `json:"domain_name"`
	EnvelopeFrom      string `json:"envelope_from"`
	OriginalRecipient string `json:"original_recipient"`
	ResolvedTarget    string `json:"resolved_target"`
	TargetType        string `json:"target_type"`
	TargetFolder      string `json:"target_folder"`
	Action            string `json:"action"`
	RemoteIP          string `json:"remote_ip"`
	OccurredAt        int64  `json:"occurred_at"`
}

// RecipientRoutingHitFilter narrows queries to ListRecipientRoutingHits.
type RecipientRoutingHitFilter struct {
	AllScopes bool
	DomainIDs []int64
	RuleID    int64
	Recipient string
	Limit     int
	Offset    int
}

// RecipientRoutingStats aggregates routing matrix counters for dashboards and CLI/MCP summaries.
type RecipientRoutingStats struct {
	TotalRules    int64 `json:"total_rules"`
	EnabledRules  int64 `json:"enabled_rules"`
	WildcardRules int64 `json:"wildcard_rules"`
	RecentHits    int64 `json:"recent_hits"`
	RejectHits    int64 `json:"reject_hits"`
	WebhookHits   int64 `json:"webhook_hits"`
	RelayHits     int64 `json:"relay_hits"`
	MailboxHits   int64 `json:"mailbox_hits"`
}

const routingRuleCols = `id, domain_id, domain_name, name, priority, enabled, domain_match_mode,
	domain_pattern, local_match_mode, local_pattern, sender_pattern, apply_to_existing,
	delivery_mode, target_type, target_value, target_folder, target_inbound_route_id,
	relay_priority, reject_reason, add_headers_json, stop_processing, hit_count, last_hit_at,
	note, created_at, updated_at`

// CandidateParentDomains returns domain and its parent suffixes up to maxParentDomainDepth labels,
// excluding single-label TLDs. Example: "a.b.example.com" -> ["a.b.example.com", "b.example.com", "example.com"].
func CandidateParentDomains(domain string) []string {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || !strings.Contains(d, ".") {
		return nil
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return nil
	}
	limit := min(len(parts)-1, maxParentDomainDepth)
	out := make([]string, 0, limit)
	for i := range limit {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// ValidRoutingDomainMode reports whether mode is a supported domain match mode.
func ValidRoutingDomainMode(mode string) bool {
	return slices.Contains(validRoutingDomainModes, strings.ToLower(strings.TrimSpace(mode)))
}

// ValidRoutingLocalMode reports whether mode is a supported local-part match mode.
func ValidRoutingLocalMode(mode string) bool {
	return slices.Contains(validRoutingLocalModes, strings.ToLower(strings.TrimSpace(mode)))
}

// ValidRoutingDeliveryMode reports whether mode is a supported routing disposition.
func ValidRoutingDeliveryMode(mode string) bool {
	return slices.Contains(validRoutingDeliveryModes, strings.ToLower(strings.TrimSpace(mode)))
}

// ValidRoutingTargetType reports whether targetType is a supported routing target type.
func ValidRoutingTargetType(targetType string) bool {
	return slices.Contains(validRoutingTargetTypes, strings.ToLower(strings.TrimSpace(targetType)))
}

// IsValidSubdomainLabel checks whether label is a valid RFC 1035 DNS label.
func IsValidSubdomainLabel(label string) bool {
	return routingDNSLabelRe.MatchString(strings.ToLower(label))
}

func (d *SQLDirectory) scanRoutingRule(row interface{ Scan(...any) error }) (RecipientRoutingRule, error) {
	var r RecipientRoutingRule
	var enabled, applyExisting, stopProc int
	var inbID sql.NullInt64
	var relayPrio sql.NullInt64
	err := row.Scan(
		&r.ID, &r.DomainID, &r.DomainName, &r.Name, &r.Priority, &enabled,
		&r.DomainMatchMode, &r.DomainPattern, &r.LocalMatchMode, &r.LocalPattern,
		&r.SenderPattern, &applyExisting, &r.DeliveryMode, &r.TargetType,
		&r.TargetValue, &r.TargetFolder, &inbID, &relayPrio, &r.RejectReason,
		&r.AddHeadersJSON, &stopProc, &r.HitCount, &r.LastHitAt, &r.Note,
		&r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return RecipientRoutingRule{}, err
	}
	r.Enabled = enabled != 0
	r.ApplyToExisting = applyExisting != 0
	r.StopProcessing = stopProc != 0
	if inbID.Valid {
		v := inbID.Int64
		r.TargetInboundRouteID = &v
	}
	if relayPrio.Valid {
		v := int(relayPrio.Int64)
		r.RelayPriority = &v
	}
	return r, nil
}

// ListRecipientRoutingRules returns routing rules visible to all or the given domainIDs.
func (d *SQLDirectory) ListRecipientRoutingRules(all bool, domainIDs []int64) ([]RecipientRoutingRule, error) {
	if !all && len(domainIDs) == 0 {
		return nil, nil
	}
	where := ""
	var args []any
	if !all {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(domainIDs)), ",")
		where = ` WHERE domain_id IN (` + ph + `)`
		for i := range domainIDs {
			args = append(args, domainIDs[i])
		}
	}
	q := `SELECT ` + routingRuleCols + ` FROM recipient_routing_rules` + where + ` ORDER BY domain_id ASC, priority ASC, id ASC`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (RecipientRoutingRule, error) {
		return d.scanRoutingRule(rows)
	})
}

// ListActiveRecipientRoutingRulesForDomain returns enabled rules for domainName and any
// hosted parent domain candidates, ordered from most specific domain to least specific,
// then by priority ASC, id ASC.
func (d *SQLDirectory) ListActiveRecipientRoutingRulesForDomain(domainName string) ([]RecipientRoutingRule, error) {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainName), "."))
	cands := CandidateParentDomains(dom)
	if len(cands) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(cands)), ",")
	args := make([]any, 0, len(cands)+1)
	for i := range cands {
		args = append(args, cands[i])
	}
	args = append(args, dom)
	// #nosec G201 -- placeholders match len(cands) exactly
	q := `SELECT ` + routingRuleCols + ` FROM recipient_routing_rules
		WHERE domain_name IN (` + ph + `) AND enabled = 1
		ORDER BY CASE WHEN domain_name = ? THEN 0 ELSE 1 END, LENGTH(domain_name) DESC, priority ASC, id ASC`
	return queryRows(d.db, q, args, func(rows *sql.Rows) (RecipientRoutingRule, error) {
		return d.scanRoutingRule(rows)
	})
}

// HasWildcardRoutingForDomain reports whether domainName has at least one enabled
// wildcard subdomain or regex domain routing rule.
func (d *SQLDirectory) HasWildcardRoutingForDomain(domainName string) (bool, error) {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domainName), "."))
	if dom == "" {
		return false, nil
	}
	var one int
	err := d.db.QueryRow(
		`SELECT 1 FROM recipient_routing_rules
		 WHERE domain_name = ? AND enabled = 1
		   AND domain_match_mode IN ('wildcard_single', 'wildcard_multi', 'regex')
		 LIMIT 1`, dom).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// GetRecipientRoutingRule fetches one routing rule by ID.
func (d *SQLDirectory) GetRecipientRoutingRule(id int64) (RecipientRoutingRule, bool, error) {
	row := d.db.QueryRow(`SELECT `+routingRuleCols+` FROM recipient_routing_rules WHERE id = ?`, id)
	r, err := d.scanRoutingRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RecipientRoutingRule{}, false, nil
	}
	if err != nil {
		return RecipientRoutingRule{}, false, err
	}
	return r, true, nil
}

// CreateRecipientRoutingRule validates and inserts a new routing matrix rule.
func (d *SQLDirectory) CreateRecipientRoutingRule(in RecipientRoutingRule) (RecipientRoutingRule, error) {
	clean, err := d.normalizeAndValidateRoutingRule(in)
	if err != nil {
		return RecipientRoutingRule{}, err
	}
	now := time.Now().UTC().Unix()
	inbID, relayPrio := nullableRoutingInts(clean)
	res, err := d.db.Exec(
		`INSERT INTO recipient_routing_rules
		   (domain_id, domain_name, name, priority, enabled, domain_match_mode, domain_pattern,
		    local_match_mode, local_pattern, sender_pattern, apply_to_existing, delivery_mode,
		    target_type, target_value, target_folder, target_inbound_route_id, relay_priority,
		    reject_reason, add_headers_json, stop_processing, note, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.DomainID, clean.DomainName, capString(clean.Name, 128), clean.Priority,
		boolInt(clean.Enabled), clean.DomainMatchMode, capString(clean.DomainPattern, 255),
		clean.LocalMatchMode, capString(clean.LocalPattern, 255), capString(clean.SenderPattern, 255),
		boolInt(clean.ApplyToExisting), clean.DeliveryMode, clean.TargetType,
		capString(clean.TargetValue, 320), capString(clean.TargetFolder, 255),
		inbID, relayPrio, capString(clean.RejectReason, 255), clean.AddHeadersJSON,
		boolInt(clean.StopProcessing), capString(clean.Note, 512), now, now,
	)
	if err != nil {
		return RecipientRoutingRule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return RecipientRoutingRule{}, err
	}
	saved, found, err := d.GetRecipientRoutingRule(id)
	if err != nil {
		return RecipientRoutingRule{}, err
	}
	if !found {
		return RecipientRoutingRule{}, errors.New("directory: created routing rule not found")
	}
	return saved, nil
}

// UpdateRecipientRoutingRule validates and updates an existing routing matrix rule.
func (d *SQLDirectory) UpdateRecipientRoutingRule(in RecipientRoutingRule) (RecipientRoutingRule, bool, error) {
	if in.ID <= 0 {
		return RecipientRoutingRule{}, false, errors.New("directory: routing rule id is required")
	}
	cur, found, err := d.GetRecipientRoutingRule(in.ID)
	if err != nil || !found {
		return RecipientRoutingRule{}, found, err
	}
	if in.DomainID <= 0 {
		in.DomainID = cur.DomainID
	}
	clean, err := d.normalizeAndValidateRoutingRule(in)
	if err != nil {
		return RecipientRoutingRule{}, true, err
	}
	now := time.Now().UTC().Unix()
	inbID, relayPrio := nullableRoutingInts(clean)
	res, err := d.db.Exec(
		`UPDATE recipient_routing_rules
		    SET domain_id = ?, domain_name = ?, name = ?, priority = ?, enabled = ?,
		        domain_match_mode = ?, domain_pattern = ?, local_match_mode = ?, local_pattern = ?,
		        sender_pattern = ?, apply_to_existing = ?, delivery_mode = ?, target_type = ?,
		        target_value = ?, target_folder = ?, target_inbound_route_id = ?, relay_priority = ?,
		        reject_reason = ?, add_headers_json = ?, stop_processing = ?, note = ?, updated_at = ?
		  WHERE id = ?`,
		clean.DomainID, clean.DomainName, capString(clean.Name, 128), clean.Priority,
		boolInt(clean.Enabled), clean.DomainMatchMode, capString(clean.DomainPattern, 255),
		clean.LocalMatchMode, capString(clean.LocalPattern, 255), capString(clean.SenderPattern, 255),
		boolInt(clean.ApplyToExisting), clean.DeliveryMode, clean.TargetType,
		capString(clean.TargetValue, 320), capString(clean.TargetFolder, 255),
		inbID, relayPrio, capString(clean.RejectReason, 255), clean.AddHeadersJSON,
		boolInt(clean.StopProcessing), capString(clean.Note, 512), now, clean.ID,
	)
	if err != nil {
		return RecipientRoutingRule{}, true, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return RecipientRoutingRule{}, true, err
	}
	if affected == 0 {
		return RecipientRoutingRule{}, false, nil
	}
	updated, found, err := d.GetRecipientRoutingRule(clean.ID)
	return updated, found, err
}

// DeleteRecipientRoutingRule removes a routing matrix rule by ID.
func (d *SQLDirectory) DeleteRecipientRoutingRule(id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	res, err := d.db.Exec(`DELETE FROM recipient_routing_rules WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	return affected > 0, err
}

// RecordRecipientRoutingHit inserts one hit log row and increments rule hit counters.
func (d *SQLDirectory) RecordRecipientRoutingHit(hit RecipientRoutingHit) (int64, error) {
	now := hit.OccurredAt
	if now <= 0 {
		now = time.Now().UTC().Unix()
	}
	res, err := d.db.Exec(
		`INSERT INTO recipient_routing_hits
		   (rule_id, rule_name, domain_id, domain_name, envelope_from, original_recipient,
		    resolved_target, target_type, target_folder, action, remote_ip, occurred_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hit.RuleID, capString(hit.RuleName, 128), hit.DomainID,
		strings.ToLower(capString(hit.DomainName, 255)),
		strings.ToLower(capString(hit.EnvelopeFrom, 320)),
		strings.ToLower(capString(hit.OriginalRecipient, 320)),
		strings.ToLower(capString(hit.ResolvedTarget, 320)),
		capString(hit.TargetType, 32), capString(hit.TargetFolder, 255),
		capString(hit.Action, 32), capString(hit.RemoteIP, 64), now,
	)
	if err != nil {
		return 0, err
	}
	if hit.RuleID > 0 {
		if _, uErr := d.db.Exec(
			`UPDATE recipient_routing_rules SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?`,
			now, hit.RuleID,
		); uErr != nil {
			return 0, uErr
		}
	}
	return res.LastInsertId()
}

// ListRecipientRoutingHits returns hit log entries matching filter, newest first.
func (d *SQLDirectory) ListRecipientRoutingHits(f RecipientRoutingHitFilter) ([]RecipientRoutingHit, error) {
	if !f.AllScopes && len(f.DomainIDs) == 0 {
		return nil, nil
	}
	clauses, args := buildRoutingHitFilter(f)
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := max(f.Offset, 0)
	args = append(args, limit, offset)
	// #nosec G201 -- WHERE clauses use parameterized placeholders only
	q := `SELECT id, rule_id, rule_name, domain_id, domain_name, envelope_from,
		original_recipient, resolved_target, target_type, target_folder, action,
		remote_ip, occurred_at
		FROM recipient_routing_hits` + clauses + ` ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?`
	return queryRows(d.db, q, args, scanRoutingHit)
}

func scanRoutingHit(rows *sql.Rows) (RecipientRoutingHit, error) {
	var h RecipientRoutingHit
	err := rows.Scan(
		&h.ID, &h.RuleID, &h.RuleName, &h.DomainID, &h.DomainName,
		&h.EnvelopeFrom, &h.OriginalRecipient, &h.ResolvedTarget,
		&h.TargetType, &h.TargetFolder, &h.Action, &h.RemoteIP, &h.OccurredAt,
	)
	return h, err
}

func buildRoutingHitFilter(f RecipientRoutingHitFilter) (string, []any) {
	var parts []string
	var args []any
	if !f.AllScopes {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.DomainIDs)), ",")
		parts = append(parts, `domain_id IN (`+ph+`)`)
		for i := range f.DomainIDs {
			args = append(args, f.DomainIDs[i])
		}
	}
	if f.RuleID > 0 {
		parts = append(parts, `rule_id = ?`)
		args = append(args, f.RuleID)
	}
	if rcpt := strings.ToLower(strings.TrimSpace(f.Recipient)); rcpt != "" {
		parts = append(parts, `original_recipient LIKE ?`)
		args = append(args, "%"+rcpt+"%")
	}
	if len(parts) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(parts, " AND "), args
}

// PruneRecipientRoutingHits deletes hit records older than cutoffUnix.
func (d *SQLDirectory) PruneRecipientRoutingHits(cutoffUnix int64) (int64, error) {
	res, err := d.db.Exec(`DELETE FROM recipient_routing_hits WHERE occurred_at < ?`, cutoffUnix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// GetRecipientRoutingStats returns aggregated counts for routing rules and recent hits.
func (d *SQLDirectory) GetRecipientRoutingStats(all bool, domainIDs []int64, sinceUnix int64) (RecipientRoutingStats, error) {
	if !all && len(domainIDs) == 0 {
		return RecipientRoutingStats{}, nil
	}
	var st RecipientRoutingStats
	if err := d.fillRoutingRuleStats(&st, all, domainIDs); err != nil {
		return st, err
	}
	if err := d.fillRoutingHitStats(&st, all, domainIDs, sinceUnix); err != nil {
		return st, err
	}
	return st, nil
}

func (d *SQLDirectory) fillRoutingRuleStats(st *RecipientRoutingStats, all bool, domainIDs []int64) error {
	where, args := routingDomainScopeWhere(all, domainIDs)
	// #nosec G201 G202 -- placeholders match len(domainIDs)
	q := `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN enabled = 1 AND domain_match_mode IN ('wildcard_single','wildcard_multi','regex') THEN 1 ELSE 0 END), 0)
		FROM recipient_routing_rules` + where
	return d.db.QueryRow(q, args...).Scan(&st.TotalRules, &st.EnabledRules, &st.WildcardRules)
}

func (d *SQLDirectory) fillRoutingHitStats(st *RecipientRoutingStats, all bool, domainIDs []int64, sinceUnix int64) error {
	var parts []string
	var args []any
	if !all {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(domainIDs)), ",")
		parts = append(parts, `domain_id IN (`+ph+`)`)
		for i := range domainIDs {
			args = append(args, domainIDs[i])
		}
	}
	parts = append(parts, `occurred_at >= ?`)
	args = append(args, sinceUnix)
	// #nosec G201 G202 -- placeholders match len(args)
	q := `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN action = 'reject' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN target_type = 'inbound_webhook' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN target_type = 'relay' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN target_type = 'mailbox' THEN 1 ELSE 0 END), 0)
		FROM recipient_routing_hits WHERE ` + strings.Join(parts, " AND ")
	return d.db.QueryRow(q, args...).Scan(&st.RecentHits, &st.RejectHits, &st.WebhookHits, &st.RelayHits, &st.MailboxHits)
}

func routingDomainScopeWhere(all bool, domainIDs []int64) (string, []any) {
	if all {
		return "", nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(domainIDs)), ",")
	args := make([]any, 0, len(domainIDs))
	for i := range domainIDs {
		args = append(args, domainIDs[i])
	}
	return ` WHERE domain_id IN (` + ph + `)`, args
}

func nullableRoutingInts(r RecipientRoutingRule) (sql.NullInt64, sql.NullInt64) {
	var inb, prio sql.NullInt64
	if r.TargetInboundRouteID != nil && *r.TargetInboundRouteID > 0 {
		inb = sql.NullInt64{Int64: *r.TargetInboundRouteID, Valid: true}
	}
	if r.RelayPriority != nil {
		prio = sql.NullInt64{Int64: int64(*r.RelayPriority), Valid: true}
	}
	return inb, prio
}

func (d *SQLDirectory) normalizeAndValidateRoutingRule(r RecipientRoutingRule) (RecipientRoutingRule, error) {
	if r.DomainID <= 0 {
		return r, errors.New("directory: domain_id is required for routing rules")
	}
	domName, err := d.lookupActiveDomainName(r.DomainID)
	if err != nil {
		return r, err
	}
	r.DomainName = domName
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return r, errors.New("directory: routing rule name is required")
	}
	applyRoutingRuleDefaults(&r)
	if err := validateRoutingMatchFields(&r); err != nil {
		return r, err
	}
	if err := d.validateRoutingTarget(&r); err != nil {
		return r, err
	}
	if err := validateRoutingHeadersJSON(&r); err != nil {
		return r, err
	}
	return r, nil
}

func (d *SQLDirectory) lookupActiveDomainName(domainID int64) (string, error) {
	var name string
	err := d.db.QueryRow(`SELECT domainname FROM domains WHERE id = ?`, domainID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("directory: domain %d not found", domainID)
	}
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(name)), nil
}

func applyRoutingRuleDefaults(r *RecipientRoutingRule) {
	if r.Priority <= 0 {
		r.Priority = 100
	}
	if r.DomainMatchMode == "" {
		r.DomainMatchMode = RoutingDomainModeExact
	}
	r.DomainMatchMode = strings.ToLower(strings.TrimSpace(r.DomainMatchMode))
	r.DomainPattern = strings.TrimSpace(r.DomainPattern)
	if r.LocalMatchMode == "" {
		r.LocalMatchMode = RoutingLocalModeAny
	}
	r.LocalMatchMode = strings.ToLower(strings.TrimSpace(r.LocalMatchMode))
	r.LocalPattern = strings.TrimSpace(r.LocalPattern)
	if r.LocalMatchMode == RoutingLocalModeAny && r.LocalPattern == "" {
		r.LocalPattern = "*"
	}
	r.SenderPattern = strings.TrimSpace(r.SenderPattern)
	if r.DeliveryMode == "" {
		r.DeliveryMode = RoutingDeliveryOverride
	}
	r.DeliveryMode = strings.ToLower(strings.TrimSpace(r.DeliveryMode))
	r.TargetType = strings.ToLower(strings.TrimSpace(r.TargetType))
	r.TargetValue = strings.TrimSpace(r.TargetValue)
	r.TargetFolder = strings.TrimSpace(r.TargetFolder)
	r.RejectReason = strings.TrimSpace(r.RejectReason)
	r.Note = strings.TrimSpace(r.Note)
}

func validateRoutingMatchFields(r *RecipientRoutingRule) error {
	if !ValidRoutingDomainMode(r.DomainMatchMode) {
		return fmt.Errorf("directory: invalid domain_match_mode %q", r.DomainMatchMode)
	}
	if !ValidRoutingLocalMode(r.LocalMatchMode) {
		return fmt.Errorf("directory: invalid local_match_mode %q", r.LocalMatchMode)
	}
	if !ValidRoutingDeliveryMode(r.DeliveryMode) {
		return fmt.Errorf("directory: invalid delivery_mode %q", r.DeliveryMode)
	}
	if err := validateRoutingDomainPattern(r); err != nil {
		return err
	}
	if err := validateRoutingLocalPattern(r); err != nil {
		return err
	}
	return validateRoutingSenderPattern(r.SenderPattern)
}

func validateRoutingDomainPattern(r *RecipientRoutingRule) error {
	if len(r.DomainPattern) > maxRoutingPatternLen {
		return errors.New("directory: domain_pattern exceeds max length")
	}
	switch r.DomainMatchMode {
	case RoutingDomainModeExact:
		return normalizeExactDomainPattern(r)
	case RoutingDomainModeWildcardSingle:
		return normalizeWildcardDomainPattern(r, "*.")
	case RoutingDomainModeWildcardMulti:
		return normalizeWildcardDomainPattern(r, "**.")
	case RoutingDomainModeRegex:
		return validateRoutingRegexPattern("domain_pattern", r.DomainPattern)
	default:
		return fmt.Errorf("directory: unsupported domain_match_mode %q", r.DomainMatchMode)
	}
}

func normalizeExactDomainPattern(r *RecipientRoutingRule) error {
	pat := strings.ToLower(strings.TrimSuffix(r.DomainPattern, "."))
	if pat == "" {
		r.DomainPattern = r.DomainName
		return nil
	}
	if pat != r.DomainName && !strings.HasSuffix(pat, "."+r.DomainName) {
		return fmt.Errorf("directory: domain_pattern %q must belong to domain %q", pat, r.DomainName)
	}
	if pat != r.DomainName {
		prefix := strings.TrimSuffix(pat, "."+r.DomainName)
		if !allValidDNSLabels(prefix) {
			return fmt.Errorf("directory: invalid subdomain labels in %q", pat)
		}
	}
	r.DomainPattern = pat
	return nil
}

func normalizeWildcardDomainPattern(r *RecipientRoutingRule, prefix string) error {
	pat := strings.ToLower(strings.TrimSuffix(r.DomainPattern, "."))
	if pat == "" {
		r.DomainPattern = prefix + r.DomainName
		return nil
	}
	base, ok := strings.CutPrefix(pat, prefix)
	if !ok {
		return fmt.Errorf("directory: %s domain_pattern must start with %q", r.DomainMatchMode, prefix)
	}
	if base != r.DomainName && !strings.HasSuffix(base, "."+r.DomainName) {
		return fmt.Errorf("directory: domain_pattern %q must stay within domain %q", pat, r.DomainName)
	}
	if base != r.DomainName {
		sub := strings.TrimSuffix(base, "."+r.DomainName)
		if !allValidDNSLabels(sub) {
			return fmt.Errorf("directory: invalid wildcard base subdomain in %q", pat)
		}
	}
	r.DomainPattern = pat
	return nil
}

func allValidDNSLabels(prefix string) bool {
	if prefix == "" {
		return false
	}
	parts := strings.Split(prefix, ".")
	for i := range parts {
		if !IsValidSubdomainLabel(parts[i]) {
			return false
		}
	}
	return true
}

func validateRoutingLocalPattern(r *RecipientRoutingRule) error {
	if len(r.LocalPattern) > maxRoutingPatternLen {
		return errors.New("directory: local_pattern exceeds max length")
	}
	if r.LocalMatchMode == RoutingLocalModeAny {
		r.LocalPattern = "*"
		return nil
	}
	if r.LocalPattern == "" {
		return errors.New("directory: local_pattern is required for selected local_match_mode")
	}
	if r.LocalMatchMode == RoutingLocalModeRegex {
		return validateRoutingRegexPattern("local_pattern", r.LocalPattern)
	}
	r.LocalPattern = strings.ToLower(r.LocalPattern)
	return nil
}

func validateRoutingSenderPattern(pat string) error {
	if len(pat) > maxRoutingPatternLen {
		return errors.New("directory: sender_pattern exceeds max length")
	}
	if expr, isRe := strings.CutPrefix(strings.ToLower(pat), "re:"); isRe {
		return validateRoutingRegexPattern("sender_pattern", expr)
	}
	return nil
}

func validateRoutingRegexPattern(field, expr string) error {
	if strings.TrimSpace(expr) == "" {
		return fmt.Errorf("directory: %s regex cannot be empty", field)
	}
	if _, err := regexp.Compile("(?i)^(?:" + expr + ")$"); err != nil {
		return fmt.Errorf("directory: invalid %s regex: %w", field, err)
	}
	return nil
}

func (d *SQLDirectory) validateRoutingTarget(r *RecipientRoutingRule) error {
	if !ValidRoutingTargetType(r.TargetType) {
		return fmt.Errorf("directory: invalid target_type %q", r.TargetType)
	}
	switch r.TargetType {
	case RoutingTargetMailbox:
		return d.validateRoutingMailboxTarget(r)
	case RoutingTargetMList:
		return d.validateRoutingMListTarget(r)
	case RoutingTargetInboundWebhook:
		return d.validateRoutingWebhookTarget(r)
	case RoutingTargetRelay:
		return validateRoutingRelayTarget(r)
	case RoutingTargetReject:
		return validateRoutingRejectTarget(r)
	case RoutingTargetDrop:
		return nil
	default:
		return fmt.Errorf("directory: unsupported target_type %q", r.TargetType)
	}
}

func (d *SQLDirectory) validateRoutingMailboxTarget(r *RecipientRoutingRule) error {
	addr := strings.ToLower(r.TargetValue)
	if addr == "" {
		return errors.New("directory: target_value mailbox address is required")
	}
	var displayType int
	var rowDomain int64
	err := d.db.QueryRow(`SELECT display_type, domain_id FROM users WHERE username = ?`, addr).Scan(&displayType, &rowDomain)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: target mailbox %q not found", addr)
	}
	if err != nil {
		return err
	}
	if displayType != dtMailuser {
		return fmt.Errorf("directory: target %q is not a mailbox account", addr)
	}
	if rowDomain != r.DomainID {
		return fmt.Errorf("directory: target mailbox %q must belong to domain %q", addr, r.DomainName)
	}
	if err := validateRoutingFolderTemplate(r.TargetFolder); err != nil {
		return err
	}
	r.TargetValue = addr
	return nil
}

func validateRoutingFolderTemplate(folder string) error {
	if folder == "" {
		return nil
	}
	if len(folder) > maxRoutingFolderLen {
		return errors.New("directory: target_folder exceeds max length")
	}
	if strings.Contains(folder, "..") || strings.ContainsAny(folder, "\r\n\x00") {
		return errors.New("directory: target_folder contains forbidden characters")
	}
	return nil
}

func (d *SQLDirectory) validateRoutingMListTarget(r *RecipientRoutingRule) error {
	addr := strings.ToLower(r.TargetValue)
	if addr == "" {
		return errors.New("directory: target_value mailing list address is required")
	}
	var rowDomain int64
	err := d.db.QueryRow(`SELECT domain_id FROM mlists WHERE listname = ?`, addr).Scan(&rowDomain)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: target mailing list %q not found", addr)
	}
	if err != nil {
		return err
	}
	if rowDomain != r.DomainID {
		return fmt.Errorf("directory: target mailing list %q must belong to domain %q", addr, r.DomainName)
	}
	r.TargetValue = addr
	return nil
}

func (d *SQLDirectory) validateRoutingWebhookTarget(r *RecipientRoutingRule) error {
	if r.TargetInboundRouteID == nil || *r.TargetInboundRouteID <= 0 {
		return errors.New("directory: target_inbound_route_id is required for inbound_webhook target")
	}
	var rowDomain int64
	var name string
	err := d.db.QueryRow(`SELECT domain_id, name FROM inbound_routes WHERE id = ?`, *r.TargetInboundRouteID).Scan(&rowDomain, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("directory: inbound route %d not found", *r.TargetInboundRouteID)
	}
	if err != nil {
		return err
	}
	if rowDomain != r.DomainID {
		return fmt.Errorf("directory: inbound route %d must belong to domain %q", *r.TargetInboundRouteID, r.DomainName)
	}
	if r.TargetValue == "" {
		r.TargetValue = name
	}
	return nil
}

func validateRoutingRelayTarget(r *RecipientRoutingRule) error {
	addr := strings.ToLower(strings.TrimSpace(r.TargetValue))
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 || strings.ContainsAny(addr, " \t\r\n<>") {
		return fmt.Errorf("directory: invalid relay target address %q", r.TargetValue)
	}
	if r.RelayPriority != nil && (*r.RelayPriority < -9 || *r.RelayPriority > 9) {
		return errors.New("directory: relay_priority must be between -9 and 9")
	}
	r.TargetValue = addr
	return nil
}

func validateRoutingRejectTarget(r *RecipientRoutingRule) error {
	if r.RejectReason == "" {
		r.RejectReason = RoutingDefaultRejectReason
	}
	if strings.ContainsAny(r.RejectReason, "\r\n\x00") {
		return errors.New("directory: reject_reason cannot contain control characters")
	}
	return nil
}

func validateRoutingHeadersJSON(r *RecipientRoutingRule) error {
	raw := strings.TrimSpace(r.AddHeadersJSON)
	if raw == "" {
		r.AddHeadersJSON = "{}"
		return nil
	}
	var hdrs map[string]string
	if err := json.Unmarshal([]byte(raw), &hdrs); err != nil {
		return fmt.Errorf("directory: invalid add_headers_json: %w", err)
	}
	if len(hdrs) > maxRoutingHeaderCnt {
		return fmt.Errorf("directory: at most %d custom headers allowed", maxRoutingHeaderCnt)
	}
	clean := make(map[string]string, len(hdrs))
	for k, v := range hdrs {
		name := strings.TrimSpace(k)
		if !routingHeaderNameRe.MatchString(name) {
			return fmt.Errorf("directory: invalid header name %q", k)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("directory: invalid header value for %q", name)
		}
		clean[name] = v
	}
	encoded, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	r.AddHeadersJSON = string(encoded)
	return nil
}
