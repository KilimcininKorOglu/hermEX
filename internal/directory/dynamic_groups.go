package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	// MListTypeNormal holds explicit member addresses in associations.
	MListTypeNormal = 0
	// MListTypeDomain resolves every mailbox user in the list's domain.
	MListTypeDomain = 2
	// MListTypeDynamic computes members in real time from dynamic_filter.
	MListTypeDynamic = 3

	maxDynamicFilterRules    = 32
	maxDynamicFilterExcludes = 64
	maxDynamicFilterValueLen = 256

	prTitleTag      = uint32(0x3A17001F)
	prDepartmentTag = uint32(0x3A18001F)
	prOfficeTag     = uint32(0x3A19001F)
)

// ErrMListNotDynamic is returned when dynamic filter operations target a non-dynamic list.
var ErrMListNotDynamic = errors.New("directory: distribution list is not a dynamic group")

// DynamicFilterRule represents one structured attribute predicate for a dynamic group.
type DynamicFilterRule struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

// DynamicGroupFilter defines real-time membership criteria for a dynamic distribution group.
type DynamicGroupFilter struct {
	MatchMode        string              `json:"match_mode,omitempty"`
	Rules            []DynamicFilterRule `json:"rules,omitempty"`
	Expression       string              `json:"expression,omitempty"`
	ExcludeAddresses []string            `json:"exclude_addresses,omitempty"`
	IncludeShared    bool                `json:"include_shared,omitempty"`
	IncludeRooms     bool                `json:"include_rooms,omitempty"`
}

func isValidDynamicField(field string) bool {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "department", "office", "title", "company", "domain":
		return true
	default:
		return false
	}
}

func isValidDynamicRuleOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "equals", "not_equals", "contains", "not_contains", "starts_with":
		return true
	default:
		return false
	}
}

// NormalizeDynamicGroupFilter canonicalizes casing, whitespace, default match mode,
// and deduplicated exclusion addresses.
func NormalizeDynamicGroupFilter(f DynamicGroupFilter) DynamicGroupFilter {
	out := DynamicGroupFilter{
		MatchMode:        strings.ToLower(strings.TrimSpace(f.MatchMode)),
		Expression:       strings.TrimSpace(f.Expression),
		ExcludeAddresses: cleanAddrs(f.ExcludeAddresses),
		IncludeShared:    f.IncludeShared,
		IncludeRooms:     f.IncludeRooms,
	}
	if out.MatchMode == "" {
		out.MatchMode = "all"
	}
	if len(f.Rules) > 0 {
		out.Rules = make([]DynamicFilterRule, 0, len(f.Rules))
		for i := range f.Rules {
			r := f.Rules[i]
			out.Rules = append(out.Rules, DynamicFilterRule{
				Field:    strings.ToLower(strings.TrimSpace(r.Field)),
				Operator: strings.ToLower(strings.TrimSpace(r.Operator)),
				Value:    strings.TrimSpace(r.Value),
			})
		}
	}
	return out
}

func validateDynamicFilterBounds(norm DynamicGroupFilter) error {
	if norm.MatchMode != "all" && norm.MatchMode != "any" {
		return fmt.Errorf("directory: invalid dynamic filter match_mode %q", norm.MatchMode)
	}
	if len(norm.Rules) == 0 && norm.Expression == "" {
		return errors.New("directory: dynamic group filter requires at least one rule or expression")
	}
	if len(norm.Rules) > maxDynamicFilterRules {
		return fmt.Errorf("directory: dynamic group filter exceeds %d rules", maxDynamicFilterRules)
	}
	if len(norm.ExcludeAddresses) > maxDynamicFilterExcludes {
		return fmt.Errorf("directory: dynamic group filter exceeds %d excluded addresses", maxDynamicFilterExcludes)
	}
	return nil
}

// ValidateDynamicGroupFilter verifies structural bounds, allowed attributes/operators,
// and expression syntax for a dynamic distribution group filter.
func ValidateDynamicGroupFilter(f DynamicGroupFilter) error {
	norm := NormalizeDynamicGroupFilter(f)
	if err := validateDynamicFilterBounds(norm); err != nil {
		return err
	}
	if err := validateDynamicRules(norm.Rules); err != nil {
		return err
	}
	if err := validateDynamicExcludes(norm.ExcludeAddresses); err != nil {
		return err
	}
	if norm.Expression != "" {
		if _, err := ParseDynamicFilterExpr(norm.Expression); err != nil {
			return err
		}
	}
	return nil
}

func validateDynamicRules(rules []DynamicFilterRule) error {
	for i := range rules {
		r := rules[i]
		if !isValidDynamicField(r.Field) {
			return fmt.Errorf("directory: unknown dynamic filter field %q", r.Field)
		}
		if !isValidDynamicRuleOp(r.Operator) {
			return fmt.Errorf("directory: unknown dynamic filter operator %q", r.Operator)
		}
		if r.Value == "" || len(r.Value) > maxDynamicFilterValueLen {
			return fmt.Errorf("directory: dynamic filter rule value for %q must be 1..%d bytes", r.Field, maxDynamicFilterValueLen)
		}
	}
	return nil
}

func validateDynamicExcludes(addrs []string) error {
	for i := range addrs {
		if err := validRoutableAddress(addrs[i], "excluded address"); err != nil {
			return err
		}
	}
	return nil
}

func marshalDynamicFilter(f DynamicGroupFilter) (string, error) {
	norm := NormalizeDynamicGroupFilter(f)
	if err := ValidateDynamicGroupFilter(norm); err != nil {
		return "", err
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func unmarshalDynamicFilter(raw sql.NullString) (*DynamicGroupFilter, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}
	var f DynamicGroupFilter
	if err := json.Unmarshal([]byte(raw.String), &f); err != nil {
		return nil, err
	}
	norm := NormalizeDynamicGroupFilter(f)
	return &norm, nil
}

func matchesDynamicFilter(c DynamicCandidate, f DynamicGroupFilter, exprNode dynExprNode) bool {
	if len(f.Rules) > 0 && !matchesDynamicRules(c, f.MatchMode, f.Rules) {
		return false
	}
	if exprNode != nil && !exprNode.eval(c) {
		return false
	}
	return true
}

func matchesDynamicRules(c DynamicCandidate, mode string, rules []DynamicFilterRule) bool {
	if mode == "any" {
		for i := range rules {
			if matchDynamicOp(c.fieldValue(rules[i].Field), rules[i].Operator, rules[i].Value) {
				return true
			}
		}
		return false
	}
	for i := range rules {
		if !matchDynamicOp(c.fieldValue(rules[i].Field), rules[i].Operator, rules[i].Value) {
			return false
		}
	}
	return true
}

// CreateDynamicMList creates a dynamic query-based distribution list (list_type = 3).
func (d *SQLDirectory) CreateDynamicMList(listname string, listPriv int, filter DynamicGroupFilter) (id int64, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	at := strings.LastIndexByte(listname, '@')
	if at <= 0 || at == len(listname)-1 {
		return 0, errors.New("directory: list name must be an email address")
	}
	if err := validListKind(MListTypeDynamic, listPriv); err != nil {
		return 0, err
	}
	payload, err := marshalDynamicFilter(filter)
	if err != nil {
		return 0, err
	}
	domain := listname[at+1:]
	var domainID int64
	err = d.db.QueryRow(`SELECT id FROM domains WHERE domainname = ?`, domain).Scan(&domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("directory: domain %q not found", domain)
	}
	if err != nil {
		return 0, err
	}
	return d.insertDynamicMListTx(listname, domainID, listPriv, payload)
}

func (d *SQLDirectory) insertDynamicMListTx(listname string, domainID int64, listPriv int, payload string) (id int64, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err := checkAddressUnclaimed(tx, listname); err != nil {
		return 0, err
	}
	if err := checkOrgMListSeatTx(tx, domainID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(
		`INSERT INTO users (username, domain_id, display_type, password, maildir) VALUES (?, ?, ?, '', '')`,
		listname, domainID, dtDistlist); err != nil {
		return 0, err
	}
	res, err := tx.Exec(
		`INSERT INTO mlists (listname, domain_id, list_type, list_privilege, dynamic_filter) VALUES (?, ?, ?, ?, ?)`,
		listname, domainID, MListTypeDynamic, listPriv, payload)
	if err != nil {
		return 0, err
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// SetDynamicMListFilter replaces the filter definition on an existing dynamic group.
func (d *SQLDirectory) SetDynamicMListFilter(listname string, filter DynamicGroupFilter) (existed bool, err error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	payload, err := marshalDynamicFilter(filter)
	if err != nil {
		return false, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer rollbackTx(tx, &err)
	id, ok, err := txEditableDynamicMListID(tx, listname)
	if err != nil || !ok {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE mlists SET dynamic_filter = ? WHERE id = ?`, payload, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func txEditableDynamicMListID(tx *sql.Tx, listname string) (int64, bool, error) {
	var id int64
	var listType int
	var ext []byte
	err := tx.QueryRow(`SELECT id, list_type, externid FROM mlists WHERE listname = ? FOR UPDATE`, listname).Scan(&id, &listType, &ext)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(ext) > 0 {
		return id, false, ErrLDAPMastered
	}
	if listType != MListTypeDynamic {
		return id, false, ErrMListNotDynamic
	}
	return id, true, nil
}

// GetDynamicMListFilter returns the stored filter of a dynamic distribution group.
func (d *SQLDirectory) GetDynamicMListFilter(listname string) (DynamicGroupFilter, bool, error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	var listType int
	var raw sql.NullString
	err := d.db.QueryRow(`SELECT list_type, dynamic_filter FROM mlists WHERE listname = ?`, listname).Scan(&listType, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return DynamicGroupFilter{}, false, nil
	}
	if err != nil {
		return DynamicGroupFilter{}, false, err
	}
	if listType != MListTypeDynamic {
		return DynamicGroupFilter{}, true, ErrMListNotDynamic
	}
	parsed, err := unmarshalDynamicFilter(raw)
	if err != nil || parsed == nil {
		return DynamicGroupFilter{}, true, err
	}
	return *parsed, true, nil
}

// PreviewDynamicMListFilter evaluates filter in domain's tenant scope without saving a list.
func (d *SQLDirectory) PreviewDynamicMListFilter(domain string, filter DynamicGroupFilter) ([]string, error) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return nil, errors.New("directory: domain is required to preview dynamic group filter")
	}
	norm := NormalizeDynamicGroupFilter(filter)
	if err := ValidateDynamicGroupFilter(norm); err != nil {
		return nil, err
	}
	domainID, orgID, found, err := d.DomainScope(dom)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("directory: domain %q not found", dom)
	}
	return d.evaluateDynamicGroupInScope(domainID, orgID, norm)
}

func (d *SQLDirectory) evaluateDynamicGroup(listID int64) ([]string, error) {
	var domainID, orgID int64
	var raw sql.NullString
	err := d.db.QueryRow(`
SELECT m.domain_id, d.org_id, m.dynamic_filter
  FROM mlists m
  JOIN domains d ON d.id = m.domain_id
 WHERE m.id = ?`, listID).Scan(&domainID, &orgID, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	parsed, err := unmarshalDynamicFilter(raw)
	if err != nil {
		return nil, err
	}
	if parsed == nil {
		return nil, nil
	}
	return d.evaluateDynamicGroupInScope(domainID, orgID, *parsed)
}

func (d *SQLDirectory) evaluateDynamicGroupInScope(domainID, orgID int64, filter DynamicGroupFilter) ([]string, error) {
	norm := NormalizeDynamicGroupFilter(filter)
	if err := ValidateDynamicGroupFilter(norm); err != nil {
		return nil, err
	}
	exprNode, err := ParseDynamicFilterExpr(norm.Expression)
	if err != nil {
		return nil, err
	}
	cands, err := d.loadDynamicCandidates(domainID, orgID, norm.IncludeShared, norm.IncludeRooms)
	if err != nil {
		return nil, err
	}
	excluded := make(map[string]bool, len(norm.ExcludeAddresses))
	for i := range norm.ExcludeAddresses {
		excluded[norm.ExcludeAddresses[i]] = true
	}
	var out []string
	for i := range cands {
		c := cands[i]
		addr := strings.ToLower(strings.TrimSpace(c.Username))
		if excluded[addr] {
			continue
		}
		if matchesDynamicFilter(c, norm, exprNode) {
			out = append(out, c.Username)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (d *SQLDirectory) loadDynamicCandidates(domainID, orgID int64, includeShared, includeRooms bool) (out []DynamicCandidate, err error) {
	types := []any{dtMailuser}
	typeMarks := []string{"?"}
	if includeRooms {
		types = append(types, dtRoom, dtEquipment)
		typeMarks = append(typeMarks, "?", "?")
	}
	statusCond := "(u.address_status & ?) = ?"
	statusArgs := []any{afUserMask, afUserNormal}
	if includeShared {
		statusCond = "(u.address_status & ?) IN (?, ?)"
		statusArgs = []any{afUserMask, afUserNormal, afUserSharedMbox}
	}
	scopeCond := "u.domain_id = ?"
	scopeArg := domainID
	if orgID != 0 {
		scopeCond = "d.org_id = ?"
		scopeArg = orgID
	}
	// #nosec G202 -- static SQL clause assembly; values are parameterized
	q := `
SELECT u.username, d.domainname,
       COALESCE(dep.propval_str, ''),
       COALESCE(ofc.propval_str, ''),
       COALESCE(ttl.propval_str, ''),
       COALESCE(cmp.propval_str, '')
  FROM users u
  JOIN domains d ON u.domain_id = d.id
  LEFT JOIN user_properties dep ON dep.user_id = u.id AND dep.proptag = ? AND dep.order_id = 1
  LEFT JOIN user_properties ofc ON ofc.user_id = u.id AND ofc.proptag = ? AND ofc.order_id = 1
  LEFT JOIN user_properties ttl ON ttl.user_id = u.id AND ttl.proptag = ? AND ttl.order_id = 1
  LEFT JOIN user_properties cmp ON cmp.user_id = u.id AND cmp.proptag = ? AND cmp.order_id = 1
 WHERE d.domain_status = 0
   AND u.maildir <> ''
   AND (u.address_status & ?) = 0
   AND u.display_type IN (` + strings.Join(typeMarks, ",") + `)
   AND ` + statusCond + `
   AND ` + scopeCond + `
 ORDER BY u.username`
	args := []any{prDepartmentTag, prOfficeTag, prTitleTag, PropCompanyName, afDomainMask}
	args = append(args, types...)
	args = append(args, statusArgs...)
	args = append(args, scopeArg)
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var c DynamicCandidate
		if err := rows.Scan(&c.Username, &c.Domain, &c.Department, &c.Office, &c.Title, &c.Company); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
