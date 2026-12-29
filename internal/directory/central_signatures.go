package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Direction, placement, and protected-message fallback constants for central
// signature templates and campaign banners.
const (
	SignatureDirectionAll      = "all"
	SignatureDirectionExternal = "external"
	SignatureDirectionInternal = "internal"

	BannerPosBelowSignature = "below_signature"
	BannerPosAboveSignature = "above_signature"
	BannerPosTopOfMessage   = "top_of_message"

	SignatureFallbackIgnore = "ignore"
	SignatureFallbackWrap   = "wrap"
	SignatureFallbackReject = "reject"

	maxSigNameLen      = 128
	maxSigTemplateHTML = 65536
	maxSigTemplateText = 32768
	maxSigFilterItems  = 128
	maxSigURLLen       = 1024
	maxSigAltLen       = 255
)

// CentralSignatureTemplate defines one centralized HTML/text signature template
// targeted by scope, direction, department, group, or sender address.
type CentralSignatureTemplate struct {
	ID               int64    `json:"id"`
	Name             string   `json:"name"`
	ScopeType        string   `json:"scope_type"`
	ScopeID          int64    `json:"scope_id"`
	Priority         int      `json:"priority"`
	Enabled          bool     `json:"enabled"`
	Direction        string   `json:"direction"`
	Departments      []string `json:"departments,omitempty"`
	Groups           []string `json:"groups,omitempty"`
	Senders          []string `json:"senders,omitempty"`
	HTMLTemplate     string   `json:"html_template"`
	TextTemplate     string   `json:"text_template,omitempty"`
	SuppressPersonal bool     `json:"suppress_personal,omitempty"`
	FallbackAction   string   `json:"fallback_action"`
	CreatedAt        int64    `json:"created_at"`
	UpdatedAt        int64    `json:"updated_at"`
}

// CampaignBanner defines a date-windowed promotional or announcement banner
// injected into matching outgoing messages.
type CampaignBanner struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	ScopeType      string   `json:"scope_type"`
	ScopeID        int64    `json:"scope_id"`
	Priority       int      `json:"priority"`
	Enabled        bool     `json:"enabled"`
	Direction      string   `json:"direction"`
	Position       string   `json:"position"`
	StartsAt       int64    `json:"starts_at"`
	EndsAt         int64    `json:"ends_at"`
	Departments    []string `json:"departments,omitempty"`
	Groups         []string `json:"groups,omitempty"`
	Senders        []string `json:"senders,omitempty"`
	HTMLTemplate   string   `json:"html_template,omitempty"`
	TextTemplate   string   `json:"text_template,omitempty"`
	LinkURL        string   `json:"link_url,omitempty"`
	ImageURL       string   `json:"image_url,omitempty"`
	AltText        string   `json:"alt_text,omitempty"`
	FallbackAction string   `json:"fallback_action"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
}

// NormalizeCentralSignatureTemplate applies defaults and canonical casing to t.
func NormalizeCentralSignatureTemplate(t CentralSignatureTemplate) CentralSignatureTemplate {
	t.Name = strings.TrimSpace(t.Name)
	t.ScopeType = strings.ToLower(strings.TrimSpace(t.ScopeType))
	if t.ScopeType == "" {
		t.ScopeType = RuleScopeGlobal
	}
	if t.ScopeType == RuleScopeGlobal {
		t.ScopeID = 0
	}
	if t.Priority == 0 {
		t.Priority = 100
	}
	t.Direction = strings.ToLower(strings.TrimSpace(t.Direction))
	if t.Direction == "" {
		t.Direction = SignatureDirectionAll
	}
	t.FallbackAction = strings.ToLower(strings.TrimSpace(t.FallbackAction))
	if t.FallbackAction == "" {
		t.FallbackAction = SignatureFallbackIgnore
	}
	t.Departments = cleanFilterList(t.Departments, false)
	t.Groups = cleanFilterList(t.Groups, true)
	t.Senders = cleanFilterList(t.Senders, true)
	return t
}

// ValidateCentralSignatureTemplate verifies field bounds, scope, direction, and fallback.
func ValidateCentralSignatureTemplate(t CentralSignatureTemplate) error {
	if err := validateSigCommon(t.Name, t.ScopeType, t.ScopeID, t.Direction, t.FallbackAction, t.Departments, t.Groups, t.Senders); err != nil {
		return err
	}
	if strings.TrimSpace(t.HTMLTemplate) == "" && strings.TrimSpace(t.TextTemplate) == "" {
		return errors.New("directory: signature template requires html_template or text_template")
	}
	return validateSigBodyBounds(t.HTMLTemplate, t.TextTemplate)
}

// NormalizeCampaignBanner applies defaults and canonical casing to b.
func NormalizeCampaignBanner(b CampaignBanner) CampaignBanner {
	b.Name = strings.TrimSpace(b.Name)
	b.ScopeType = strings.ToLower(strings.TrimSpace(b.ScopeType))
	if b.ScopeType == "" {
		b.ScopeType = RuleScopeGlobal
	}
	if b.ScopeType == RuleScopeGlobal {
		b.ScopeID = 0
	}
	if b.Priority == 0 {
		b.Priority = 100
	}
	b.Direction = strings.ToLower(strings.TrimSpace(b.Direction))
	if b.Direction == "" {
		b.Direction = SignatureDirectionExternal
	}
	b.Position = strings.ToLower(strings.TrimSpace(b.Position))
	if b.Position == "" {
		b.Position = BannerPosBelowSignature
	}
	b.FallbackAction = strings.ToLower(strings.TrimSpace(b.FallbackAction))
	if b.FallbackAction == "" {
		b.FallbackAction = SignatureFallbackIgnore
	}
	b.Departments = cleanFilterList(b.Departments, false)
	b.Groups = cleanFilterList(b.Groups, true)
	b.Senders = cleanFilterList(b.Senders, true)
	b.LinkURL = strings.TrimSpace(b.LinkURL)
	b.ImageURL = strings.TrimSpace(b.ImageURL)
	b.AltText = strings.TrimSpace(b.AltText)
	return b
}

func validateBannerWindow(startsAt, endsAt int64) error {
	if startsAt < 0 || endsAt < 0 || (startsAt > 0 && endsAt > 0 && endsAt < startsAt) {
		return errors.New("directory: invalid banner schedule window")
	}
	return nil
}

func validateBannerContent(b CampaignBanner) error {
	if err := validateHTTPURL(b.LinkURL, "link_url"); err != nil {
		return err
	}
	if err := validateHTTPURL(b.ImageURL, "image_url"); err != nil {
		return err
	}
	if len([]rune(b.AltText)) > maxSigAltLen {
		return fmt.Errorf("directory: banner alt_text exceeds %d characters", maxSigAltLen)
	}
	if strings.TrimSpace(b.HTMLTemplate) == "" && strings.TrimSpace(b.TextTemplate) == "" && b.ImageURL == "" && b.LinkURL == "" {
		return errors.New("directory: campaign banner requires template content, image_url, or link_url")
	}
	return validateSigBodyBounds(b.HTMLTemplate, b.TextTemplate)
}

// ValidateCampaignBanner verifies banner metadata, URL schemes, window bounds, and content.
func ValidateCampaignBanner(b CampaignBanner) error {
	if err := validateSigCommon(b.Name, b.ScopeType, b.ScopeID, b.Direction, b.FallbackAction, b.Departments, b.Groups, b.Senders); err != nil {
		return err
	}
	if !validBannerPosition(b.Position) {
		return fmt.Errorf("directory: invalid banner position %q", b.Position)
	}
	if err := validateBannerWindow(b.StartsAt, b.EndsAt); err != nil {
		return err
	}
	return validateBannerContent(b)
}

func validateSigCommon(name, scopeType string, scopeID int64, dir, fallback string, depts, groups, senders []string) error {
	if name == "" || len([]rune(name)) > maxSigNameLen {
		return fmt.Errorf("directory: name must be 1..%d characters", maxSigNameLen)
	}
	if !validSigScope(scopeType, scopeID) {
		return fmt.Errorf("directory: invalid scope %q/%d", scopeType, scopeID)
	}
	if !validSigDirection(dir) {
		return fmt.Errorf("directory: invalid direction %q", dir)
	}
	if !validSigFallback(fallback) {
		return fmt.Errorf("directory: invalid fallback_action %q", fallback)
	}
	if len(depts) > maxSigFilterItems || len(groups) > maxSigFilterItems || len(senders) > maxSigFilterItems {
		return fmt.Errorf("directory: filter list exceeds %d entries", maxSigFilterItems)
	}
	return nil
}

func validSigScope(scopeType string, scopeID int64) bool {
	switch scopeType {
	case RuleScopeGlobal:
		return scopeID == 0
	case RuleScopeOrg, RuleScopeDomain:
		return scopeID > 0
	default:
		return false
	}
}

func validSigDirection(dir string) bool {
	return dir == SignatureDirectionAll || dir == SignatureDirectionExternal || dir == SignatureDirectionInternal
}

func validBannerPosition(pos string) bool {
	return pos == BannerPosBelowSignature || pos == BannerPosAboveSignature || pos == BannerPosTopOfMessage
}

func validSigFallback(fb string) bool {
	return fb == SignatureFallbackIgnore || fb == SignatureFallbackWrap || fb == SignatureFallbackReject
}

func validateSigBodyBounds(htmlTpl, textTpl string) error {
	if len(htmlTpl) > maxSigTemplateHTML {
		return fmt.Errorf("directory: html_template exceeds %d bytes", maxSigTemplateHTML)
	}
	if len(textTpl) > maxSigTemplateText {
		return fmt.Errorf("directory: text_template exceeds %d bytes", maxSigTemplateText)
	}
	return nil
}

func validateHTTPURL(raw, field string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > maxSigURLLen {
		return fmt.Errorf("directory: %s exceeds %d bytes", field, maxSigURLLen)
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("directory: %s must be an http or https URL", field)
	}
	return nil
}

func cleanFilterList(in []string, lower bool) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i := range in {
		v := strings.TrimSpace(in[i])
		if v == "" {
			continue
		}
		if lower {
			v = strings.ToLower(v)
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	return out
}

func marshalStringSlice(in []string) (string, error) {
	if len(in) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeSigFilters(deptJSON, grpJSON, sndJSON string) (depts, groups, senders []string, err error) {
	if err = unmarshalStringSlice(deptJSON, &depts); err != nil {
		return nil, nil, nil, err
	}
	if err = unmarshalStringSlice(grpJSON, &groups); err != nil {
		return nil, nil, nil, err
	}
	if err = unmarshalStringSlice(sndJSON, &senders); err != nil {
		return nil, nil, nil, err
	}
	return depts, groups, senders, nil
}

func scanCentralSigTemplate(scan func(...any) error) (CentralSignatureTemplate, error) {
	var t CentralSignatureTemplate
	var enabled, suppress int
	var deptJSON, grpJSON, sndJSON string
	if err := scan(
		&t.ID, &t.Name, &t.ScopeType, &t.ScopeID, &t.Priority, &enabled,
		&t.Direction, &deptJSON, &grpJSON, &sndJSON,
		&t.HTMLTemplate, &t.TextTemplate, &suppress, &t.FallbackAction,
		&t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return CentralSignatureTemplate{}, err
	}
	t.Enabled = enabled != 0
	t.SuppressPersonal = suppress != 0
	var err error
	t.Departments, t.Groups, t.Senders, err = decodeSigFilters(deptJSON, grpJSON, sndJSON)
	if err != nil {
		return CentralSignatureTemplate{}, err
	}
	return t, nil
}

func scanCampaignBanner(scan func(...any) error) (CampaignBanner, error) {
	var b CampaignBanner
	var enabled int
	var deptJSON, grpJSON, sndJSON string
	if err := scan(
		&b.ID, &b.Name, &b.ScopeType, &b.ScopeID, &b.Priority, &enabled,
		&b.Direction, &b.Position, &b.StartsAt, &b.EndsAt,
		&deptJSON, &grpJSON, &sndJSON,
		&b.HTMLTemplate, &b.TextTemplate, &b.LinkURL, &b.ImageURL, &b.AltText,
		&b.FallbackAction, &b.CreatedAt, &b.UpdatedAt,
	); err != nil {
		return CampaignBanner{}, err
	}
	b.Enabled = enabled != 0
	var err error
	b.Departments, b.Groups, b.Senders, err = decodeSigFilters(deptJSON, grpJSON, sndJSON)
	if err != nil {
		return CampaignBanner{}, err
	}
	return b, nil
}

const selectCentralSigCols = `id, name, scope_type, scope_id, priority, enabled, direction, departments_json, groups_json, senders_json, html_template, text_template, suppress_personal, fallback_action, created_at, updated_at`
const selectCampaignBannerCols = `id, name, scope_type, scope_id, priority, enabled, direction, position, starts_at, ends_at, departments_json, groups_json, senders_json, html_template, text_template, link_url, image_url, alt_text, fallback_action, created_at, updated_at`

// CreateCentralSignatureTemplate validates and inserts a central signature template.
func (d *SQLDirectory) CreateCentralSignatureTemplate(t CentralSignatureTemplate) (int64, error) {
	t = NormalizeCentralSignatureTemplate(t)
	if err := ValidateCentralSignatureTemplate(t); err != nil {
		return 0, err
	}
	if err := d.ensureRuleScopeExists(t.ScopeType, t.ScopeID); err != nil {
		return 0, err
	}
	deptJSON, grpJSON, sndJSON, err := marshalSigFilters(t.Departments, t.Groups, t.Senders)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO central_signature_templates
		   (name, scope_type, scope_id, priority, enabled, direction,
		    departments_json, groups_json, senders_json, html_template, text_template,
		    suppress_personal, fallback_action, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.ScopeType, t.ScopeID, t.Priority, boolToInt(t.Enabled), t.Direction,
		deptJSON, grpJSON, sndJSON, t.HTMLTemplate, t.TextTemplate,
		boolToInt(t.SuppressPersonal), t.FallbackAction, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateCentralSignatureTemplate validates and replaces an existing central signature template.
func (d *SQLDirectory) UpdateCentralSignatureTemplate(t CentralSignatureTemplate) (bool, error) {
	if t.ID <= 0 {
		return false, errors.New("directory: signature template id must be positive")
	}
	t = NormalizeCentralSignatureTemplate(t)
	if err := ValidateCentralSignatureTemplate(t); err != nil {
		return false, err
	}
	if err := d.ensureRuleScopeExists(t.ScopeType, t.ScopeID); err != nil {
		return false, err
	}
	deptJSON, grpJSON, sndJSON, err := marshalSigFilters(t.Departments, t.Groups, t.Senders)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE central_signature_templates
		    SET name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
		        direction = ?, departments_json = ?, groups_json = ?, senders_json = ?,
		        html_template = ?, text_template = ?, suppress_personal = ?,
		        fallback_action = ?, updated_at = ?
		  WHERE id = ?`,
		t.Name, t.ScopeType, t.ScopeID, t.Priority, boolToInt(t.Enabled),
		t.Direction, deptJSON, grpJSON, sndJSON,
		t.HTMLTemplate, t.TextTemplate, boolToInt(t.SuppressPersonal),
		t.FallbackAction, time.Now().Unix(), t.ID,
	)
	if err != nil {
		return false, err
	}
	return d.existsAfterUpdate(res, "central_signature_templates", t.ID)
}

// DeleteCentralSignatureTemplate removes a signature template by ID.
func (d *SQLDirectory) DeleteCentralSignatureTemplate(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM central_signature_templates WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetCentralSignatureTemplate loads one central signature template by ID.
func (d *SQLDirectory) GetCentralSignatureTemplate(id int64) (CentralSignatureTemplate, bool, error) {
	row := d.db.QueryRow(`SELECT `+selectCentralSigCols+` FROM central_signature_templates WHERE id = ?`, id)
	t, err := scanCentralSigTemplate(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return CentralSignatureTemplate{}, false, nil
	}
	if err != nil {
		return CentralSignatureTemplate{}, false, err
	}
	return t, true, nil
}

// ListActiveCentralSignatureTemplates returns all enabled signature templates ordered by priority then ID.
func (d *SQLDirectory) ListActiveCentralSignatureTemplates() (out []CentralSignatureTemplate, err error) {
	rows, err := d.db.Query(
		`SELECT ` + selectCentralSigCols + ` FROM central_signature_templates WHERE enabled = 1 ORDER BY priority ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		t, sErr := scanCentralSigTemplate(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListCentralSignatureTemplatesForScopes returns templates visible to a caller's RBAC scope.
func (d *SQLDirectory) ListCentralSignatureTemplatesForScopes(all bool, orgIDs, domIDs []int64) (out []CentralSignatureTemplate, err error) {
	where, args := buildScopeFilterSQL(all, orgIDs, domIDs)
	if where == "" {
		return []CentralSignatureTemplate{}, nil
	}
	rows, err := d.db.Query(
		// #nosec G202 -- selectCentralSigCols and where use static SQL literals; values are parameterized
		`SELECT `+selectCentralSigCols+` FROM central_signature_templates WHERE `+where+` ORDER BY priority ASC, id ASC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		t, sErr := scanCentralSigTemplate(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateCampaignBanner validates and inserts a campaign banner.
func (d *SQLDirectory) CreateCampaignBanner(b CampaignBanner) (int64, error) {
	b = NormalizeCampaignBanner(b)
	if err := ValidateCampaignBanner(b); err != nil {
		return 0, err
	}
	if err := d.ensureRuleScopeExists(b.ScopeType, b.ScopeID); err != nil {
		return 0, err
	}
	deptJSON, grpJSON, sndJSON, err := marshalSigFilters(b.Departments, b.Groups, b.Senders)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO campaign_banners
		   (name, scope_type, scope_id, priority, enabled, direction, position,
		    starts_at, ends_at, departments_json, groups_json, senders_json,
		    html_template, text_template, link_url, image_url, alt_text,
		    fallback_action, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.Name, b.ScopeType, b.ScopeID, b.Priority, boolToInt(b.Enabled), b.Direction, b.Position,
		b.StartsAt, b.EndsAt, deptJSON, grpJSON, sndJSON,
		b.HTMLTemplate, b.TextTemplate, b.LinkURL, b.ImageURL, b.AltText,
		b.FallbackAction, now, now,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateCampaignBanner validates and updates an existing campaign banner.
func (d *SQLDirectory) UpdateCampaignBanner(b CampaignBanner) (bool, error) {
	if b.ID <= 0 {
		return false, errors.New("directory: campaign banner id must be positive")
	}
	b = NormalizeCampaignBanner(b)
	if err := ValidateCampaignBanner(b); err != nil {
		return false, err
	}
	if err := d.ensureRuleScopeExists(b.ScopeType, b.ScopeID); err != nil {
		return false, err
	}
	deptJSON, grpJSON, sndJSON, err := marshalSigFilters(b.Departments, b.Groups, b.Senders)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE campaign_banners
		    SET name = ?, scope_type = ?, scope_id = ?, priority = ?, enabled = ?,
		        direction = ?, position = ?, starts_at = ?, ends_at = ?,
		        departments_json = ?, groups_json = ?, senders_json = ?,
		        html_template = ?, text_template = ?, link_url = ?, image_url = ?,
		        alt_text = ?, fallback_action = ?, updated_at = ?
		  WHERE id = ?`,
		b.Name, b.ScopeType, b.ScopeID, b.Priority, boolToInt(b.Enabled),
		b.Direction, b.Position, b.StartsAt, b.EndsAt,
		deptJSON, grpJSON, sndJSON,
		b.HTMLTemplate, b.TextTemplate, b.LinkURL, b.ImageURL,
		b.AltText, b.FallbackAction, time.Now().Unix(), b.ID,
	)
	if err != nil {
		return false, err
	}
	return d.existsAfterUpdate(res, "campaign_banners", b.ID)
}

// DeleteCampaignBanner deletes a campaign banner by ID.
func (d *SQLDirectory) DeleteCampaignBanner(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM campaign_banners WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// GetCampaignBanner returns one campaign banner by ID.
func (d *SQLDirectory) GetCampaignBanner(id int64) (CampaignBanner, bool, error) {
	row := d.db.QueryRow(`SELECT `+selectCampaignBannerCols+` FROM campaign_banners WHERE id = ?`, id)
	b, err := scanCampaignBanner(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return CampaignBanner{}, false, nil
	}
	if err != nil {
		return CampaignBanner{}, false, err
	}
	return b, true, nil
}

// ListActiveCampaignBanners returns enabled banners active at nowUnix, ordered by priority then ID.
func (d *SQLDirectory) ListActiveCampaignBanners(nowUnix int64) (out []CampaignBanner, err error) {
	rows, err := d.db.Query(
		`SELECT `+selectCampaignBannerCols+`
		   FROM campaign_banners
		  WHERE enabled = 1
		    AND (starts_at = 0 OR starts_at <= ?)
		    AND (ends_at = 0 OR ends_at >= ?)
		  ORDER BY priority ASC, id ASC`,
		nowUnix, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		b, sErr := scanCampaignBanner(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListCampaignBannersForScopes returns banners visible to a caller's RBAC scope.
func (d *SQLDirectory) ListCampaignBannersForScopes(all bool, orgIDs, domIDs []int64) (out []CampaignBanner, err error) {
	where, args := buildScopeFilterSQL(all, orgIDs, domIDs)
	if where == "" {
		return []CampaignBanner{}, nil
	}
	rows, err := d.db.Query(
		// #nosec G202 -- selectCampaignBannerCols and where use static SQL literals; values are parameterized
		`SELECT `+selectCampaignBannerCols+` FROM campaign_banners WHERE `+where+` ORDER BY priority ASC, id ASC`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		b, sErr := scanCampaignBanner(rows.Scan)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (d *SQLDirectory) canonicalGroupMember(email string) (string, error) {
	resolved, ok, err := d.rewriteDomainAlias(email)
	if err != nil {
		return "", err
	}
	if ok && resolved != "" {
		return strings.ToLower(strings.TrimSpace(resolved)), nil
	}
	return email, nil
}

// UserGroupAddresses returns every distribution list address (static, domain,
// or dynamic) that contains email, accounting for canonical domain aliases.
func (d *SQLDirectory) UserGroupAddresses(email string) ([]string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, nil
	}
	canonical, err := d.canonicalGroupMember(email)
	if err != nil {
		return nil, err
	}
	lists, err := d.ListMLists()
	if err != nil {
		return nil, err
	}
	return d.matchingListAddrs(lists, email, canonical)
}

func (d *SQLDirectory) matchingListAddrs(lists []MListInfo, email, canonical string) ([]string, error) {
	var out []string
	for i := range lists {
		members, found, bErr := d.BrowseMListMembers(lists[i].Listname)
		if bErr != nil {
			return nil, bErr
		}
		if found && listHasMember(members, email, canonical) {
			out = append(out, strings.ToLower(lists[i].Listname))
		}
	}
	return out, nil
}

func listHasMember(members []string, email, canonical string) bool {
	return slices.ContainsFunc(members, func(m string) bool {
		return strings.EqualFold(m, email) || strings.EqualFold(m, canonical)
	})
}

func marshalSigFilters(depts, groups, senders []string) (deptJSON, grpJSON, sndJSON string, err error) {
	if deptJSON, err = marshalStringSlice(depts); err != nil {
		return "", "", "", err
	}
	if grpJSON, err = marshalStringSlice(groups); err != nil {
		return "", "", "", err
	}
	if sndJSON, err = marshalStringSlice(senders); err != nil {
		return "", "", "", err
	}
	return deptJSON, grpJSON, sndJSON, nil
}

func (d *SQLDirectory) existsAfterUpdate(res sql.Result, table string, id int64) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	var one int
	q := `SELECT 1 FROM central_signature_templates WHERE id = ?`
	if table == "campaign_banners" {
		q = `SELECT 1 FROM campaign_banners WHERE id = ?`
	}
	if err := d.db.QueryRow(q, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func buildScopeFilterSQL(all bool, orgIDs, domIDs []int64) (string, []any) {
	if all {
		return "1=1", nil
	}
	var parts []string
	var args []any
	if len(orgIDs) > 0 {
		ph, pArgs := int64Placeholders(orgIDs)
		parts = append(parts, "(scope_type = 'org' AND scope_id IN ("+ph+"))")
		args = append(args, pArgs...)
	}
	if len(domIDs) > 0 {
		ph, pArgs := int64Placeholders(domIDs)
		parts = append(parts, "(scope_type = 'domain' AND scope_id IN ("+ph+"))")
		args = append(args, pArgs...)
	}
	if len(parts) == 0 {
		return "", nil
	}
	return strings.Join(parts, " OR "), args
}

func int64Placeholders(ids []int64) (string, []any) {
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i := range ids {
		ph[i] = "?"
		args[i] = ids[i]
	}
	return strings.Join(ph, ","), args
}
