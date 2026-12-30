package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

// ErrNoBrandingDraft indicates a publish attempt when no draft is stored.
var ErrNoBrandingDraft = errors.New("directory: no branding draft to publish")

// Allowlists for structured white-label CSS tokens and logo placement options.
var (
	allowedBrandingRadii = map[string]bool{
		"none": true, "sm": true, "md": true, "lg": true, "xl": true,
	}
	allowedBrandingFonts = map[string]bool{
		"system": true, "inter": true, "ibm-plex-sans": true, "source-sans": true, "georgia": true, "mono": true,
	}
	allowedBrandingCardShadows = map[string]bool{
		"none": true, "flat": true, "soft": true, "elevated": true,
	}
	allowedBrandingButtonStyles = map[string]bool{
		"solid": true, "outline": true,
	}
	allowedBrandingLogoAligns = map[string]bool{
		"left": true, "center": true, "right": true,
	}
	allowedBrandingLoginLayouts = map[string]bool{
		"centered": true, "split": true,
	}
	allowedBrandingLogoSizes = map[string]bool{
		"sm": true, "md": true, "lg": true,
	}
	allowedBrandingSidebarModes = map[string]bool{
		"logo-and-name": true, "logo-only": true, "name-only": true,
	}
)

// BrandingThemeState holds the published theme, optional draft, rollback
// snapshot, and publication metadata for a domain or organization.
type BrandingThemeState struct {
	Published   DomainBranding         `json:"published"`
	Draft       DomainBranding         `json:"draft"`
	Previous    DomainBranding         `json:"previous"`
	HasDraft    bool                   `json:"has_draft"`
	HasPrevious bool                   `json:"has_previous"`
	PublishedAt int64                  `json:"published_at"`
	Contrast    BrandingContrastReport `json:"contrast"`
}

// BrandingContrastCheck reports the WCAG 2.1 contrast ratio for one color pair.
type BrandingContrastCheck struct {
	Pair       string  `json:"pair"`
	Foreground string  `json:"foreground"`
	Background string  `json:"background"`
	Ratio      float64 `json:"ratio"`
	PassAA     bool    `json:"pass_aa"`
	PassLarge  bool    `json:"pass_large"`
}

// BrandingContrastReport summarizes WCAG 2.1 contrast checks for a theme.
type BrandingContrastReport struct {
	Checks   []BrandingContrastCheck `json:"checks"`
	Warnings int                     `json:"warnings"`
}

func parseHexRGB(raw string) (r, g, b float64, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "#")
	if len(s) == 3 {
		s = string([]byte{s[0], s[0], s[1], s[1], s[2], s[2]})
	}
	if len(s) != 6 {
		return 0, 0, 0, false
	}
	rv, errR := strconv.ParseUint(s[0:2], 16, 8)
	gv, errG := strconv.ParseUint(s[2:4], 16, 8)
	bv, errB := strconv.ParseUint(s[4:6], 16, 8)
	if errR != nil || errG != nil || errB != nil {
		return 0, 0, 0, false
	}
	return float64(rv), float64(gv), float64(bv), true
}

func srgbChannel(v float64) float64 {
	c := v / 255.0
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func relativeLuminance(raw string) (float64, bool) {
	r, g, b, ok := parseHexRGB(raw)
	if !ok {
		return 0, false
	}
	return 0.2126*srgbChannel(r) + 0.7152*srgbChannel(g) + 0.0722*srgbChannel(b), true
}

// ContrastRatio returns the WCAG 2.1 contrast ratio between two hex colors.
func ContrastRatio(fg, bg string) (float64, bool) {
	l1, ok1 := relativeLuminance(fg)
	l2, ok2 := relativeLuminance(bg)
	if !ok1 || !ok2 {
		return 0, false
	}
	hi, lo := l1, l2
	if lo > hi {
		hi, lo = lo, hi
	}
	ratio := (hi + 0.05) / (lo + 0.05)
	return math.Round(ratio*100) / 100, true
}

func pickColorDefault(val, def string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return def
}

// ComputeBrandingContrast checks key light and dark foreground/background pairs.
func ComputeBrandingContrast(b DomainBranding) BrandingContrastReport {
	pairs := [][3]string{
		{"light.button", pickColorDefault(b.ButtonTextColor, "#ffffff"), pickColorDefault(b.PrimaryColor, "#4f46e5")},
		{"light.body", pickColorDefault(b.TextColor, "#0f172a"), pickColorDefault(b.BackgroundColor, "#ffffff")},
		{"light.surface", pickColorDefault(b.TextColor, "#0f172a"), pickColorDefault(b.SurfaceColor, "#ffffff")},
		{"light.sidebar", pickColorDefault(b.SidebarTextColor, pickColorDefault(b.TextColor, "#0f172a")), pickColorDefault(b.SidebarColor, "#f8fafc")},
		{"light.login_card", pickColorDefault(b.TextColor, "#0f172a"), pickColorDefault(b.LoginCardColor, "#ffffff")},
		{"dark.button", pickColorDefault(b.DarkButtonTextColor, "#0f172a"), pickColorDefault(b.DarkPrimaryColor, pickColorDefault(b.PrimaryColor, "#f8fafc"))},
		{"dark.body", pickColorDefault(b.DarkTextColor, "#fafafa"), pickColorDefault(b.DarkBackgroundColor, "#000000")},
		{"dark.surface", pickColorDefault(b.DarkTextColor, "#fafafa"), pickColorDefault(b.DarkSurfaceColor, "#000000")},
		{"dark.sidebar", pickColorDefault(b.DarkSidebarTextColor, pickColorDefault(b.DarkTextColor, "#fafafa")), pickColorDefault(b.DarkSidebarColor, "#000000")},
		{"dark.login_card", pickColorDefault(b.DarkTextColor, "#fafafa"), pickColorDefault(b.DarkLoginCardColor, "#1f1f1f")},
	}
	checks := make([]BrandingContrastCheck, 0, len(pairs))
	warnings := 0
	for i := range pairs {
		ratio, ok := ContrastRatio(pairs[i][1], pairs[i][2])
		if !ok {
			continue
		}
		passAA := ratio >= 4.5
		if !passAA {
			warnings++
		}
		checks = append(checks, BrandingContrastCheck{
			Pair:       pairs[i][0],
			Foreground: pairs[i][1],
			Background: pairs[i][2],
			Ratio:      ratio,
			PassAA:     passAA,
			PassLarge:  ratio >= 3.0,
		})
	}
	return BrandingContrastReport{Checks: checks, Warnings: warnings}
}

func encodeBrandingVal(b DomainBranding) (any, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if b.Empty() {
		return nil, nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return string(raw), nil
}

func buildBrandingThemeState(pubRaw, draftRaw, prevRaw sql.NullString, pubAt sql.NullInt64) (BrandingThemeState, error) {
	pub, _, err := decodeBrandingNull(pubRaw)
	if err != nil {
		return BrandingThemeState{}, err
	}
	draft, hasDraft, err := decodeBrandingNull(draftRaw)
	if err != nil {
		return BrandingThemeState{}, err
	}
	prev, hasPrev, err := decodeBrandingNull(prevRaw)
	if err != nil {
		return BrandingThemeState{}, err
	}
	target := pub
	if hasDraft {
		target = MergeBranding(draft, pub)
	}
	return BrandingThemeState{
		Published:   pub,
		Draft:       draft,
		Previous:    prev,
		HasDraft:    hasDraft,
		HasPrevious: hasPrev,
		PublishedAt: pubAt.Int64,
		Contrast:    ComputeBrandingContrast(target),
	}, nil
}

type brandingScopeQuery struct {
	selectCols  string
	updateDraft string
	publish     string
	rollback    string
	exists      string
}

var domainBrandingQueries = brandingScopeQuery{
	selectCols:  `SELECT branding_json, branding_draft_json, branding_prev_json, branding_published_at FROM domains WHERE domainname = ?`,
	updateDraft: `UPDATE domains SET branding_draft_json = ? WHERE domainname = ?`,
	publish:     `UPDATE domains SET branding_prev_json = branding_json, branding_json = branding_draft_json, branding_draft_json = NULL, branding_published_at = ? WHERE domainname = ?`,
	rollback:    `UPDATE domains SET branding_json = ?, branding_prev_json = ?, branding_published_at = ? WHERE domainname = ?`,
	exists:      `SELECT 1 FROM domains WHERE domainname = ?`,
}

var orgBrandingQueries = brandingScopeQuery{
	selectCols:  `SELECT branding_json, branding_draft_json, branding_prev_json, branding_published_at FROM orgs WHERE id = ?`,
	updateDraft: `UPDATE orgs SET branding_draft_json = ? WHERE id = ?`,
	publish:     `UPDATE orgs SET branding_prev_json = branding_json, branding_json = branding_draft_json, branding_draft_json = NULL, branding_published_at = ? WHERE id = ?`,
	rollback:    `UPDATE orgs SET branding_json = ?, branding_prev_json = ?, branding_published_at = ? WHERE id = ?`,
	exists:      orgExistsQuery,
}

func (d *SQLDirectory) getBrandingState(q brandingScopeQuery, key any) (BrandingThemeState, error) {
	var pubRaw, draftRaw, prevRaw sql.NullString
	var pubAt sql.NullInt64
	err := d.db.QueryRow(q.selectCols, key).Scan(&pubRaw, &draftRaw, &prevRaw, &pubAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BrandingThemeState{Contrast: ComputeBrandingContrast(DomainBranding{})}, nil
	}
	if err != nil {
		return BrandingThemeState{}, err
	}
	return buildBrandingThemeState(pubRaw, draftRaw, prevRaw, pubAt)
}

func (d *SQLDirectory) setBrandingDraft(q brandingScopeQuery, key any, b DomainBranding) (bool, error) {
	val, err := encodeBrandingVal(b)
	if err != nil {
		return false, err
	}
	res, err := d.db.Exec(q.updateDraft, val, key)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, q.exists, key)
}

func (d *SQLDirectory) publishBranding(q brandingScopeQuery, key any, now time.Time) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() {
		if rErr := tx.Rollback(); rErr != nil && !errors.Is(rErr, sql.ErrTxDone) {
			return
		}
	}()
	var pubRaw, draftRaw, prevRaw sql.NullString
	var pubAt sql.NullInt64
	err = tx.QueryRow(q.selectCols+` FOR UPDATE`, key).Scan(&pubRaw, &draftRaw, &prevRaw, &pubAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, hasDraft, dErr := decodeBrandingNull(draftRaw)
	if dErr != nil {
		return false, dErr
	}
	if !hasDraft {
		return true, ErrNoBrandingDraft
	}
	if _, err := tx.Exec(q.publish, now.Unix(), key); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (d *SQLDirectory) rollbackBranding(q brandingScopeQuery, key any, now time.Time) (found, rolledBack bool, err error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, false, err
	}
	defer func() {
		if rErr := tx.Rollback(); rErr != nil && !errors.Is(rErr, sql.ErrTxDone) {
			return
		}
	}()
	var pubRaw, draftRaw, prevRaw sql.NullString
	var pubAt sql.NullInt64
	err = tx.QueryRow(q.selectCols+` FOR UPDATE`, key).Scan(&pubRaw, &draftRaw, &prevRaw, &pubAt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	_, hasPrev, pErr := decodeBrandingNull(prevRaw)
	if pErr != nil {
		return false, false, pErr
	}
	if !hasPrev {
		return true, false, nil
	}
	if _, err := tx.Exec(q.rollback, prevRaw, pubRaw, now.Unix(), key); err != nil {
		return false, false, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return true, true, nil
}

// GetDomainBrandingState returns the published, draft, and previous theme state for a domain.
func (d *SQLDirectory) GetDomainBrandingState(domain string) (BrandingThemeState, error) {
	return d.getBrandingState(domainBrandingQueries, strings.ToLower(strings.TrimSpace(domain)))
}

// SetDomainBrandingDraft saves a draft theme without changing published branding.
func (d *SQLDirectory) SetDomainBrandingDraft(domain string, b DomainBranding) error {
	_, err := d.setBrandingDraft(domainBrandingQueries, strings.ToLower(strings.TrimSpace(domain)), b)
	return err
}

// DiscardDomainBrandingDraft clears a domain's pending draft theme.
func (d *SQLDirectory) DiscardDomainBrandingDraft(domain string) error {
	_, err := d.setBrandingDraft(domainBrandingQueries, strings.ToLower(strings.TrimSpace(domain)), DomainBranding{})
	return err
}

// PublishDomainBranding promotes a domain's draft to published and saves the previous snapshot.
func (d *SQLDirectory) PublishDomainBranding(domain string) error {
	_, err := d.publishBranding(domainBrandingQueries, strings.ToLower(strings.TrimSpace(domain)), time.Now())
	return err
}

// RollbackDomainBranding swaps a domain's published branding with its previous snapshot.
func (d *SQLDirectory) RollbackDomainBranding(domain string) (bool, error) {
	_, ok, err := d.rollbackBranding(domainBrandingQueries, strings.ToLower(strings.TrimSpace(domain)), time.Now())
	return ok, err
}

// GetOrgBrandingState returns the published, draft, and previous theme state for an organization.
func (d *SQLDirectory) GetOrgBrandingState(orgID int64) (BrandingThemeState, error) {
	if orgID <= 0 {
		return BrandingThemeState{Contrast: ComputeBrandingContrast(DomainBranding{})}, nil
	}
	return d.getBrandingState(orgBrandingQueries, orgID)
}

// SetOrgBrandingDraft saves a draft theme for an organization without affecting live domains.
func (d *SQLDirectory) SetOrgBrandingDraft(orgID int64, b DomainBranding) (bool, error) {
	if orgID <= 0 {
		return false, ErrInvalidBranding
	}
	return d.setBrandingDraft(orgBrandingQueries, orgID, b)
}

// DiscardOrgBrandingDraft clears an organization's pending draft theme.
func (d *SQLDirectory) DiscardOrgBrandingDraft(orgID int64) (bool, error) {
	if orgID <= 0 {
		return false, ErrInvalidBranding
	}
	return d.setBrandingDraft(orgBrandingQueries, orgID, DomainBranding{})
}

// PublishOrgBranding promotes an organization's draft to published and preserves the prior theme.
func (d *SQLDirectory) PublishOrgBranding(orgID int64) (bool, error) {
	if orgID <= 0 {
		return false, ErrInvalidBranding
	}
	return d.publishBranding(orgBrandingQueries, orgID, time.Now())
}

// RollbackOrgBranding swaps an organization's published branding with its previous snapshot.
func (d *SQLDirectory) RollbackOrgBranding(orgID int64) (bool, error) {
	if orgID <= 0 {
		return false, ErrInvalidBranding
	}
	_, rolled, err := d.rollbackBranding(orgBrandingQueries, orgID, time.Now())
	return rolled, err
}
