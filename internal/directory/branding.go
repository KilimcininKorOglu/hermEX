package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DomainBranding is a domain's or organization's white-label theme configuration,
// served unauthenticated to the SPA before sign-in and applied across webmail.
// Empty fields fall back along alias -> domain -> organization -> global default.
// All fields are comparable strings so callers can compare values directly.
type DomainBranding struct {
	AppName              string `json:"app_name,omitempty"`
	LogoURL              string `json:"logo_url,omitempty"`
	FaviconURL           string `json:"favicon_url,omitempty"`
	LoginBgURL           string `json:"login_bg_url,omitempty"`
	LoginBgColor         string `json:"login_bg_color,omitempty"`
	PrimaryColor         string `json:"primary_color,omitempty"`
	AccentColor          string `json:"accent_color,omitempty"`
	BackgroundColor      string `json:"background_color,omitempty"`
	SurfaceColor         string `json:"surface_color,omitempty"`
	TextColor            string `json:"text_color,omitempty"`
	SidebarColor         string `json:"sidebar_color,omitempty"`
	BorderColor          string `json:"border_color,omitempty"`
	MutedColor           string `json:"muted_color,omitempty"`
	SidebarTextColor     string `json:"sidebar_text_color,omitempty"`
	InputColor           string `json:"input_color,omitempty"`
	ButtonTextColor      string `json:"button_text_color,omitempty"`
	RingColor            string `json:"ring_color,omitempty"`
	LoginCardColor       string `json:"login_card_color,omitempty"`
	DarkPrimaryColor     string `json:"dark_primary_color,omitempty"`
	DarkBackgroundColor  string `json:"dark_background_color,omitempty"`
	DarkSurfaceColor     string `json:"dark_surface_color,omitempty"`
	DarkTextColor        string `json:"dark_text_color,omitempty"`
	DarkBorderColor      string `json:"dark_border_color,omitempty"`
	DarkMutedColor       string `json:"dark_muted_color,omitempty"`
	DarkSidebarColor     string `json:"dark_sidebar_color,omitempty"`
	DarkSidebarTextColor string `json:"dark_sidebar_text_color,omitempty"`
	DarkInputColor       string `json:"dark_input_color,omitempty"`
	DarkButtonTextColor  string `json:"dark_button_text_color,omitempty"`
	DarkRingColor        string `json:"dark_ring_color,omitempty"`
	DarkLoginCardColor   string `json:"dark_login_card_color,omitempty"`
	BorderRadius         string `json:"border_radius,omitempty"`
	FontFamily           string `json:"font_family,omitempty"`
	LoginCardRadius      string `json:"login_card_radius,omitempty"`
	LoginCardShadow      string `json:"login_card_shadow,omitempty"`
	ButtonStyle          string `json:"button_style,omitempty"`
	LogoAlign            string `json:"logo_align,omitempty"`
	LoginLayout          string `json:"login_layout,omitempty"`
	LogoSize             string `json:"logo_size,omitempty"`
	SidebarLogoMode      string `json:"sidebar_logo_mode,omitempty"`
	FooterText           string `json:"footer_text,omitempty"`
	PrivacyURL           string `json:"privacy_url,omitempty"`
	TermsURL             string `json:"terms_url,omitempty"`
	SupportURL           string `json:"support_url,omitempty"`
	LegalNotice          string `json:"legal_notice,omitempty"`
}

// Bounds of the branding fields. The values are served on the unauthenticated
// login page, so each is held to the shape the form asks for.
const (
	MaxBrandingAppName     = 64   // characters
	MaxBrandingFooter      = 200  // characters
	MaxBrandingLegalNotice = 400  // characters
	maxBrandingLogoURL     = 2048 // bytes
)

// ErrInvalidBranding refuses a branding value outside its shape: a logo that is
// not an https:// address, a colour that is not #rgb or #rrggbb, or an app name or
// footer that is too long or carries a control character.
var ErrInvalidBranding = errors.New("directory: invalid branding value")

var brandingColor = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)

// Validate reports whether every set field has its allowed shape. An empty field
// is valid: it falls back along alias -> domain -> organization -> global default.
func (b DomainBranding) Validate() error {
	if !validateBrandingTexts(b) || !validateBrandingColors(b) || !validateBrandingURLs(b) || !validateBrandingTokens(b) || !validateBrandingLayout(b) {
		return ErrInvalidBranding
	}
	return nil
}

func validateBrandingTexts(b DomainBranding) bool {
	return brandingText(b.AppName, MaxBrandingAppName) &&
		brandingText(b.FooterText, MaxBrandingFooter) &&
		brandingText(b.LegalNotice, MaxBrandingLegalNotice)
}

func validateBrandingColors(b DomainBranding) bool {
	colors := []string{
		b.LoginBgColor,
		b.PrimaryColor,
		b.AccentColor,
		b.BackgroundColor,
		b.SurfaceColor,
		b.TextColor,
		b.SidebarColor,
		b.BorderColor,
		b.MutedColor,
		b.SidebarTextColor,
		b.InputColor,
		b.ButtonTextColor,
		b.RingColor,
		b.LoginCardColor,
		b.DarkPrimaryColor,
		b.DarkBackgroundColor,
		b.DarkSurfaceColor,
		b.DarkTextColor,
		b.DarkBorderColor,
		b.DarkMutedColor,
		b.DarkSidebarColor,
		b.DarkSidebarTextColor,
		b.DarkInputColor,
		b.DarkButtonTextColor,
		b.DarkRingColor,
		b.DarkLoginCardColor,
	}
	for i := range colors {
		if colors[i] != "" && !brandingColor.MatchString(colors[i]) {
			return false
		}
	}
	return true
}

func inBrandingAllowlist(val string, allowed map[string]bool) bool {
	return val == "" || allowed[val]
}

func validateBrandingTokens(b DomainBranding) bool {
	return inBrandingAllowlist(b.BorderRadius, allowedBrandingRadii) &&
		inBrandingAllowlist(b.FontFamily, allowedBrandingFonts) &&
		inBrandingAllowlist(b.LoginCardRadius, allowedBrandingRadii) &&
		inBrandingAllowlist(b.LoginCardShadow, allowedBrandingCardShadows) &&
		inBrandingAllowlist(b.ButtonStyle, allowedBrandingButtonStyles)
}

func validateBrandingLayout(b DomainBranding) bool {
	return inBrandingAllowlist(b.LogoAlign, allowedBrandingLogoAligns) &&
		inBrandingAllowlist(b.LoginLayout, allowedBrandingLoginLayouts) &&
		inBrandingAllowlist(b.LogoSize, allowedBrandingLogoSizes) &&
		inBrandingAllowlist(b.SidebarLogoMode, allowedBrandingSidebarModes)
}

func validateBrandingURLs(b DomainBranding) bool {
	urls := []string{
		b.LogoURL,
		b.FaviconURL,
		b.LoginBgURL,
		b.PrivacyURL,
		b.TermsURL,
		b.SupportURL,
	}
	for i := range urls {
		if urls[i] != "" && !brandingLogo(urls[i]) {
			return false
		}
	}
	return true
}

// brandingText reports whether s is valid UTF-8 of at most max characters with no
// control character.
func brandingText(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// brandingLogo reports whether s is an absolute https:// address with a host. An
// http address would load as mixed content on the HTTPS login page, and any other
// scheme (javascript:, data:) is not an image location.
func brandingLogo(s string) bool {
	if len(s) > maxBrandingLogoURL || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// Empty reports whether no branding field is set, so an all-blank save clears the
// column back to NULL and the domain or organization inherits its parent default.
func (b DomainBranding) Empty() bool {
	return b == (DomainBranding{})
}

// MergeBranding fills empty fields of base with values from fallback.
func MergeBranding(base, fallback DomainBranding) DomainBranding {
	return DomainBranding{
		AppName:              pickBranding(base.AppName, fallback.AppName),
		LogoURL:              pickBranding(base.LogoURL, fallback.LogoURL),
		FaviconURL:           pickBranding(base.FaviconURL, fallback.FaviconURL),
		LoginBgURL:           pickBranding(base.LoginBgURL, fallback.LoginBgURL),
		LoginBgColor:         pickBranding(base.LoginBgColor, fallback.LoginBgColor),
		PrimaryColor:         pickBranding(base.PrimaryColor, fallback.PrimaryColor),
		AccentColor:          pickBranding(base.AccentColor, fallback.AccentColor),
		BackgroundColor:      pickBranding(base.BackgroundColor, fallback.BackgroundColor),
		SurfaceColor:         pickBranding(base.SurfaceColor, fallback.SurfaceColor),
		TextColor:            pickBranding(base.TextColor, fallback.TextColor),
		SidebarColor:         pickBranding(base.SidebarColor, fallback.SidebarColor),
		BorderColor:          pickBranding(base.BorderColor, fallback.BorderColor),
		MutedColor:           pickBranding(base.MutedColor, fallback.MutedColor),
		SidebarTextColor:     pickBranding(base.SidebarTextColor, fallback.SidebarTextColor),
		InputColor:           pickBranding(base.InputColor, fallback.InputColor),
		ButtonTextColor:      pickBranding(base.ButtonTextColor, fallback.ButtonTextColor),
		RingColor:            pickBranding(base.RingColor, fallback.RingColor),
		LoginCardColor:       pickBranding(base.LoginCardColor, fallback.LoginCardColor),
		DarkPrimaryColor:     pickBranding(base.DarkPrimaryColor, fallback.DarkPrimaryColor),
		DarkBackgroundColor:  pickBranding(base.DarkBackgroundColor, fallback.DarkBackgroundColor),
		DarkSurfaceColor:     pickBranding(base.DarkSurfaceColor, fallback.DarkSurfaceColor),
		DarkTextColor:        pickBranding(base.DarkTextColor, fallback.DarkTextColor),
		DarkBorderColor:      pickBranding(base.DarkBorderColor, fallback.DarkBorderColor),
		DarkMutedColor:       pickBranding(base.DarkMutedColor, fallback.DarkMutedColor),
		DarkSidebarColor:     pickBranding(base.DarkSidebarColor, fallback.DarkSidebarColor),
		DarkSidebarTextColor: pickBranding(base.DarkSidebarTextColor, fallback.DarkSidebarTextColor),
		DarkInputColor:       pickBranding(base.DarkInputColor, fallback.DarkInputColor),
		DarkButtonTextColor:  pickBranding(base.DarkButtonTextColor, fallback.DarkButtonTextColor),
		DarkRingColor:        pickBranding(base.DarkRingColor, fallback.DarkRingColor),
		DarkLoginCardColor:   pickBranding(base.DarkLoginCardColor, fallback.DarkLoginCardColor),
		BorderRadius:         pickBranding(base.BorderRadius, fallback.BorderRadius),
		FontFamily:           pickBranding(base.FontFamily, fallback.FontFamily),
		LoginCardRadius:      pickBranding(base.LoginCardRadius, fallback.LoginCardRadius),
		LoginCardShadow:      pickBranding(base.LoginCardShadow, fallback.LoginCardShadow),
		ButtonStyle:          pickBranding(base.ButtonStyle, fallback.ButtonStyle),
		LogoAlign:            pickBranding(base.LogoAlign, fallback.LogoAlign),
		LoginLayout:          pickBranding(base.LoginLayout, fallback.LoginLayout),
		LogoSize:             pickBranding(base.LogoSize, fallback.LogoSize),
		SidebarLogoMode:      pickBranding(base.SidebarLogoMode, fallback.SidebarLogoMode),
		FooterText:           pickBranding(base.FooterText, fallback.FooterText),
		PrivacyURL:           pickBranding(base.PrivacyURL, fallback.PrivacyURL),
		TermsURL:             pickBranding(base.TermsURL, fallback.TermsURL),
		SupportURL:           pickBranding(base.SupportURL, fallback.SupportURL),
		LegalNotice:          pickBranding(base.LegalNotice, fallback.LegalNotice),
	}
}

func pickBranding(cur, fb string) string {
	if cur != "" {
		return cur
	}
	return fb
}

func decodeBrandingNull(raw sql.NullString) (DomainBranding, bool, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return DomainBranding{}, false, nil
	}
	var b DomainBranding
	if err := json.Unmarshal([]byte(raw.String), &b); err != nil {
		return DomainBranding{}, false, err
	}
	return b, !b.Empty(), nil
}

// GetDomainBranding returns a domain's stored branding and whether any is set. A
// domain with no branding (NULL column or unknown domain) yields the zero value and
// false, so the caller serves the global default.
func (d *SQLDirectory) GetDomainBranding(domain string) (DomainBranding, bool, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	var raw sql.NullString
	err := d.db.QueryRow(`SELECT branding_json FROM domains WHERE domainname = ?`, domain).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		canon, ok, cErr := d.resolveCanonicalDomain(domain)
		if cErr != nil || !ok || strings.EqualFold(canon, domain) {
			return DomainBranding{}, false, cErr
		}
		err = d.db.QueryRow(`SELECT branding_json FROM domains WHERE domainname = ?`, canon).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return DomainBranding{}, false, nil
		}
	}
	if err != nil {
		return DomainBranding{}, false, err
	}
	return decodeBrandingNull(raw)
}

// SetDomainBranding stores a domain's branding, clearing the column to NULL when all
// fields are blank so the domain inherits its organization or global default.
func (d *SQLDirectory) SetDomainBranding(domain string, b DomainBranding) error {
	if err := b.Validate(); err != nil {
		return err
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	var val any
	if !b.Empty() {
		j, err := json.Marshal(b)
		if err != nil {
			return err
		}
		val = string(j)
	}
	_, err := d.db.Exec(`UPDATE domains SET branding_json = ? WHERE domainname = ?`, val, domain)
	return err
}

// GetOrgBranding returns an organization's stored white-label branding.
func (d *SQLDirectory) GetOrgBranding(orgID int64) (DomainBranding, bool, error) {
	if orgID <= 0 {
		return DomainBranding{}, false, nil
	}
	var raw sql.NullString
	err := d.db.QueryRow(`SELECT branding_json FROM orgs WHERE id = ?`, orgID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainBranding{}, false, nil
	}
	if err != nil {
		return DomainBranding{}, false, err
	}
	return decodeBrandingNull(raw)
}

// SetOrgBranding stores an organization's white-label branding, clearing it to
// NULL when all fields are empty.
func (d *SQLDirectory) SetOrgBranding(orgID int64, b DomainBranding) (bool, error) {
	if orgID <= 0 {
		return false, ErrInvalidBranding
	}
	if err := b.Validate(); err != nil {
		return false, err
	}
	var val any
	if !b.Empty() {
		j, err := json.Marshal(b)
		if err != nil {
			return false, err
		}
		val = string(j)
	}
	res, err := d.db.Exec(`UPDATE orgs SET branding_json = ? WHERE id = ?`, val, orgID)
	if err != nil {
		return false, err
	}
	return d.updateFound(res, orgExistsQuery, orgID)
}

// EffectiveBrandingMeta carries the resolved branding plus source identity.
type EffectiveBrandingMeta struct {
	Branding DomainBranding
	DomainID int64
	OrgID    int64
	Found    bool
}

// GetEffectiveDomainBranding resolves field-by-field branding inheritance
// (domain alias -> canonical domain -> organization) and overlays uploaded
// branding asset URLs where no explicit field overrides a higher-precedence scope.
func (d *SQLDirectory) GetEffectiveDomainBranding(domain string) (DomainBranding, bool, error) {
	meta, err := d.ResolveEffectiveBranding(domain)
	return meta.Branding, meta.Found, err
}

// ResolveEffectiveBranding returns merged branding and resolved canonical IDs.
func (d *SQLDirectory) ResolveEffectiveBranding(domain string) (EffectiveBrandingMeta, error) {
	domID, orgID, rawDom, ok, err := d.lookupBrandingDomainRow(domain)
	if err != nil || !ok {
		return EffectiveBrandingMeta{}, err
	}
	domEff, domFound, err := d.loadScopedBranding(BrandingScopeDomain, domID, rawDom)
	if err != nil {
		return EffectiveBrandingMeta{}, err
	}
	merged, found := d.mergeOrgBranding(orgID, domEff, domFound)
	return EffectiveBrandingMeta{Branding: merged, DomainID: domID, OrgID: orgID, Found: found}, nil
}

func (d *SQLDirectory) loadScopedBranding(scope string, id int64, raw sql.NullString) (DomainBranding, bool, error) {
	brand, has, err := decodeBrandingNull(raw)
	if err != nil {
		return DomainBranding{}, false, err
	}
	assets, err := d.listBrandingAssetURLs(scope, id)
	if err != nil {
		return DomainBranding{}, false, err
	}
	return MergeBranding(applyAssetURLs(brand, assets), brand), has || len(assets) > 0, nil
}

func (d *SQLDirectory) mergeOrgBranding(orgID int64, domEff DomainBranding, domFound bool) (DomainBranding, bool) {
	if orgID <= 0 {
		return domEff, domFound
	}
	orgBrand, orgHas, oErr := d.GetOrgBranding(orgID)
	if oErr != nil {
		return domEff, domFound
	}
	orgAssets, aErr := d.listBrandingAssetURLs(BrandingScopeOrg, orgID)
	if aErr != nil || (!orgHas && len(orgAssets) == 0) {
		return domEff, domFound
	}
	orgEff := MergeBranding(applyAssetURLs(orgBrand, orgAssets), orgBrand)
	return MergeBranding(domEff, orgEff), true
}

func (d *SQLDirectory) lookupBrandingDomainRow(domain string) (domID, orgID int64, raw sql.NullString, found bool, err error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return 0, 0, sql.NullString{}, false, nil
	}
	err = d.db.QueryRow(`SELECT id, org_id, branding_json FROM domains WHERE domainname = ?`, domain).Scan(&domID, &orgID, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		canon, ok, cErr := d.resolveCanonicalDomain(domain)
		if cErr != nil || !ok || strings.EqualFold(canon, domain) {
			return 0, 0, sql.NullString{}, false, cErr
		}
		err = d.db.QueryRow(`SELECT id, org_id, branding_json FROM domains WHERE domainname = ?`, canon).Scan(&domID, &orgID, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, sql.NullString{}, false, nil
		}
	}
	if err != nil {
		return 0, 0, sql.NullString{}, false, err
	}
	return domID, orgID, raw, true, nil
}

func applyAssetURLs(b DomainBranding, assets map[string]string) DomainBranding {
	if u, ok := assets[BrandingAssetLogo]; ok {
		b.LogoURL = u
	}
	if u, ok := assets[BrandingAssetFavicon]; ok {
		b.FaviconURL = u
	}
	if u, ok := assets[BrandingAssetLoginBg]; ok {
		b.LoginBgURL = u
	}
	return b
}
