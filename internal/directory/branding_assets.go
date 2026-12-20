package directory

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Branding scope and asset kind constants.
const (
	BrandingScopeGlobal = "global"
	BrandingScopeOrg    = "org"
	BrandingScopeDomain = "domain"

	BrandingAssetLogo    = "logo"
	BrandingAssetFavicon = "favicon"
	BrandingAssetLoginBg = "login_bg"

	MaxLogoAssetBytes    = 512 * 1024
	MaxFaviconAssetBytes = 256 * 1024
	MaxLoginBgAssetBytes = 2 * 1024 * 1024
)

// ErrInvalidBrandingAsset indicates a rejected asset scope, kind, size, or payload.
var ErrInvalidBrandingAsset = errors.New("directory: invalid branding asset")

var (
	svgDangerousTagRe  = regexp.MustCompile(`(?is)<\s*(script|foreignobject|iframe|object|embed|link|meta|style|applet|form|input|button|textarea|select)\b|<!\s*(doctype|entity)`)
	svgEventAttrRe     = regexp.MustCompile(`(?is)\bon[a-z]+\s*=`)
	svgDangerousHrefRe = regexp.MustCompile(`(?is)(?:href|xlink:href)\s*=\s*["']?\s*(?:javascript:|data:|vbscript:|https?:|//)`)
	svgExternalCSSRe   = regexp.MustCompile(`(?is)url\s*\(\s*["']?\s*(?:javascript:|data:|https?:|//)`)
	svgRootRe          = regexp.MustCompile(`(?is)^\s*(?:<\?xml[^>]*\?>\s*)?(?:<!--.*?-->\s*)*<svg\b`)
)

// BrandingAsset stores an uploaded white-label image asset in MariaDB.
type BrandingAsset struct {
	ID          int64  `json:"id"`
	ScopeType   string `json:"scope_type"`
	ScopeID     int64  `json:"scope_id"`
	Kind        string `json:"kind"`
	ContentType string `json:"content_type"`
	Data        []byte `json:"-"`
	SHA256      string `json:"sha256"`
	SizeBytes   int    `json:"size_bytes"`
	UpdatedAt   int64  `json:"updated_at"`
	URL         string `json:"url"`
}

// BrandingAssetURL builds the public URL path for a stored branding asset.
func BrandingAssetURL(scopeType string, scopeID int64, kind, sha string) string {
	base := fmt.Sprintf("/api/v1/branding/assets/%s/%d/%s", scopeType, scopeID, kind)
	if len(sha) >= 12 {
		return base + "?v=" + sha[:12]
	}
	return base
}

// IsValidBrandingAssetScope reports whether scopeType and scopeID form a valid upload target.
func IsValidBrandingAssetScope(scopeType string, scopeID int64) bool {
	if scopeType == BrandingScopeOrg || scopeType == BrandingScopeDomain {
		return scopeID > 0
	}
	return false
}

// IsValidBrandingAssetKind reports whether kind is a supported uploaded asset slot.
func IsValidBrandingAssetKind(kind string) bool {
	return kind == BrandingAssetLogo || kind == BrandingAssetFavicon || kind == BrandingAssetLoginBg
}

func maxAssetSize(kind string) int {
	switch kind {
	case BrandingAssetLogo:
		return MaxLogoAssetBytes
	case BrandingAssetFavicon:
		return MaxFaviconAssetBytes
	case BrandingAssetLoginBg:
		return MaxLoginBgAssetBytes
	default:
		return 0
	}
}

// ValidateBrandingAssetPayload validates asset size, magic bytes, and strict SVG safety.
func ValidateBrandingAssetPayload(kind string, data []byte) (string, error) {
	limit := maxAssetSize(kind)
	if limit == 0 || len(data) == 0 || len(data) > limit {
		return "", fmt.Errorf("%w: invalid size for %s", ErrInvalidBrandingAsset, kind)
	}
	if ct, ok := sniffBrandingRaster(data); ok {
		return ct, nil
	}
	if isSafeSVGAsset(data) {
		return "image/svg+xml", nil
	}
	return "", fmt.Errorf("%w: unsupported or unsafe image payload", ErrInvalidBrandingAsset)
}

func isICOMagic(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x01 && data[3] == 0x00
}

func isWebPMagic(data []byte) bool {
	return len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP"))
}

func sniffBrandingRaster(data []byte) (string, bool) {
	if isICOMagic(data) {
		return "image/x-icon", true
	}
	if isWebPMagic(data) {
		return "image/webp", true
	}
	detected := http.DetectContentType(data)
	switch detected {
	case "image/png", "image/jpeg", "image/gif", "image/x-icon":
		return detected, true
	case "image/vnd.microsoft.icon":
		return "image/x-icon", true
	default:
		return "", false
	}
}

func isSafeSVGAsset(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	s := string(data)
	if !svgRootRe.MatchString(s) || !strings.Contains(strings.ToLower(s), "</svg>") {
		return false
	}
	if svgDangerousTagRe.MatchString(s) || svgEventAttrRe.MatchString(s) {
		return false
	}
	if svgDangerousHrefRe.MatchString(s) || svgExternalCSSRe.MatchString(s) {
		return false
	}
	return true
}

// UpsertBrandingAsset validates and stores an uploaded image asset.
func (d *SQLDirectory) UpsertBrandingAsset(scopeType string, scopeID int64, kind string, data []byte) (BrandingAsset, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidBrandingAssetScope(scopeType, scopeID) || !IsValidBrandingAssetKind(kind) {
		return BrandingAsset{}, ErrInvalidBrandingAsset
	}
	contentType, err := ValidateBrandingAssetPayload(kind, data)
	if err != nil {
		return BrandingAsset{}, err
	}
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`INSERT INTO branding_assets (scope_type, scope_id, kind, content_type, data, sha256, size_bytes, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   content_type = VALUES(content_type),
		   data = VALUES(data),
		   sha256 = VALUES(sha256),
		   size_bytes = VALUES(size_bytes),
		   updated_at = VALUES(updated_at)`,
		scopeType, scopeID, kind, contentType, data, shaHex, len(data), now,
	)
	if err != nil {
		return BrandingAsset{}, err
	}
	return BrandingAsset{
		ScopeType:   scopeType,
		ScopeID:     scopeID,
		Kind:        kind,
		ContentType: contentType,
		SHA256:      shaHex,
		SizeBytes:   len(data),
		UpdatedAt:   now,
		URL:         BrandingAssetURL(scopeType, scopeID, kind, shaHex),
	}, nil
}

// GetBrandingAsset returns a stored branding asset including raw bytes.
func (d *SQLDirectory) GetBrandingAsset(scopeType string, scopeID int64, kind string) (BrandingAsset, bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidBrandingAssetScope(scopeType, scopeID) || !IsValidBrandingAssetKind(kind) {
		return BrandingAsset{}, false, nil
	}
	var a BrandingAsset
	err := d.db.QueryRow(
		`SELECT id, scope_type, scope_id, kind, content_type, data, sha256, size_bytes, updated_at
		   FROM branding_assets
		  WHERE scope_type = ? AND scope_id = ? AND kind = ?`,
		scopeType, scopeID, kind,
	).Scan(&a.ID, &a.ScopeType, &a.ScopeID, &a.Kind, &a.ContentType, &a.Data, &a.SHA256, &a.SizeBytes, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BrandingAsset{}, false, nil
	}
	if err != nil {
		return BrandingAsset{}, false, err
	}
	a.URL = BrandingAssetURL(a.ScopeType, a.ScopeID, a.Kind, a.SHA256)
	return a, true, nil
}

// ListBrandingAssets returns asset metadata (without raw bytes) for a scope.
func (d *SQLDirectory) ListBrandingAssets(scopeType string, scopeID int64) (out []BrandingAsset, err error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	if !IsValidBrandingAssetScope(scopeType, scopeID) {
		return nil, ErrInvalidBrandingAsset
	}
	rows, err := d.db.Query(
		`SELECT id, scope_type, scope_id, kind, content_type, sha256, size_bytes, updated_at
		   FROM branding_assets
		  WHERE scope_type = ? AND scope_id = ?
		  ORDER BY kind`,
		scopeType, scopeID,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var a BrandingAsset
		if err := rows.Scan(&a.ID, &a.ScopeType, &a.ScopeID, &a.Kind, &a.ContentType, &a.SHA256, &a.SizeBytes, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.URL = BrandingAssetURL(a.ScopeType, a.ScopeID, a.Kind, a.SHA256)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteBrandingAsset removes an uploaded branding asset for a scope and kind.
func (d *SQLDirectory) DeleteBrandingAsset(scopeType string, scopeID int64, kind string) (bool, error) {
	scopeType = strings.ToLower(strings.TrimSpace(scopeType))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !IsValidBrandingAssetScope(scopeType, scopeID) || !IsValidBrandingAssetKind(kind) {
		return false, ErrInvalidBrandingAsset
	}
	res, err := d.db.Exec(
		`DELETE FROM branding_assets WHERE scope_type = ? AND scope_id = ? AND kind = ?`,
		scopeType, scopeID, kind,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (d *SQLDirectory) listBrandingAssetURLs(scopeType string, scopeID int64) (map[string]string, error) {
	out := map[string]string{}
	if !IsValidBrandingAssetScope(scopeType, scopeID) {
		return out, nil
	}
	assets, err := d.ListBrandingAssets(scopeType, scopeID)
	if err != nil {
		return nil, err
	}
	for i := range assets {
		out[assets[i].Kind] = assets[i].URL
	}
	return out, nil
}
