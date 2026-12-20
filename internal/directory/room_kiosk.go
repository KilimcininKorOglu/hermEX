package directory

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Defaults and bounds for room kiosk display, check-in, and catering settings.
const (
	DefaultRoomCheckinOpenMin  = 10
	DefaultRoomAutoReleaseMin  = 15
	DefaultRoomBookNowMaxMin   = 60
	MaxRoomWindowMin           = 120
	MinRoomBookNowMin          = 15
	MaxRoomBookNowMin          = 240
	MaxRoomServiceQuantity     = 500
	RoomCheckinStatusCheckedIn = "checked_in"
	RoomCheckinStatusReleased  = "released"
	RoomCheckinStatusEnded     = "ended_early"
	RoomCheckinStatusBookedNow = "booked_now"

	RoomServiceTypeCatering  = "catering"
	RoomServiceTypeEquipment = "equipment"

	RoomServiceStatusRequested     = "requested"
	RoomServiceStatusConfirmed     = "confirmed"
	RoomServiceStatusDelivered     = "delivered"
	RoomServiceStatusCancelled     = "cancelled"
	RoomServiceStatusAutoCancelled = "auto_cancelled"
)

var (
	roomSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]?$`)
	roomPINRe  = regexp.MustCompile(`^[0-9]{4,12}$`)
)

// RoomKioskSettings holds the singleton global policy for room kiosks and services.
type RoomKioskSettings struct {
	Enabled                  bool   `json:"enabled"`
	DefaultCheckinOpenMin    int    `json:"default_checkin_open_min"`
	DefaultAutoReleaseMin    int    `json:"default_auto_release_min"`
	DefaultHidePrivate       bool   `json:"default_hide_private"`
	DefaultBookNowMaxMin     int    `json:"default_book_now_max_min"`
	AllowServiceRequests     bool   `json:"allow_service_requests"`
	NotifyOrganizerOnRelease bool   `json:"notify_organizer_on_release"`
	CateringNotifyEmail      string `json:"catering_notify_email"`
	UpdatedAt                int64  `json:"updated_at"`
}

// RoomKioskConfig holds per-room kiosk display, security, amenities, and check-in rules.
type RoomKioskConfig struct {
	RoomEmail                string   `json:"room_email"`
	Slug                     string   `json:"slug"`
	KioskToken               string   `json:"kiosk_token,omitempty"`
	KioskEnabled             bool     `json:"kiosk_enabled"`
	HasPIN                   bool     `json:"has_pin"`
	PINHash                  string   `json:"-"`
	LocationLabel            string   `json:"location_label"`
	Floor                    string   `json:"floor"`
	Building                 string   `json:"building"`
	BuiltInAmenities         []string `json:"built_in_amenities"`
	LinkedEquipment          []string `json:"linked_equipment"`
	CheckinRequired          bool     `json:"checkin_required"`
	CheckinOpenMinutes       int      `json:"checkin_open_minutes"`
	AutoReleaseMinutes       int      `json:"auto_release_minutes"`
	HidePrivateSubjects      bool     `json:"hide_private_subjects"`
	BookNowMaxMinutes        int      `json:"book_now_max_minutes"`
	NotifyOrganizerOnRelease bool     `json:"notify_organizer_on_release"`
	CateringNotifyEmail      string   `json:"catering_notify_email"`
	UpdatedAt                int64    `json:"updated_at"`
}

// RoomMeetingCheckin tracks check-in, early-end, or auto-release state for one room occurrence.
type RoomMeetingCheckin struct {
	ID              int64  `json:"id"`
	RoomEmail       string `json:"room_email"`
	ICalUID         string `json:"ical_uid"`
	OccurrenceStart int64  `json:"occurrence_start"`
	OccurrenceEnd   int64  `json:"occurrence_end"`
	OrganizerEmail  string `json:"organizer_email"`
	Subject         string `json:"subject"`
	Status          string `json:"status"`
	Actor           string `json:"actor"`
	CheckedInAt     int64  `json:"checked_in_at"`
	ReleasedAt      int64  `json:"released_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// CateringCatalogItem defines one selectable catering or room-service catalog entry.
type CateringCatalogItem struct {
	ID                 int64  `json:"id"`
	DomainID           int64  `json:"domain_id"`
	Name               string `json:"name"`
	Category           string `json:"category"`
	Unit               string `json:"unit"`
	Description        string `json:"description"`
	DefaultNotifyEmail string `json:"default_notify_email"`
	Active             bool   `json:"active"`
	SortOrder          int    `json:"sort_order"`
	CreatedAt          int64  `json:"created_at"`
	UpdatedAt          int64  `json:"updated_at"`
}

// RoomServiceRequest records a catering or linked-equipment request attached to a room meeting.
type RoomServiceRequest struct {
	ID              int64  `json:"id"`
	RoomEmail       string `json:"room_email"`
	EventUID        string `json:"event_uid"`
	ICalUID         string `json:"ical_uid"`
	OccurrenceStart int64  `json:"occurrence_start"`
	OccurrenceEnd   int64  `json:"occurrence_end"`
	RequesterEmail  string `json:"requester_email"`
	RequestType     string `json:"request_type"`
	CateringItemID  int64  `json:"catering_item_id"`
	ItemName        string `json:"item_name"`
	EquipmentEmail  string `json:"equipment_email"`
	Quantity        int    `json:"quantity"`
	Notes           string `json:"notes"`
	Status          string `json:"status"`
	NotifyEmail     string `json:"notify_email"`
	CreatedAt       int64  `json:"created_at"`
	UpdatedAt       int64  `json:"updated_at"`
}

// DefaultRoomKioskSettings returns safe defaults for room kiosk operations.
func DefaultRoomKioskSettings() RoomKioskSettings {
	return RoomKioskSettings{
		Enabled:                  true,
		DefaultCheckinOpenMin:    DefaultRoomCheckinOpenMin,
		DefaultAutoReleaseMin:    DefaultRoomAutoReleaseMin,
		DefaultHidePrivate:       true,
		DefaultBookNowMaxMin:     DefaultRoomBookNowMaxMin,
		AllowServiceRequests:     true,
		NotifyOrganizerOnRelease: true,
	}
}

// ValidateRoomKioskSettings validates global kiosk policy bounds.
func ValidateRoomKioskSettings(s RoomKioskSettings) error {
	if s.DefaultCheckinOpenMin < 1 || s.DefaultCheckinOpenMin > MaxRoomWindowMin {
		return fmt.Errorf("directory: default_checkin_open_min must be 1..%d", MaxRoomWindowMin)
	}
	if s.DefaultAutoReleaseMin < 1 || s.DefaultAutoReleaseMin > MaxRoomWindowMin {
		return fmt.Errorf("directory: default_auto_release_min must be 1..%d", MaxRoomWindowMin)
	}
	if s.DefaultBookNowMaxMin < MinRoomBookNowMin || s.DefaultBookNowMaxMin > MaxRoomBookNowMin {
		return fmt.Errorf("directory: default_book_now_max_min must be %d..%d", MinRoomBookNowMin, MaxRoomBookNowMin)
	}
	return validateOptionalEmail("catering_notify_email", s.CateringNotifyEmail)
}

func validateOptionalEmail(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if err := ValidateAddress(trimmed); err != nil {
		return fmt.Errorf("directory: invalid %s: %w", field, err)
	}
	return nil
}

// DefaultRoomSlug derives a URL-safe slug from a room email local part.
func DefaultRoomSlug(roomEmail string) string {
	local := strings.ToLower(strings.TrimSpace(roomEmail))
	if at := strings.IndexByte(local, '@'); at > 0 {
		local = local[:at]
	}
	return slugifyASCII(local)
}

func isSlugAlnum(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
}

func appendSlugByte(b *strings.Builder, ch byte, prevDash bool) (bool, bool) {
	if isSlugAlnum(ch) {
		return false, b.WriteByte(ch) == nil
	}
	if !prevDash && b.Len() > 0 {
		return true, b.WriteByte('-') == nil
	}
	return prevDash, true
}

func slugifyASCII(s string) string {
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s) && b.Len() < 60; i++ {
		var ok bool
		prevDash, ok = appendSlugByte(&b, s[i], prevDash)
		if !ok {
			return "room"
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "room"
	}
	return out
}

// ValidateRoomSlug ensures slug contains only lowercase letters, digits, and hyphens.
func ValidateRoomSlug(slug string) error {
	if !roomSlugRe.MatchString(slug) {
		return fmt.Errorf("directory: invalid room slug %q", slug)
	}
	return nil
}

// GenerateRoomKioskToken creates a cryptographically random 64-hex token.
func GenerateRoomKioskToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("directory: generate kiosk token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// HashRoomKioskPIN hashes a 4..12 digit kiosk PIN with a random 16-byte salt.
func HashRoomKioskPIN(pin string) (string, error) {
	trimmed := strings.TrimSpace(pin)
	if trimmed == "" {
		return "", nil
	}
	if !roomPINRe.MatchString(trimmed) {
		return "", errors.New("directory: kiosk PIN must be 4 to 12 digits")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("directory: salt kiosk PIN: %w", err)
	}
	sum := sha256.Sum256(append(append([]byte(nil), salt...), []byte(trimmed)...))
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(sum[:]), nil
}

// VerifyRoomKioskPIN checks candidate against a stored salt$sha256hash string.
func VerifyRoomKioskPIN(storedHash, candidate string) bool {
	if storedHash == "" {
		return true
	}
	saltHex, hashHex, ok := strings.Cut(storedHash, "$")
	if !ok {
		return false
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(hashHex)
	if err != nil {
		return false
	}
	got := sha256.Sum256(append(append([]byte(nil), salt...), []byte(strings.TrimSpace(candidate))...))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

// ValidateRoomKioskConfig checks fields before persistence.
func ValidateRoomKioskConfig(cfg RoomKioskConfig) error {
	if err := ValidateAddress(strings.ToLower(strings.TrimSpace(cfg.RoomEmail))); err != nil {
		return fmt.Errorf("directory: invalid room_email: %w", err)
	}
	if err := ValidateRoomSlug(strings.TrimSpace(cfg.Slug)); err != nil {
		return err
	}
	if cfg.CheckinOpenMinutes < 0 || cfg.CheckinOpenMinutes > MaxRoomWindowMin {
		return fmt.Errorf("directory: checkin_open_minutes must be 0..%d", MaxRoomWindowMin)
	}
	if cfg.AutoReleaseMinutes < 0 || cfg.AutoReleaseMinutes > MaxRoomWindowMin {
		return fmt.Errorf("directory: auto_release_minutes must be 0..%d", MaxRoomWindowMin)
	}
	if cfg.BookNowMaxMinutes != 0 && (cfg.BookNowMaxMinutes < MinRoomBookNowMin || cfg.BookNowMaxMinutes > MaxRoomBookNowMin) {
		return fmt.Errorf("directory: book_now_max_minutes must be 0 or %d..%d", MinRoomBookNowMin, MaxRoomBookNowMin)
	}
	return validateOptionalEmail("catering_notify_email", cfg.CateringNotifyEmail)
}

// EffectiveCheckinOpenMinutes resolves per-room or global check-in open lead time.
func EffectiveCheckinOpenMinutes(cfg RoomKioskConfig, policy RoomKioskSettings) int {
	if cfg.CheckinOpenMinutes > 0 {
		return cfg.CheckinOpenMinutes
	}
	if policy.DefaultCheckinOpenMin > 0 {
		return policy.DefaultCheckinOpenMin
	}
	return DefaultRoomCheckinOpenMin
}

// EffectiveAutoReleaseMinutes resolves per-room or global auto-release timeout.
func EffectiveAutoReleaseMinutes(cfg RoomKioskConfig, policy RoomKioskSettings) int {
	if cfg.AutoReleaseMinutes > 0 {
		return cfg.AutoReleaseMinutes
	}
	if policy.DefaultAutoReleaseMin > 0 {
		return policy.DefaultAutoReleaseMin
	}
	return DefaultRoomAutoReleaseMin
}

// EffectiveBookNowMaxMinutes resolves per-room or global quick-booking ceiling.
func EffectiveBookNowMaxMinutes(cfg RoomKioskConfig, policy RoomKioskSettings) int {
	if cfg.BookNowMaxMinutes > 0 {
		return cfg.BookNowMaxMinutes
	}
	if policy.DefaultBookNowMaxMin > 0 {
		return policy.DefaultBookNowMaxMin
	}
	return DefaultRoomBookNowMaxMin
}

// IsValidRoomServiceStatus checks allowed service request workflow states.
func IsValidRoomServiceStatus(status string) bool {
	switch status {
	case RoomServiceStatusRequested, RoomServiceStatusConfirmed, RoomServiceStatusDelivered,
		RoomServiceStatusCancelled, RoomServiceStatusAutoCancelled:
		return true
	default:
		return false
	}
}

// GetRoomKioskSettings reads the singleton room_kiosk_settings row.
func (d *SQLDirectory) GetRoomKioskSettings() (RoomKioskSettings, bool, error) {
	var s RoomKioskSettings
	err := d.db.QueryRow(
		`SELECT enabled, default_checkin_open_min, default_auto_release_min, default_hide_private,
		        default_book_now_max_min, allow_service_requests, notify_organizer_on_release,
		        catering_notify_email, updated_at
		   FROM room_kiosk_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.DefaultCheckinOpenMin, &s.DefaultAutoReleaseMin, &s.DefaultHidePrivate,
		&s.DefaultBookNowMaxMin, &s.AllowServiceRequests, &s.NotifyOrganizerOnRelease,
		&s.CateringNotifyEmail, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultRoomKioskSettings(), false, nil
	}
	if err != nil {
		return RoomKioskSettings{}, false, fmt.Errorf("directory: get room_kiosk_settings: %w", err)
	}
	return s, true, nil
}

// SetRoomKioskSettings validates and saves the singleton room_kiosk_settings row.
func (d *SQLDirectory) SetRoomKioskSettings(s RoomKioskSettings) error {
	if err := ValidateRoomKioskSettings(s); err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO room_kiosk_settings
		    (id, enabled, default_checkin_open_min, default_auto_release_min, default_hide_private,
		     default_book_now_max_min, allow_service_requests, notify_organizer_on_release,
		     catering_notify_email, updated_at)
		 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    enabled = VALUES(enabled),
		    default_checkin_open_min = VALUES(default_checkin_open_min),
		    default_auto_release_min = VALUES(default_auto_release_min),
		    default_hide_private = VALUES(default_hide_private),
		    default_book_now_max_min = VALUES(default_book_now_max_min),
		    allow_service_requests = VALUES(allow_service_requests),
		    notify_organizer_on_release = VALUES(notify_organizer_on_release),
		    catering_notify_email = VALUES(catering_notify_email),
		    updated_at = VALUES(updated_at)`,
		s.Enabled, s.DefaultCheckinOpenMin, s.DefaultAutoReleaseMin, s.DefaultHidePrivate,
		s.DefaultBookNowMaxMin, s.AllowServiceRequests, s.NotifyOrganizerOnRelease,
		strings.TrimSpace(s.CateringNotifyEmail), now,
	); err != nil {
		return fmt.Errorf("directory: set room_kiosk_settings: %w", err)
	}
	return nil
}

func encodeStringSliceJSON(items []string) (string, error) {
	cleaned := cleanTrimmedStrings(items)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func decodeStringSliceJSON(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, err
	}
	if out == nil {
		return []string{}, nil
	}
	return out, nil
}

func cleanTrimmedStrings(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for i := range items {
		val := strings.TrimSpace(items[i])
		if val == "" || seen[val] {
			continue
		}
		seen[val] = true
		out = append(out, val)
	}
	return out
}

const roomKioskConfigSelect = `
SELECT room_email, slug, kiosk_token, kiosk_enabled, pin_hash, location_label, floor, building,
       built_in_amenities_json, linked_equipment_json, checkin_required, checkin_open_minutes,
       auto_release_minutes, hide_private_subjects, book_now_max_minutes,
       notify_organizer_on_release, catering_notify_email, updated_at
  FROM room_kiosk_configs`

func scanRoomKioskConfig(scan func(dest ...any) error) (RoomKioskConfig, error) {
	var cfg RoomKioskConfig
	var amenitiesJSON, equipJSON string
	if err := scan(
		&cfg.RoomEmail, &cfg.Slug, &cfg.KioskToken, &cfg.KioskEnabled, &cfg.PINHash,
		&cfg.LocationLabel, &cfg.Floor, &cfg.Building, &amenitiesJSON, &equipJSON,
		&cfg.CheckinRequired, &cfg.CheckinOpenMinutes, &cfg.AutoReleaseMinutes,
		&cfg.HidePrivateSubjects, &cfg.BookNowMaxMinutes, &cfg.NotifyOrganizerOnRelease,
		&cfg.CateringNotifyEmail, &cfg.UpdatedAt,
	); err != nil {
		return RoomKioskConfig{}, err
	}
	amenities, err := decodeStringSliceJSON(amenitiesJSON)
	if err != nil {
		return RoomKioskConfig{}, fmt.Errorf("directory: decode amenities for %s: %w", cfg.RoomEmail, err)
	}
	equip, err := decodeStringSliceJSON(equipJSON)
	if err != nil {
		return RoomKioskConfig{}, fmt.Errorf("directory: decode linked equipment for %s: %w", cfg.RoomEmail, err)
	}
	cfg.HasPIN = cfg.PINHash != ""
	cfg.BuiltInAmenities = amenities
	cfg.LinkedEquipment = equip
	return cfg, nil
}

// GetRoomKioskConfig returns the kiosk configuration for one room address.
func (d *SQLDirectory) GetRoomKioskConfig(roomEmail string) (RoomKioskConfig, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(roomEmail))
	if addr == "" {
		return RoomKioskConfig{}, false, nil
	}
	row := d.db.QueryRow(roomKioskConfigSelect+` WHERE room_email = ?`, addr)
	cfg, err := scanRoomKioskConfig(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return RoomKioskConfig{}, false, nil
	}
	if err != nil {
		return RoomKioskConfig{}, false, fmt.Errorf("directory: get room_kiosk_config: %w", err)
	}
	return cfg, true, nil
}

// GetRoomKioskConfigBySlug resolves a kiosk configuration by its URL slug.
func (d *SQLDirectory) GetRoomKioskConfigBySlug(slug string) (RoomKioskConfig, bool, error) {
	s := strings.ToLower(strings.TrimSpace(slug))
	if s == "" {
		return RoomKioskConfig{}, false, nil
	}
	row := d.db.QueryRow(roomKioskConfigSelect+` WHERE slug = ?`, s)
	cfg, err := scanRoomKioskConfig(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return RoomKioskConfig{}, false, nil
	}
	if err != nil {
		return RoomKioskConfig{}, false, fmt.Errorf("directory: get room_kiosk_config by slug: %w", err)
	}
	return cfg, true, nil
}

// ListRoomKioskConfigs returns all configured room kiosk rows ordered by email.
func (d *SQLDirectory) ListRoomKioskConfigs() (out []RoomKioskConfig, err error) {
	rows, err := d.db.Query(roomKioskConfigSelect + ` ORDER BY room_email`)
	if err != nil {
		return nil, fmt.Errorf("directory: list room_kiosk_configs: %w", err)
	}
	defer closeRows(rows, &err)
	out = []RoomKioskConfig{}
	for rows.Next() {
		cfg, scanErr := scanRoomKioskConfig(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, cfg)
	}
	return out, rows.Err()
}

// UpsertRoomKioskConfig validates and inserts or updates a room's kiosk configuration.
// Existing kiosk_token values are preserved unless empty.
func (d *SQLDirectory) UpsertRoomKioskConfig(cfg RoomKioskConfig) (RoomKioskConfig, error) {
	cfg.RoomEmail = strings.ToLower(strings.TrimSpace(cfg.RoomEmail))
	cfg.Slug = strings.ToLower(strings.TrimSpace(cfg.Slug))
	if cfg.Slug == "" {
		cfg.Slug = DefaultRoomSlug(cfg.RoomEmail)
	}
	if err := ValidateRoomKioskConfig(cfg); err != nil {
		return RoomKioskConfig{}, err
	}
	tok, err := resolveKioskTokenForUpsert(d, cfg.RoomEmail, cfg.KioskToken)
	if err != nil {
		return RoomKioskConfig{}, err
	}
	amenitiesJSON, err := encodeStringSliceJSON(cfg.BuiltInAmenities)
	if err != nil {
		return RoomKioskConfig{}, err
	}
	equipJSON, err := encodeStringSliceJSON(cleanLowerStrings(cfg.LinkedEquipment))
	if err != nil {
		return RoomKioskConfig{}, err
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`INSERT INTO room_kiosk_configs
		    (room_email, slug, kiosk_token, kiosk_enabled, pin_hash, location_label, floor, building,
		     built_in_amenities_json, linked_equipment_json, checkin_required, checkin_open_minutes,
		     auto_release_minutes, hide_private_subjects, book_now_max_minutes,
		     notify_organizer_on_release, catering_notify_email, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    slug = VALUES(slug),
		    kiosk_enabled = VALUES(kiosk_enabled),
		    pin_hash = VALUES(pin_hash),
		    location_label = VALUES(location_label),
		    floor = VALUES(floor),
		    building = VALUES(building),
		    built_in_amenities_json = VALUES(built_in_amenities_json),
		    linked_equipment_json = VALUES(linked_equipment_json),
		    checkin_required = VALUES(checkin_required),
		    checkin_open_minutes = VALUES(checkin_open_minutes),
		    auto_release_minutes = VALUES(auto_release_minutes),
		    hide_private_subjects = VALUES(hide_private_subjects),
		    book_now_max_minutes = VALUES(book_now_max_minutes),
		    notify_organizer_on_release = VALUES(notify_organizer_on_release),
		    catering_notify_email = VALUES(catering_notify_email),
		    updated_at = VALUES(updated_at)`,
		cfg.RoomEmail, cfg.Slug, tok, cfg.KioskEnabled, cfg.PINHash,
		strings.TrimSpace(cfg.LocationLabel), strings.TrimSpace(cfg.Floor), strings.TrimSpace(cfg.Building),
		amenitiesJSON, equipJSON, cfg.CheckinRequired, cfg.CheckinOpenMinutes,
		cfg.AutoReleaseMinutes, cfg.HidePrivateSubjects, cfg.BookNowMaxMinutes,
		cfg.NotifyOrganizerOnRelease, strings.TrimSpace(cfg.CateringNotifyEmail), now,
	); err != nil {
		return RoomKioskConfig{}, fmt.Errorf("directory: upsert room_kiosk_config: %w", err)
	}
	saved, found, err := d.GetRoomKioskConfig(cfg.RoomEmail)
	if err != nil {
		return RoomKioskConfig{}, err
	}
	if !found {
		return RoomKioskConfig{}, errors.New("directory: saved room kiosk config not found")
	}
	return saved, nil
}

func resolveKioskTokenForUpsert(d *SQLDirectory, roomEmail, provided string) (string, error) {
	if trimmed := strings.TrimSpace(provided); trimmed != "" {
		return trimmed, nil
	}
	existing, found, err := d.GetRoomKioskConfig(roomEmail)
	if err != nil {
		return "", err
	}
	if found && existing.KioskToken != "" {
		return existing.KioskToken, nil
	}
	return GenerateRoomKioskToken()
}

func cleanLowerStrings(items []string) []string {
	out := make([]string, 0, len(items))
	for i := range items {
		out = append(out, strings.ToLower(strings.TrimSpace(items[i])))
	}
	return cleanTrimmedStrings(out)
}

// RotateRoomKioskToken generates and stores a new kiosk pairing token for roomEmail.
func (d *SQLDirectory) RotateRoomKioskToken(roomEmail string) (string, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(roomEmail))
	tok, err := GenerateRoomKioskToken()
	if err != nil {
		return "", false, err
	}
	res, err := d.db.Exec(
		`UPDATE room_kiosk_configs SET kiosk_token = ?, updated_at = ? WHERE room_email = ?`,
		tok, time.Now().Unix(), addr,
	)
	if err != nil {
		return "", false, fmt.Errorf("directory: rotate kiosk token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", false, err
	}
	if n == 0 {
		return "", false, nil
	}
	return tok, true, nil
}

// UpsertRoomMeetingCheckin records or updates check-in / early-end / booked-now status.
func (d *SQLDirectory) UpsertRoomMeetingCheckin(rec RoomMeetingCheckin) (RoomMeetingCheckin, error) {
	rec = normalizeCheckinRecord(rec, time.Now().Unix())
	if rec.RoomEmail == "" || rec.ICalUID == "" || rec.OccurrenceStart <= 0 {
		return RoomMeetingCheckin{}, errors.New("directory: room_email, ical_uid, and occurrence_start are required")
	}
	if _, err := d.db.Exec(
		`INSERT INTO room_meeting_checkins
		    (room_email, ical_uid, occurrence_start, occurrence_end, organizer_email, subject,
		     status, actor, checked_in_at, released_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		    occurrence_end = VALUES(occurrence_end),
		    organizer_email = IF(VALUES(organizer_email) <> '', VALUES(organizer_email), organizer_email),
		    subject = IF(VALUES(subject) <> '', VALUES(subject), subject),
		    status = VALUES(status),
		    actor = VALUES(actor),
		    checked_in_at = IF(VALUES(checked_in_at) > 0, VALUES(checked_in_at), checked_in_at),
		    released_at = IF(VALUES(released_at) > 0, VALUES(released_at), released_at),
		    updated_at = VALUES(updated_at)`,
		rec.RoomEmail, rec.ICalUID, rec.OccurrenceStart, rec.OccurrenceEnd,
		strings.ToLower(strings.TrimSpace(rec.OrganizerEmail)), truncateRunes(strings.TrimSpace(rec.Subject), 255),
		rec.Status, truncateRunes(strings.TrimSpace(rec.Actor), 255), rec.CheckedInAt, rec.ReleasedAt, rec.UpdatedAt,
	); err != nil {
		return RoomMeetingCheckin{}, fmt.Errorf("directory: upsert room_meeting_checkin: %w", err)
	}
	out, found, err := d.GetRoomMeetingCheckin(rec.RoomEmail, rec.ICalUID, rec.OccurrenceStart)
	if err != nil {
		return RoomMeetingCheckin{}, err
	}
	if !found {
		return RoomMeetingCheckin{}, errors.New("directory: saved check-in record not found")
	}
	return out, nil
}

func normalizeCheckinRecord(rec RoomMeetingCheckin, now int64) RoomMeetingCheckin {
	rec.RoomEmail = strings.ToLower(strings.TrimSpace(rec.RoomEmail))
	rec.ICalUID = strings.TrimSpace(rec.ICalUID)
	rec.UpdatedAt = now
	if rec.Status == "" {
		rec.Status = RoomCheckinStatusCheckedIn
	}
	if rec.CheckedInAt == 0 && (rec.Status == RoomCheckinStatusCheckedIn || rec.Status == RoomCheckinStatusBookedNow) {
		rec.CheckedInAt = now
	}
	if rec.ReleasedAt == 0 && (rec.Status == RoomCheckinStatusReleased || rec.Status == RoomCheckinStatusEnded) {
		rec.ReleasedAt = now
	}
	return rec
}

// TryClaimRoomAutoRelease atomically inserts a released record for an unchecked-in occurrence.
// It returns claimed=true only for the single worker that wins the unique-key insert.
func (d *SQLDirectory) TryClaimRoomAutoRelease(rec RoomMeetingCheckin) (bool, error) {
	rec.RoomEmail = strings.ToLower(strings.TrimSpace(rec.RoomEmail))
	rec.ICalUID = strings.TrimSpace(rec.ICalUID)
	if rec.RoomEmail == "" || rec.ICalUID == "" || rec.OccurrenceStart <= 0 {
		return false, errors.New("directory: room_email, ical_uid, and occurrence_start are required")
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT IGNORE INTO room_meeting_checkins
		    (room_email, ical_uid, occurrence_start, occurrence_end, organizer_email, subject,
		     status, actor, checked_in_at, released_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		rec.RoomEmail, rec.ICalUID, rec.OccurrenceStart, rec.OccurrenceEnd,
		strings.ToLower(strings.TrimSpace(rec.OrganizerEmail)), truncateRunes(strings.TrimSpace(rec.Subject), 255),
		RoomCheckinStatusReleased, "auto-release", now, now,
	)
	if err != nil {
		return false, fmt.Errorf("directory: claim auto-release: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// GetRoomMeetingCheckin loads one check-in row by unique occurrence key.
func (d *SQLDirectory) GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (RoomMeetingCheckin, bool, error) {
	var rec RoomMeetingCheckin
	err := d.db.QueryRow(
		`SELECT id, room_email, ical_uid, occurrence_start, occurrence_end, organizer_email,
		        subject, status, actor, checked_in_at, released_at, updated_at
		   FROM room_meeting_checkins
		  WHERE room_email = ? AND ical_uid = ? AND occurrence_start = ?`,
		strings.ToLower(strings.TrimSpace(roomEmail)), strings.TrimSpace(icalUID), occStart,
	).Scan(
		&rec.ID, &rec.RoomEmail, &rec.ICalUID, &rec.OccurrenceStart, &rec.OccurrenceEnd,
		&rec.OrganizerEmail, &rec.Subject, &rec.Status, &rec.Actor,
		&rec.CheckedInAt, &rec.ReleasedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return RoomMeetingCheckin{}, false, nil
	}
	if err != nil {
		return RoomMeetingCheckin{}, false, fmt.Errorf("directory: get room_meeting_checkin: %w", err)
	}
	return rec, true, nil
}

// ListRoomMeetingCheckins returns recent check-in/release records, optionally filtered by room.
func (d *SQLDirectory) ListRoomMeetingCheckins(roomEmail string, limit int) (out []RoomMeetingCheckin, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	addr := strings.ToLower(strings.TrimSpace(roomEmail))
	query := `SELECT id, room_email, ical_uid, occurrence_start, occurrence_end, organizer_email,
	                 subject, status, actor, checked_in_at, released_at, updated_at
	            FROM room_meeting_checkins`
	args := []any{}
	if addr != "" {
		query += ` WHERE room_email = ?`
		args = append(args, addr)
	}
	query += ` ORDER BY occurrence_start DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("directory: list room_meeting_checkins: %w", err)
	}
	defer closeRows(rows, &err)
	out = []RoomMeetingCheckin{}
	for rows.Next() {
		var rec RoomMeetingCheckin
		if scanErr := rows.Scan(
			&rec.ID, &rec.RoomEmail, &rec.ICalUID, &rec.OccurrenceStart, &rec.OccurrenceEnd,
			&rec.OrganizerEmail, &rec.Subject, &rec.Status, &rec.Actor,
			&rec.CheckedInAt, &rec.ReleasedAt, &rec.UpdatedAt,
		); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListCateringCatalogItems returns catering catalog entries visible to domainID (plus global domain_id=0).
func (d *SQLDirectory) ListCateringCatalogItems(domainID int64, activeOnly bool) (out []CateringCatalogItem, err error) {
	query := `SELECT id, domain_id, name, category, unit, description, default_notify_email,
	                 active, sort_order, created_at, updated_at
	            FROM catering_catalog_items WHERE 1=1`
	args := []any{}
	if domainID > 0 {
		query += ` AND (domain_id = 0 OR domain_id = ?)`
		args = append(args, domainID)
	}
	if activeOnly {
		query += ` AND active = 1`
	}
	query += ` ORDER BY sort_order ASC, name ASC, id ASC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("directory: list catering_catalog_items: %w", err)
	}
	defer closeRows(rows, &err)
	out = []CateringCatalogItem{}
	for rows.Next() {
		var item CateringCatalogItem
		if scanErr := rows.Scan(
			&item.ID, &item.DomainID, &item.Name, &item.Category, &item.Unit, &item.Description,
			&item.DefaultNotifyEmail, &item.Active, &item.SortOrder, &item.CreatedAt, &item.UpdatedAt,
		); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// GetCateringCatalogItem loads one catering catalog item by id.
func (d *SQLDirectory) GetCateringCatalogItem(id int64) (CateringCatalogItem, bool, error) {
	var item CateringCatalogItem
	err := d.db.QueryRow(
		`SELECT id, domain_id, name, category, unit, description, default_notify_email,
		        active, sort_order, created_at, updated_at
		   FROM catering_catalog_items WHERE id = ?`, id,
	).Scan(
		&item.ID, &item.DomainID, &item.Name, &item.Category, &item.Unit, &item.Description,
		&item.DefaultNotifyEmail, &item.Active, &item.SortOrder, &item.CreatedAt, &item.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return CateringCatalogItem{}, false, nil
	}
	if err != nil {
		return CateringCatalogItem{}, false, fmt.Errorf("directory: get catering_catalog_item: %w", err)
	}
	return item, true, nil
}

// CreateCateringCatalogItem validates and inserts a new catering catalog item.
func (d *SQLDirectory) CreateCateringCatalogItem(item CateringCatalogItem) (int64, error) {
	item.Name = strings.TrimSpace(item.Name)
	if item.Name == "" {
		return 0, errors.New("directory: catering item name is required")
	}
	if err := validateOptionalEmail("default_notify_email", item.DefaultNotifyEmail); err != nil {
		return 0, err
	}
	if strings.TrimSpace(item.Category) == "" {
		item.Category = "beverage"
	}
	if strings.TrimSpace(item.Unit) == "" {
		item.Unit = "unit"
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO catering_catalog_items
		    (domain_id, name, category, unit, description, default_notify_email, active, sort_order, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.DomainID, truncateRunes(item.Name, 128), truncateRunes(strings.TrimSpace(item.Category), 64),
		truncateRunes(strings.TrimSpace(item.Unit), 32), truncateRunes(strings.TrimSpace(item.Description), 512),
		strings.TrimSpace(item.DefaultNotifyEmail), item.Active, item.SortOrder, now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("directory: create catering_catalog_item: %w", err)
	}
	return res.LastInsertId()
}

// UpdateCateringCatalogItem updates one catering catalog item by id.
func (d *SQLDirectory) UpdateCateringCatalogItem(item CateringCatalogItem) (bool, error) {
	item.Name = strings.TrimSpace(item.Name)
	if item.ID <= 0 || item.Name == "" {
		return false, errors.New("directory: catering item id and name are required")
	}
	if err := validateOptionalEmail("default_notify_email", item.DefaultNotifyEmail); err != nil {
		return false, err
	}
	res, err := d.db.Exec(
		`UPDATE catering_catalog_items
		    SET domain_id = ?, name = ?, category = ?, unit = ?, description = ?,
		        default_notify_email = ?, active = ?, sort_order = ?, updated_at = ?
		  WHERE id = ?`,
		item.DomainID, truncateRunes(item.Name, 128), truncateRunes(strings.TrimSpace(item.Category), 64),
		truncateRunes(strings.TrimSpace(item.Unit), 32), truncateRunes(strings.TrimSpace(item.Description), 512),
		strings.TrimSpace(item.DefaultNotifyEmail), item.Active, item.SortOrder, time.Now().Unix(), item.ID,
	)
	if err != nil {
		return false, fmt.Errorf("directory: update catering_catalog_item: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteCateringCatalogItem removes one catering catalog item by id.
func (d *SQLDirectory) DeleteCateringCatalogItem(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM catering_catalog_items WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("directory: delete catering_catalog_item: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// CreateRoomServiceRequest validates and stores a catering or equipment request.
func (d *SQLDirectory) CreateRoomServiceRequest(req RoomServiceRequest) (int64, error) {
	req.RoomEmail = strings.ToLower(strings.TrimSpace(req.RoomEmail))
	if req.RoomEmail == "" {
		return 0, errors.New("directory: room_email is required")
	}
	if req.RequestType != RoomServiceTypeCatering && req.RequestType != RoomServiceTypeEquipment {
		return 0, fmt.Errorf("directory: invalid request_type %q", req.RequestType)
	}
	if req.Quantity <= 0 || req.Quantity > MaxRoomServiceQuantity {
		return 0, fmt.Errorf("directory: quantity must be 1..%d", MaxRoomServiceQuantity)
	}
	if err := validateOptionalEmail("notify_email", req.NotifyEmail); err != nil {
		return 0, err
	}
	if req.Status == "" {
		req.Status = RoomServiceStatusRequested
	}
	if !IsValidRoomServiceStatus(req.Status) {
		return 0, fmt.Errorf("directory: invalid service status %q", req.Status)
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO room_service_requests
		    (room_email, event_uid, ical_uid, occurrence_start, occurrence_end, requester_email,
		     request_type, catering_item_id, item_name, equipment_email, quantity, notes,
		     status, notify_email, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		req.RoomEmail, strings.TrimSpace(req.EventUID), strings.TrimSpace(req.ICalUID),
		req.OccurrenceStart, req.OccurrenceEnd, strings.ToLower(strings.TrimSpace(req.RequesterEmail)),
		req.RequestType, req.CateringItemID, truncateRunes(strings.TrimSpace(req.ItemName), 255),
		strings.ToLower(strings.TrimSpace(req.EquipmentEmail)), req.Quantity,
		truncateRunes(strings.TrimSpace(req.Notes), 512), req.Status,
		strings.TrimSpace(req.NotifyEmail), now, now,
	)
	if err != nil {
		return 0, fmt.Errorf("directory: create room_service_request: %w", err)
	}
	return res.LastInsertId()
}

// GetRoomServiceRequest loads one room service request by id.
func (d *SQLDirectory) GetRoomServiceRequest(id int64) (RoomServiceRequest, bool, error) {
	var r RoomServiceRequest
	err := d.db.QueryRow(
		`SELECT id, room_email, event_uid, ical_uid, occurrence_start, occurrence_end,
		        requester_email, request_type, catering_item_id, item_name, equipment_email,
		        quantity, notes, status, notify_email, created_at, updated_at
		   FROM room_service_requests WHERE id = ?`, id,
	).Scan(
		&r.ID, &r.RoomEmail, &r.EventUID, &r.ICalUID, &r.OccurrenceStart, &r.OccurrenceEnd,
		&r.RequesterEmail, &r.RequestType, &r.CateringItemID, &r.ItemName, &r.EquipmentEmail,
		&r.Quantity, &r.Notes, &r.Status, &r.NotifyEmail, &r.CreatedAt, &r.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return RoomServiceRequest{}, false, nil
	}
	if err != nil {
		return RoomServiceRequest{}, false, fmt.Errorf("directory: get room_service_request: %w", err)
	}
	return r, true, nil
}

// ListRoomServiceRequests lists room service requests filtered by optional room, requester, or status.
func (d *SQLDirectory) ListRoomServiceRequests(roomEmail, requesterEmail, status string, limit int) (out []RoomServiceRequest, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query, args := buildServiceRequestListQuery(roomEmail, requesterEmail, status, limit)
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("directory: list room_service_requests: %w", err)
	}
	defer closeRows(rows, &err)
	out = []RoomServiceRequest{}
	for rows.Next() {
		var r RoomServiceRequest
		if scanErr := rows.Scan(
			&r.ID, &r.RoomEmail, &r.EventUID, &r.ICalUID, &r.OccurrenceStart, &r.OccurrenceEnd,
			&r.RequesterEmail, &r.RequestType, &r.CateringItemID, &r.ItemName, &r.EquipmentEmail,
			&r.Quantity, &r.Notes, &r.Status, &r.NotifyEmail, &r.CreatedAt, &r.UpdatedAt,
		); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func buildServiceRequestListQuery(roomEmail, requesterEmail, status string, limit int) (string, []any) {
	query := `SELECT id, room_email, event_uid, ical_uid, occurrence_start, occurrence_end,
	                 requester_email, request_type, catering_item_id, item_name, equipment_email,
	                 quantity, notes, status, notify_email, created_at, updated_at
	            FROM room_service_requests WHERE 1=1`
	args := []any{}
	if rm := strings.ToLower(strings.TrimSpace(roomEmail)); rm != "" {
		query += ` AND room_email = ?`
		args = append(args, rm)
	}
	if req := strings.ToLower(strings.TrimSpace(requesterEmail)); req != "" {
		query += ` AND requester_email = ?`
		args = append(args, req)
	}
	if st := strings.TrimSpace(status); st != "" {
		query += ` AND status = ?`
		args = append(args, st)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	return query, args
}

// UpdateRoomServiceRequestStatus transitions one service request to a validated status.
func (d *SQLDirectory) UpdateRoomServiceRequestStatus(id int64, status string) (bool, error) {
	if !IsValidRoomServiceStatus(status) {
		return false, fmt.Errorf("directory: invalid service status %q", status)
	}
	res, err := d.db.Exec(
		`UPDATE room_service_requests SET status = ?, updated_at = ? WHERE id = ?`,
		status, time.Now().Unix(), id,
	)
	if err != nil {
		return false, fmt.Errorf("directory: update room_service_request status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// AutoCancelRoomServiceRequestsForOccurrence cancels active requests bound to a released occurrence
// and returns the cancelled rows so callers can send notifications.
func (d *SQLDirectory) AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) (cancelled []RoomServiceRequest, err error) {
	addr := strings.ToLower(strings.TrimSpace(roomEmail))
	uid := strings.TrimSpace(icalUID)
	if addr == "" || uid == "" {
		return nil, nil
	}
	rows, err := d.db.Query(
		`SELECT id, room_email, event_uid, ical_uid, occurrence_start, occurrence_end,
		        requester_email, request_type, catering_item_id, item_name, equipment_email,
		        quantity, notes, status, notify_email, created_at, updated_at
		   FROM room_service_requests
		  WHERE room_email = ? AND ical_uid = ? AND occurrence_start = ?
		    AND status IN (?, ?)`,
		addr, uid, occStart, RoomServiceStatusRequested, RoomServiceStatusConfirmed,
	)
	if err != nil {
		return nil, fmt.Errorf("directory: query active room_service_requests: %w", err)
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r RoomServiceRequest
		if scanErr := rows.Scan(
			&r.ID, &r.RoomEmail, &r.EventUID, &r.ICalUID, &r.OccurrenceStart, &r.OccurrenceEnd,
			&r.RequesterEmail, &r.RequestType, &r.CateringItemID, &r.ItemName, &r.EquipmentEmail,
			&r.Quantity, &r.Notes, &r.Status, &r.NotifyEmail, &r.CreatedAt, &r.UpdatedAt,
		); scanErr != nil {
			return nil, scanErr
		}
		cancelled = append(cancelled, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(cancelled) == 0 {
		return nil, nil
	}
	now := time.Now().Unix()
	if _, err := d.db.Exec(
		`UPDATE room_service_requests SET status = ?, updated_at = ?
		  WHERE room_email = ? AND ical_uid = ? AND occurrence_start = ?
		    AND status IN (?, ?)`,
		RoomServiceStatusAutoCancelled, now, addr, uid, occStart,
		RoomServiceStatusRequested, RoomServiceStatusConfirmed,
	); err != nil {
		return nil, fmt.Errorf("directory: auto-cancel room_service_requests: %w", err)
	}
	for i := range cancelled {
		cancelled[i].Status = RoomServiceStatusAutoCancelled
		cancelled[i].UpdatedAt = now
	}
	return cancelled, nil
}
