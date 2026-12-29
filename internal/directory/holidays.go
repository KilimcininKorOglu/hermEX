package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"hermex/internal/holidays"
)

// ErrHolidayPackBuiltin signals an attempt to delete a built-in country pack.
var ErrHolidayPackBuiltin = errors.New("directory: built-in holiday packs cannot be deleted; disable instead")

// HolidayPackUpdate carries mutable metadata fields for an existing holiday pack.
type HolidayPackUpdate struct {
	Name         string `json:"name"`
	NativeName   string `json:"native_name"`
	Timezone     string `json:"timezone"`
	DefaultColor string `json:"default_color"`
	Enabled      *bool  `json:"enabled,omitempty"`
}

// DomainHolidayPack represents one default country holiday pack bound to a domain.
type DomainHolidayPack struct {
	DomainID  int64  `json:"domain_id"`
	PackCode  string `json:"pack_code"`
	Color     string `json:"color,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

// UserHolidayPack describes one enabled holiday pack resolved for a specific user
// by combining domain defaults with any per-user override.
type UserHolidayPack struct {
	holidays.Pack
	Subscribed bool   `json:"subscribed"`
	IsDefault  bool   `json:"is_default"`
	HasUserSet bool   `json:"has_user_override"`
	Color      string `json:"color"`
}

func (d *SQLDirectory) seedBuiltinHolidayPacks() {
	existing, err := d.existingHolidayPackCodes()
	if err != nil {
		log.Printf("directory: list holiday packs for seeding: %v", err)
		return
	}
	packs := holidays.BuiltinPacks()
	now := time.Now().Unix()
	for i := range packs {
		p := packs[i]
		if existing[p.Code] {
			continue
		}
		evs, ok := holidays.BuiltinEvents(p.Code, holidays.BuiltinStartYear, holidays.BuiltinEndYear)
		if !ok {
			continue
		}
		if err := d.insertSeededHolidayPack(p, evs, now); err != nil {
			log.Printf("directory: seed holiday pack %s: %v", p.Code, err)
		}
	}
}

func (d *SQLDirectory) existingHolidayPackCodes() (map[string]bool, error) {
	rows, err := d.db.Query(`SELECT code FROM holiday_packs`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close holiday pack codes: %v", cerr)
		}
	}()
	out := map[string]bool{}
	for rows.Next() {
		var code string
		if err := rows.Scan(&code); err != nil {
			return nil, err
		}
		out[strings.ToUpper(strings.TrimSpace(code))] = true
	}
	return out, rows.Err()
}

func (d *SQLDirectory) insertSeededHolidayPack(p holidays.Pack, evs []holidays.Event, now int64) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	res, err := tx.Exec(
		`INSERT IGNORE INTO holiday_packs (code, name, native_name, timezone, default_color, source, enabled, version, event_count, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?)`,
		p.Code, p.Name, p.NativeName, p.Timezone, p.DefaultColor, holidays.SourceBuiltin, len(evs), now,
	)
	if err != nil {
		return rollbackWith(tx, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return rollbackWith(tx, err)
	}
	if affected == 0 {
		return tx.Commit()
	}
	if err := insertHolidayEventsTx(tx, p.Code, evs); err != nil {
		return rollbackWith(tx, err)
	}
	return tx.Commit()
}

func insertHolidayEventsTx(tx *sql.Tx, code string, evs []holidays.Event) error {
	stmt, err := tx.Prepare(
		`INSERT INTO holiday_pack_events (pack_code, uid, summary, description, start_date, end_date, holiday_type)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
	)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := stmt.Close(); cerr != nil {
			log.Printf("directory: close holiday insert stmt: %v", cerr)
		}
	}()
	for i := range evs {
		ev := evs[i]
		if _, err := stmt.Exec(code, ev.UID, ev.Summary, ev.Description, ev.StartDate, ev.EndDate, holidays.NormalizeHolidayType(ev.HolidayType)); err != nil {
			return err
		}
	}
	return nil
}

func rollbackWith(tx *sql.Tx, orig error) error {
	if rErr := tx.Rollback(); rErr != nil {
		log.Printf("directory: rollback holiday tx: %v", rErr)
	}
	return orig
}

// ListHolidayPacks lists holiday packs, optionally restricted to enabled ones.
func (d *SQLDirectory) ListHolidayPacks(enabledOnly bool) ([]holidays.Pack, error) {
	query := `SELECT code, name, native_name, timezone, default_color, source, enabled, version, event_count, updated_at
	            FROM holiday_packs`
	if enabledOnly {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY code ASC`
	rows, err := d.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close holiday pack rows: %v", cerr)
		}
	}()
	out := make([]holidays.Pack, 0)
	for rows.Next() {
		p, err := scanHolidayPack(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetHolidayPack fetches one holiday pack by normalized code.
func (d *SQLDirectory) GetHolidayPack(code string) (holidays.Pack, bool, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return holidays.Pack{}, false, err
	}
	row := d.db.QueryRow(
		`SELECT code, name, native_name, timezone, default_color, source, enabled, version, event_count, updated_at
		   FROM holiday_packs WHERE code = ?`,
		norm,
	)
	p, err := scanHolidayPack(row)
	if errors.Is(err, sql.ErrNoRows) {
		return holidays.Pack{}, false, nil
	}
	if err != nil {
		return holidays.Pack{}, false, err
	}
	return p, true, nil
}

func scanHolidayPack(row rowScanner) (holidays.Pack, error) {
	var p holidays.Pack
	var enabled bool
	if err := row.Scan(
		&p.Code, &p.Name, &p.NativeName, &p.Timezone, &p.DefaultColor,
		&p.Source, &enabled, &p.Version, &p.EventCount, &p.UpdatedAt,
	); err != nil {
		return holidays.Pack{}, err
	}
	p.Enabled = enabled
	return p, nil
}

// UpdateHolidayPack updates mutable fields on an existing pack and bumps version.
func (d *SQLDirectory) UpdateHolidayPack(code string, upd HolidayPackUpdate) (holidays.Pack, bool, error) {
	cur, found, err := d.GetHolidayPack(code)
	if err != nil || !found {
		return holidays.Pack{}, found, err
	}
	next := mergeHolidayPackUpdate(cur, upd)
	if next.Name == "" || len(next.Name) > 255 {
		return holidays.Pack{}, false, fmt.Errorf("directory: invalid holiday pack name")
	}
	if _, err := d.db.Exec(
		`UPDATE holiday_packs
		    SET name = ?, native_name = ?, timezone = ?, default_color = ?,
		        enabled = ?, version = version + 1, updated_at = ?
		  WHERE code = ?`,
		next.Name, next.NativeName, next.Timezone, next.DefaultColor,
		next.Enabled, time.Now().Unix(), cur.Code,
	); err != nil {
		return holidays.Pack{}, false, err
	}
	return d.GetHolidayPack(cur.Code)
}

func mergeHolidayPackUpdate(cur holidays.Pack, upd HolidayPackUpdate) holidays.Pack {
	next := cur
	if s := strings.TrimSpace(upd.Name); s != "" {
		next.Name = s
	}
	if upd.NativeName != "" {
		next.NativeName = strings.TrimSpace(upd.NativeName)
	}
	if s := strings.TrimSpace(upd.Timezone); s != "" {
		next.Timezone = s
	}
	if s := strings.TrimSpace(upd.DefaultColor); s != "" {
		next.DefaultColor = holidays.NormalizeHexColor(s, cur.DefaultColor)
	}
	if upd.Enabled != nil {
		next.Enabled = *upd.Enabled
	}
	return next
}

// ImportHolidayPack creates or replaces a holiday pack's events from validated entries.
// Existing packs keep their enabled flag and increment version for CalDAV sync-token updates.
func (d *SQLDirectory) ImportHolidayPack(meta holidays.Pack, evs []holidays.Event) (holidays.Pack, error) {
	norm, err := holidays.NormalizeCode(meta.Code)
	if err != nil {
		return holidays.Pack{}, err
	}
	name := strings.TrimSpace(meta.Name)
	if name == "" || len(name) > 255 {
		return holidays.Pack{}, fmt.Errorf("directory: invalid holiday pack name")
	}
	if len(evs) == 0 {
		return holidays.Pack{}, holidays.ErrEmptyICS
	}
	tz := strings.TrimSpace(meta.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	color := holidays.NormalizeHexColor(meta.DefaultColor, "#10b981")
	if err := d.replaceHolidayPackTx(norm, name, strings.TrimSpace(meta.NativeName), tz, color, evs); err != nil {
		return holidays.Pack{}, err
	}
	saved, found, err := d.GetHolidayPack(norm)
	if err != nil || !found {
		return holidays.Pack{}, err
	}
	return saved, nil
}

func (d *SQLDirectory) replaceHolidayPackTx(code, name, nativeName, tz, color string, evs []holidays.Event) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if _, err := tx.Exec(
		`INSERT INTO holiday_packs (code, name, native_name, timezone, default_color, source, enabled, version, event_count, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   name = VALUES(name),
		   native_name = VALUES(native_name),
		   timezone = VALUES(timezone),
		   default_color = VALUES(default_color),
		   version = version + 1,
		   event_count = VALUES(event_count),
		   updated_at = VALUES(updated_at)`,
		code, name, nativeName, tz, color, holidays.SourceCustom, len(evs), now,
	); err != nil {
		return rollbackWith(tx, err)
	}
	if _, err := tx.Exec(`DELETE FROM holiday_pack_events WHERE pack_code = ?`, code); err != nil {
		return rollbackWith(tx, err)
	}
	if err := insertHolidayEventsTx(tx, code, evs); err != nil {
		return rollbackWith(tx, err)
	}
	return tx.Commit()
}

// DeleteHolidayPack removes a custom holiday pack; built-in packs must be disabled instead.
func (d *SQLDirectory) DeleteHolidayPack(code string) (bool, error) {
	p, found, err := d.GetHolidayPack(code)
	if err != nil || !found {
		return false, err
	}
	if p.Source == holidays.SourceBuiltin {
		return false, ErrHolidayPackBuiltin
	}
	res, err := d.db.Exec(`DELETE FROM holiday_packs WHERE code = ? AND source = ?`, p.Code, holidays.SourceCustom)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListHolidayPackEvents returns ordered events for one pack, optionally intersecting [startDate, endDate).
func (d *SQLDirectory) ListHolidayPackEvents(code, startDate, endDate string) ([]holidays.Event, error) {
	norm, err := holidays.NormalizeCode(code)
	if err != nil {
		return nil, err
	}
	query := `SELECT id, pack_code, uid, summary, description, start_date, end_date, holiday_type
	            FROM holiday_pack_events WHERE pack_code = ?`
	args := []any{norm}
	if startDate != "" && endDate != "" {
		query += ` AND end_date > ? AND start_date < ?`
		args = append(args, startDate, endDate)
	}
	query += ` ORDER BY start_date ASC, uid ASC`
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close holiday events: %v", cerr)
		}
	}()
	out := make([]holidays.Event, 0)
	for rows.Next() {
		var ev holidays.Event
		if err := rows.Scan(&ev.ID, &ev.PackCode, &ev.UID, &ev.Summary, &ev.Description, &ev.StartDate, &ev.EndDate, &ev.HolidayType); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ListDomainHolidayPacks returns the default holiday packs configured for domainID.
func (d *SQLDirectory) ListDomainHolidayPacks(domainID int64) ([]DomainHolidayPack, error) {
	rows, err := d.db.Query(
		`SELECT domain_id, pack_code, color, updated_at
		   FROM domain_holiday_packs WHERE domain_id = ? ORDER BY pack_code ASC`,
		domainID,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close domain holiday rows: %v", cerr)
		}
	}()
	out := make([]DomainHolidayPack, 0)
	for rows.Next() {
		var item DomainHolidayPack
		if err := rows.Scan(&item.DomainID, &item.PackCode, &item.Color, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// SetDomainHolidayPacks replaces all default holiday pack bindings for domainID.
func (d *SQLDirectory) SetDomainHolidayPacks(domainID int64, items []DomainHolidayPack) error {
	clean, err := d.validateDomainHolidayItems(items)
	if err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM domain_holiday_packs WHERE domain_id = ?`, domainID); err != nil {
		return rollbackWith(tx, err)
	}
	now := time.Now().Unix()
	for i := range clean {
		if _, err := tx.Exec(
			`INSERT INTO domain_holiday_packs (domain_id, pack_code, color, updated_at) VALUES (?, ?, ?, ?)`,
			domainID, clean[i].PackCode, clean[i].Color, now,
		); err != nil {
			return rollbackWith(tx, err)
		}
	}
	return tx.Commit()
}

func (d *SQLDirectory) validateDomainHolidayItems(items []DomainHolidayPack) ([]DomainHolidayPack, error) {
	seen := make(map[string]bool, len(items))
	out := make([]DomainHolidayPack, 0, len(items))
	for i := range items {
		norm, err := holidays.NormalizeCode(items[i].PackCode)
		if err != nil {
			return nil, err
		}
		if seen[norm] {
			continue
		}
		if _, found, err := d.GetHolidayPack(norm); err != nil {
			return nil, err
		} else if !found {
			return nil, fmt.Errorf("directory: unknown holiday pack %q", norm)
		}
		seen[norm] = true
		color := ""
		if strings.TrimSpace(items[i].Color) != "" {
			color = holidays.NormalizeHexColor(items[i].Color, "")
		}
		out = append(out, DomainHolidayPack{PackCode: norm, Color: color})
	}
	return out, nil
}

// SetUserHolidaySubscription records a user's explicit enable/disable and optional color override.
func (d *SQLDirectory) SetUserHolidaySubscription(userEmail, code string, enabled bool, color string) error {
	uid, err := d.requireUserID(userEmail)
	if err != nil {
		return err
	}
	p, found, err := d.GetHolidayPack(code)
	if err != nil {
		return err
	}
	if !found || !p.Enabled {
		return fmt.Errorf("directory: holiday pack %q unavailable", code)
	}
	cleanColor := ""
	if strings.TrimSpace(color) != "" {
		cleanColor = holidays.NormalizeHexColor(color, "")
	}
	_, err = d.db.Exec(
		`INSERT INTO user_holiday_subscriptions (user_id, pack_code, enabled, color, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   color = VALUES(color),
		   updated_at = VALUES(updated_at)`,
		uid, p.Code, enabled, cleanColor, time.Now().Unix(),
	)
	return err
}

// EffectiveHolidayPacksForUser combines enabled packs, domain defaults, and user overrides.
func (d *SQLDirectory) EffectiveHolidayPacksForUser(userEmail string) ([]UserHolidayPack, error) {
	packs, err := d.ListHolidayPacks(true)
	if err != nil {
		return nil, err
	}
	uid, domID, found, err := d.lookupUserIDAndDomain(userEmail)
	if err != nil {
		return nil, err
	}
	domMap := map[string]string{}
	userMap := map[string]userHolidayPref{}
	if found {
		if domMap, err = d.domainHolidayColorMap(domID); err != nil {
			return nil, err
		}
		if userMap, err = d.userHolidayPrefMap(uid); err != nil {
			return nil, err
		}
	}
	return mergeEffectiveHolidayPacks(packs, domMap, userMap), nil
}

type userHolidayPref struct {
	enabled bool
	color   string
}

func (d *SQLDirectory) lookupUserIDAndDomain(email string) (userID, domainID int64, found bool, err error) {
	err = d.db.QueryRow(
		`SELECT id, domain_id FROM users WHERE LOWER(username) = ?`,
		strings.ToLower(strings.TrimSpace(email)),
	).Scan(&userID, &domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, err
	}
	return userID, domainID, true, nil
}

func (d *SQLDirectory) domainHolidayColorMap(domainID int64) (map[string]string, error) {
	items, err := d.ListDomainHolidayPacks(domainID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(items))
	for i := range items {
		out[items[i].PackCode] = items[i].Color
	}
	return out, nil
}

func (d *SQLDirectory) userHolidayPrefMap(userID int64) (map[string]userHolidayPref, error) {
	rows, err := d.db.Query(
		`SELECT pack_code, enabled, color FROM user_holiday_subscriptions WHERE user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.Printf("directory: close user holiday prefs: %v", cerr)
		}
	}()
	out := map[string]userHolidayPref{}
	for rows.Next() {
		var code, color string
		var enabled bool
		if err := rows.Scan(&code, &enabled, &color); err != nil {
			return nil, err
		}
		out[code] = userHolidayPref{enabled: enabled, color: color}
	}
	return out, rows.Err()
}

func mergeEffectiveHolidayPacks(packs []holidays.Pack, domMap map[string]string, userMap map[string]userHolidayPref) []UserHolidayPack {
	out := make([]UserHolidayPack, 0, len(packs))
	for i := range packs {
		p := packs[i]
		domColor, isDefault := domMap[p.Code]
		pref, hasUser := userMap[p.Code]
		subscribed := isDefault
		if hasUser {
			subscribed = pref.enabled
		}
		color := p.DefaultColor
		if domColor != "" {
			color = domColor
		}
		if pref.color != "" {
			color = pref.color
		}
		out = append(out, UserHolidayPack{
			Pack:       p,
			Subscribed: subscribed,
			IsDefault:  isDefault,
			HasUserSet: hasUser,
			Color:      color,
		})
	}
	return out
}
