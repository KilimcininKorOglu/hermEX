package objectstore

import (
	"database/sql"
	"errors"

	"hermex/internal/mapi"
)

// CalAvailabilityPropKey is the dav_dead_props key storing raw RFC 7953
// CALDAV:calendar-availability XML on the mailbox Calendar folder.
const CalAvailabilityPropKey = "urn:ietf:params:xml:ns:caldav calendar-availability"

// GetCalendarAvailability reads stored lossless CALDAV:calendar-availability bytes.
func (s *Store) GetCalendarAvailability() (string, bool, error) {
	if s == nil || s.objdb == nil {
		return "", false, nil
	}
	var raw string
	err := s.objdb.QueryRow(
		`SELECT raw FROM dav_dead_props WHERE folder_id = ? AND name = ?`,
		int64(mapi.PrivateFIDCalendar), CalAvailabilityPropKey,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return raw, raw != "", nil
}

// SetCalendarAvailability persists raw CALDAV:calendar-availability XML/iCalendar.
func (s *Store) SetCalendarAvailability(raw string) error {
	return s.SetDeadProp(int64(mapi.PrivateFIDCalendar), CalAvailabilityPropKey, raw)
}

// RemoveCalendarAvailability deletes stored CALDAV:calendar-availability data.
func (s *Store) RemoveCalendarAvailability() error {
	return s.RemoveDeadProp(int64(mapi.PrivateFIDCalendar), CalAvailabilityPropKey)
}
