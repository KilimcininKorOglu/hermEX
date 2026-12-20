package objectstore

import (
	"database/sql"
	"errors"
)

// CalTimezonePropKey is the dav_dead_props key storing RFC 4791 section 5.2.2
// CALDAV:calendar-timezone VCALENDAR data on a calendar collection folder.
const CalTimezonePropKey = "urn:ietf:params:xml:ns:caldav calendar-timezone"

// CalTimezoneIDPropKey is the dav_dead_props key storing RFC 7809 section 5.2
// CALDAV:calendar-timezone-id canonical IANA TZID on a calendar collection folder.
const CalTimezoneIDPropKey = "urn:ietf:params:xml:ns:caldav calendar-timezone-id"

func (s *Store) getCalendarDeadString(folderID int64, key string) (string, bool, error) {
	if s == nil || s.objdb == nil {
		return "", false, nil
	}
	var raw string
	err := s.objdb.QueryRow(
		`SELECT raw FROM dav_dead_props WHERE folder_id = ? AND name = ?`,
		folderID, key,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return raw, raw != "", nil
}

// GetCalendarTimezone reads the stored RFC 4791 CALDAV:calendar-timezone bytes for folderID.
func (s *Store) GetCalendarTimezone(folderID int64) (string, bool, error) {
	return s.getCalendarDeadString(folderID, CalTimezonePropKey)
}

// SetCalendarTimezone persists RFC 4791 CALDAV:calendar-timezone data for folderID.
func (s *Store) SetCalendarTimezone(folderID int64, raw string) error {
	return s.SetDeadProp(folderID, CalTimezonePropKey, raw)
}

// RemoveCalendarTimezone deletes RFC 4791 CALDAV:calendar-timezone data for folderID.
func (s *Store) RemoveCalendarTimezone(folderID int64) error {
	return s.RemoveDeadProp(folderID, CalTimezonePropKey)
}

// GetCalendarTimezoneID reads the stored RFC 7809 CALDAV:calendar-timezone-id for folderID.
func (s *Store) GetCalendarTimezoneID(folderID int64) (string, bool, error) {
	return s.getCalendarDeadString(folderID, CalTimezoneIDPropKey)
}

// SetCalendarTimezoneID persists RFC 7809 CALDAV:calendar-timezone-id for folderID.
func (s *Store) SetCalendarTimezoneID(folderID int64, tzid string) error {
	return s.SetDeadProp(folderID, CalTimezoneIDPropKey, tzid)
}

// RemoveCalendarTimezoneID deletes RFC 7809 CALDAV:calendar-timezone-id for folderID.
func (s *Store) RemoveCalendarTimezoneID(folderID int64) error {
	return s.RemoveDeadProp(folderID, CalTimezoneIDPropKey)
}
