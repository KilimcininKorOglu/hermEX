package objectstore

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// Follow-up flag status values (PR_FLAG_STATUS, MS-OXOFLAG).
const (
	FlagStatusNone     int32 = 0
	FlagStatusComplete int32 = 1
	FlagStatusFlagged  int32 = 2
)

// Follow-up flag colors (PR_FOLLOWUP_ICON), the six Outlook colored flags.
const (
	FlagColorClear  int32 = 0
	FlagColorPurple int32 = 1
	FlagColorOrange int32 = 2
	FlagColorGreen  int32 = 3
	FlagColorYellow int32 = 4
	FlagColorBlue   int32 = 5
	FlagColorRed    int32 = 6
)

// FollowupFlag is a message's follow-up flag (MS-OXOFLAG): the status, its
// color, the optional follow-up text, reminder fields, and the due / complete
// times. The zero value is "no flag" (Status FlagStatusNone, no color); the times
// are zero when unset.
type FollowupFlag struct {
	Status        int32
	Color         int32
	Request       string
	Subject       string
	Start         time.Time
	DueBy         time.Time
	Complete      time.Time
	DateCompleted time.Time
	ReminderSet   bool
	ReminderTime  time.Time
}

var nameFollowupSubject = mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "FollowupSubject"}

type resolvedFollowupTags struct {
	req, remDue, start, due, remSet, remTime, dateDone, subj         mapi.PropTag
	hasReq, hasRem, hasStart, hasDue, hasRemSet, hasRemTime, hasDone bool
	hasSubj                                                          bool
}

func (s *Store) resolveFollowupReadTags() (resolvedFollowupTags, []mapi.PropTag, error) {
	var r resolvedFollowupTags
	tags := []mapi.PropTag{mapi.PrFlagStatus, mapi.PrFollowupIcon, mapi.PrFlagCompleteTime}
	specs := []struct {
		name mapi.PropertyName
		typ  mapi.PropType
		tag  *mapi.PropTag
		has  *bool
	}{
		{mapi.NameFlagRequest, mapi.PtUnicode, &r.req, &r.hasReq},
		{mapi.NameReminderSignalTime, mapi.PtSysTime, &r.remDue, &r.hasRem},
		{mapi.NameTaskStartDate, mapi.PtSysTime, &r.start, &r.hasStart},
		{mapi.NameTaskDueDate, mapi.PtSysTime, &r.due, &r.hasDue},
		{mapi.NameReminderSet, mapi.PtBoolean, &r.remSet, &r.hasRemSet},
		{mapi.NameReminderTime, mapi.PtSysTime, &r.remTime, &r.hasRemTime},
		{mapi.NameTaskDateCompleted, mapi.PtSysTime, &r.dateDone, &r.hasDone},
		{nameFollowupSubject, mapi.PtUnicode, &r.subj, &r.hasSubj},
	}
	for i := range specs {
		sp := specs[i]
		t, ok, err := s.namedProptag(sp.name, sp.typ, false)
		if err != nil {
			return r, nil, err
		}
		if ok {
			*sp.tag, *sp.has = t, true
			tags = append(tags, t)
		}
	}
	return r, tags, nil
}

// GetFollowupFlag reads a message's follow-up flag. A message with no flag
// returns the zero FollowupFlag.
func (s *Store) GetFollowupFlag(messageID int64) (FollowupFlag, error) {
	var f FollowupFlag
	r, tags, err := s.resolveFollowupReadTags()
	if err != nil {
		return f, err
	}
	props, err := s.GetMessageProperties(messageID, tags...)
	if err != nil {
		return f, err
	}
	applyFollowupProps(&f, r, props)
	return f, nil
}

func applyFollowupProps(f *FollowupFlag, r resolvedFollowupTags, props mapi.PropertyValues) {
	f.Status = propOr[int32](props, mapi.PrFlagStatus, 0)
	f.Color = propOr[int32](props, mapi.PrFollowupIcon, 0)
	f.Complete = propTime(props, mapi.PrFlagCompleteTime)
	if r.hasReq {
		f.Request = propOr(props, r.req, "")
	}
	if r.hasSubj {
		f.Subject = propOr(props, r.subj, "")
	}
	if r.hasStart {
		f.Start = propTime(props, r.start)
	}
	f.DueBy = resolveFollowupDue(r, props)
	if r.hasRemSet {
		f.ReminderSet = propOr[bool](props, r.remSet, false)
	}
	if r.hasRemTime {
		f.ReminderTime = propTime(props, r.remTime)
	}
	if r.hasDone {
		f.DateCompleted = propTime(props, r.dateDone)
	}
}

func resolveFollowupDue(r resolvedFollowupTags, props mapi.PropertyValues) time.Time {
	if r.hasDue {
		return propTime(props, r.due)
	}
	if r.hasRem {
		return propTime(props, r.remDue)
	}
	return time.Time{}
}

// propOr reads a property as the type the caller expects, falling back to a
// default when it is absent or stored as another type.
func propOr[T any](props mapi.PropertyValues, tag mapi.PropTag, fallback T) T {
	v, ok := props.Get(tag)
	if !ok {
		return fallback
	}
	typed, ok := v.(T)
	if !ok {
		return fallback
	}
	return typed
}

// propTime reads a PtSysTime property as a Go time, zero when absent.
func propTime(props mapi.PropertyValues, tag mapi.PropTag) time.Time {
	nt := propOr[uint64](props, tag, 0)
	if nt == 0 {
		return time.Time{}
	}
	return mapi.NTTimeToUnix(nt)
}

// SetFollowupFlag writes a message's follow-up flag and keeps the IMAP \Flagged
// bit in sync: a flagged status sets \Flagged, complete or none clears it, so
// IMAP clients still see flagged mail. Status and color are the regular
// PR_FLAG_STATUS / PR_FOLLOWUP_ICON; the follow-up text and due time are named
// properties; the complete time is written (defaulting to now) when the status
// is complete.
func (s *Store) SetFollowupFlag(messageID int64, f FollowupFlag) error {
	var pv mapi.PropertyValues
	pv.Set(mapi.PrFlagStatus, f.Status)
	pv.Set(mapi.PrFollowupIcon, f.Color)
	if f.Status == FlagStatusComplete {
		t := f.Complete
		if t.IsZero() {
			t = time.Now()
		}
		pv.Set(mapi.PrFlagCompleteTime, mapi.UnixToNTTime(t))
	}
	if err := s.appendFollowupNamedProps(&pv, f); err != nil {
		return err
	}
	if err := s.SetMessageProperties(messageID, pv); err != nil {
		return err
	}
	return s.setIndexFlagged(messageID, f.Status == FlagStatusFlagged)
}

func (s *Store) appendFollowupNamedProps(pv *mapi.PropertyValues, f FollowupFlag) error {
	if err := s.appendFollowupStrings(pv, f); err != nil {
		return err
	}
	if err := s.appendFollowupDates(pv, f); err != nil {
		return err
	}
	return s.appendFollowupReminderProps(pv, f)
}

func (s *Store) appendFollowupStrings(pv *mapi.PropertyValues, f FollowupFlag) error {
	if f.Request != "" {
		if err := s.setNamedPropVal(pv, mapi.NameFlagRequest, mapi.PtUnicode, f.Request); err != nil {
			return err
		}
	}
	if f.Subject != "" {
		if err := s.setNamedPropVal(pv, nameFollowupSubject, mapi.PtUnicode, f.Subject); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) appendFollowupDates(pv *mapi.PropertyValues, f FollowupFlag) error {
	if !f.Start.IsZero() {
		if err := s.setNamedPropVal(pv, mapi.NameTaskStartDate, mapi.PtSysTime, mapi.UnixToNTTime(f.Start)); err != nil {
			return err
		}
	}
	if !f.DueBy.IsZero() {
		for _, n := range []mapi.PropertyName{mapi.NameReminderSignalTime, mapi.NameTaskDueDate} {
			if err := s.setNamedPropVal(pv, n, mapi.PtSysTime, mapi.UnixToNTTime(f.DueBy)); err != nil {
				return err
			}
		}
	}
	if !f.DateCompleted.IsZero() {
		if err := s.setNamedPropVal(pv, mapi.NameTaskDateCompleted, mapi.PtSysTime, mapi.UnixToNTTime(f.DateCompleted)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) appendFollowupReminderProps(pv *mapi.PropertyValues, f FollowupFlag) error {
	if f.ReminderSet {
		if err := s.setNamedPropVal(pv, mapi.NameReminderSet, mapi.PtBoolean, true); err != nil {
			return err
		}
	}
	if !f.ReminderTime.IsZero() {
		if err := s.setNamedPropVal(pv, mapi.NameReminderTime, mapi.PtSysTime, mapi.UnixToNTTime(f.ReminderTime)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) setNamedPropVal(pv *mapi.PropertyValues, name mapi.PropertyName, typ mapi.PropType, val any) error {
	tag, found, err := s.namedProptag(name, typ, true)
	if err != nil {
		return err
	}
	if found {
		pv.Set(tag, val)
	}
	return nil
}

// ClearFollowupFlag removes a message's follow-up flag (status none, color
// clear, deletes date/request properties) and clears the IMAP \Flagged bit.
func (s *Store) ClearFollowupFlag(messageID int64) error {
	deletes := []mapi.PropTag{mapi.PrFlagCompleteTime}
	specs := []struct {
		name mapi.PropertyName
		typ  mapi.PropType
	}{
		{mapi.NameFlagRequest, mapi.PtUnicode},
		{mapi.NameReminderSignalTime, mapi.PtSysTime},
		{mapi.NameTaskStartDate, mapi.PtSysTime},
		{mapi.NameTaskDueDate, mapi.PtSysTime},
		{mapi.NameReminderSet, mapi.PtBoolean},
		{mapi.NameReminderTime, mapi.PtSysTime},
		{mapi.NameTaskDateCompleted, mapi.PtSysTime},
		{nameFollowupSubject, mapi.PtUnicode},
	}
	for i := range specs {
		nr := specs[i]
		if tag, ok, err := s.namedProptag(nr.name, nr.typ, false); err == nil && ok {
			deletes = append(deletes, tag)
		}
	}
	pv := mapi.PropertyValues{
		{Tag: mapi.PrFlagStatus, Value: FlagStatusNone},
		{Tag: mapi.PrFollowupIcon, Value: FlagColorClear},
	}
	if err := s.ModifyMessageProperties(messageID, pv, deletes...); err != nil {
		return err
	}
	return s.setIndexFlagged(messageID, false)
}

func (s *Store) namedProptag(name mapi.PropertyName, typ mapi.PropType, create bool) (mapi.PropTag, bool, error) {
	ids, err := s.GetNamedPropIDs(create, []mapi.PropertyName{name})
	if err != nil {
		return 0, false, err
	}
	if ids[0] == 0 {
		return 0, false, nil
	}
	return mapi.PropTag(uint32(ids[0])<<16 | uint32(typ)), true, nil
}

// setIndexFlagged sets or clears the IMAP \Flagged bit and advances modseq in
// the index for a message id, so follow-up flag edits stay CONDSTORE-visible.
func (s *Store) setIndexFlagged(messageID int64, flagged bool) (err error) {
	tx, err := s.idxdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	var fid int64
	qErr := tx.QueryRow(`SELECT folder_id FROM messages WHERE message_id=?`, messageID).Scan(&fid)
	if qErr != nil {
		if qErr == sql.ErrNoRows {
			return nil
		}
		return qErr
	}
	ms, err := nextModSeq(tx, fid)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE messages SET flagged=?, modseq=? WHERE message_id=?`, boolToInt(flagged), ms, messageID); err != nil {
		return err
	}
	return tx.Commit()
}

// GetCategories reads a message's category list (PidNameKeywords). A message
// with no categories returns nil.
func (s *Store) GetCategories(messageID int64) ([]string, error) {
	tag, ok, err := s.namedProptag(mapi.NameKeywords, mapi.PtMvUnicode, false)
	if err != nil || !ok {
		return nil, err
	}
	props, err := s.GetMessageProperties(messageID, tag)
	if err != nil {
		return nil, err
	}
	if v, ok := props.Get(tag); ok {
		if cats, ok := v.([]string); ok {
			return cats, nil
		}
	}
	return nil, nil
}

// categoriesChunk bounds the ids one CategoriesOf query binds, well under
// SQLite's host-parameter limit.
const categoriesChunk = 500

// CategoriesOf reads the category lists of several messages, keyed by message
// id. A message without categories has no entry. It costs one query per chunk of
// ids, so a page of the message list reads its labels without a query per row.
func (s *Store) CategoriesOf(messageIDs []int64) (map[int64][]string, error) {
	out := make(map[int64][]string)
	if len(messageIDs) == 0 {
		return out, nil
	}
	tag, ok, err := s.namedProptag(mapi.NameKeywords, mapi.PtMvUnicode, false)
	if err != nil || !ok {
		return out, err
	}
	for start := 0; start < len(messageIDs); start += categoriesChunk {
		end := min(start+categoriesChunk, len(messageIDs))
		if err := s.readCategories(tag, messageIDs[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// readCategories adds the category lists of one chunk of messages to out.
func (s *Store) readCategories(tag mapi.PropTag, ids []int64, out map[int64][]string) (err error) {
	args := make([]any, 0, len(ids)+1)
	args = append(args, int64(uint32(tag)))
	for _, id := range ids {
		args = append(args, id)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	// #nosec G202 -- the concatenated text is a run of "?" placeholders; every value is bound
	rows, err := s.objdb.Query(`SELECT message_id, propval FROM message_properties WHERE proptag=? AND message_id IN (`+placeholders+`)`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var id int64
		var col any
		if err := rows.Scan(&id, &col); err != nil {
			return err
		}
		val, err := s.loadPropval(tag, col)
		if err != nil {
			return fmt.Errorf("objectstore: decode categories of %d: %w", id, err)
		}
		if cats, ok := val.([]string); ok && len(cats) > 0 {
			out[id] = cats
		}
	}
	return rows.Err()
}

// SetCategories writes a message's category list (PidNameKeywords) as a
// multivalue Unicode property. An empty list stores an empty multivalue.
func (s *Store) SetCategories(messageID int64, cats []string) error {
	tag, _, err := s.namedProptag(mapi.NameKeywords, mapi.PtMvUnicode, true)
	if err != nil {
		return err
	}
	var pv mapi.PropertyValues
	pv.Set(tag, cats)
	return s.SetMessageProperties(messageID, pv)
}
