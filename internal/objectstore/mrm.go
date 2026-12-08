package objectstore

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

// RetentionStamp carries the MRM retention/archive tags and timestamps read from
// or stamped onto a folder or message ([MS-OXCMSG] §2.2.1.48-§2.2.1.58).
type RetentionStamp struct {
	PolicyTag       string
	RetentionPeriod int32
	HasPolicyTag    bool
	ArchiveTag      string
	ArchivePeriod   int32
	HasArchiveTag   bool
	RetentionFlags  int32
	StartDate       time.Time
	RetentionDate   time.Time
	ArchiveDate     time.Time
}

// MRMMessageRow holds one message's retention-evaluation inputs inside a folder.
type MRMMessageRow struct {
	MessageID    int64
	UID          uint32
	ReceivedTime time.Time
	CreatedTime  time.Time
	Categories   []string
	Stamp        RetentionStamp
}

// EncodeGUIDBytes serializes a MAPI GUID into its 16-byte binary form.
func EncodeGUIDBytes(guidStr string) ([]byte, error) {
	g, err := mapi.ParseGUID(strings.TrimSpace(guidStr))
	if err != nil {
		return nil, err
	}
	p := ext.NewPush(16)
	p.GUID(g)
	return p.Bytes(), nil
}

// DecodeGUIDBytes decodes a 16-byte MAPI binary GUID into canonical uppercase string form.
func DecodeGUIDBytes(b []byte) (string, bool) {
	if len(b) != 16 {
		return "", false
	}
	g, err := ext.NewPull(b, 0).GUID()
	if err != nil {
		return "", false
	}
	return strings.ToUpper(g.String()), true
}

// EncodeStartDateEtc encodes PidTagStartDateEtc ([MS-OXCMSG] §2.2.1.51):
// 4-byte LE default retention period followed by 8-byte UTC FILETIME.
func EncodeStartDateEtc(defaultPeriod int32, start time.Time) []byte {
	var buf [12]byte
	// #nosec G115 -- two's complement bit cast preserves signed retention period wire bits
	binary.LittleEndian.PutUint32(buf[0:4], uint32(defaultPeriod))
	if !start.IsZero() {
		binary.LittleEndian.PutUint64(buf[4:12], mapi.UnixToNTTime(start.UTC()))
	}
	return buf[:]
}

// DecodeStartDateEtc parses PidTagStartDateEtc into (defaultPeriod, startTime).
func DecodeStartDateEtc(b []byte) (int32, time.Time, bool) {
	if len(b) != 12 {
		return 0, time.Time{}, false
	}
	// #nosec G115 -- wire bit cast for MS-OXCMSG signed period field
	period := int32(binary.LittleEndian.Uint32(b[0:4]))
	nt := binary.LittleEndian.Uint64(b[4:12])
	if nt == 0 {
		return period, time.Time{}, true
	}
	return period, mapi.NTTimeToUnix(nt), true
}

// CountAllMessages returns the count of live (non-deleted, non-associated) items.
func (s *Store) CountAllMessages() (int64, error) {
	var n int64
	if err := s.objdb.QueryRow(`SELECT COUNT(*) FROM messages WHERE is_deleted=0 AND is_associated=0`).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteFolderProperties removes the given proptags from folderID.
func (s *Store) DeleteFolderProperties(folderID int64, tags ...mapi.PropTag) (err error) {
	if len(tags) == 0 {
		return nil
	}
	tx, err := s.objdb.Begin()
	if err != nil {
		return err
	}
	defer rollbackTx(tx, &err)
	if err := s.requireRow(`SELECT 1 FROM folders WHERE folder_id = ?`, folderID); err != nil {
		return err
	}
	if err := s.deleteProps(tx, "folder_properties", "folder_id", folderID, tags); err != nil {
		return err
	}
	return tx.Commit()
}

// GetFolderRetention reads PidTagPolicyTag/ArchiveTag and periods on a folder.
func (s *Store) GetFolderRetention(folderID int64) (RetentionStamp, error) {
	props, err := s.GetFolderProperties(folderID,
		mapi.PrPolicyTag, mapi.PrRetentionPeriod, mapi.PrRetentionFlags,
		mapi.PrArchiveTag, mapi.PrArchivePeriod)
	if err != nil {
		return RetentionStamp{}, err
	}
	return extractRetentionStamp(props), nil
}

// SetFolderRetention writes or clears retention and archive tag properties on folderID.
func (s *Store) SetFolderRetention(folderID int64, stamp RetentionStamp) error {
	pv, deletes, err := buildRetentionWriteSet(stamp, false)
	if err != nil {
		return err
	}
	if len(deletes) > 0 {
		if err := s.DeleteFolderProperties(folderID, deletes...); err != nil {
			return err
		}
	}
	if len(pv) > 0 {
		return s.SetFolderProperties(folderID, pv)
	}
	return nil
}

// GetMessageRetention reads MRM retention/archive tags and dates on a message.
func (s *Store) GetMessageRetention(messageID int64) (RetentionStamp, error) {
	props, err := s.GetMessageProperties(messageID,
		mapi.PrPolicyTag, mapi.PrRetentionPeriod, mapi.PrStartDateEtc,
		mapi.PrRetentionDate, mapi.PrRetentionFlags,
		mapi.PrArchiveTag, mapi.PrArchivePeriod, mapi.PrArchiveDate)
	if err != nil {
		return RetentionStamp{}, err
	}
	return extractRetentionStamp(props), nil
}

// SetMessageRetention writes or clears retention and archive tag properties on a message.
func (s *Store) SetMessageRetention(messageID int64, stamp RetentionStamp) error {
	pv, deletes, err := buildRetentionWriteSet(stamp, true)
	if err != nil {
		return err
	}
	if len(pv) == 0 && len(deletes) == 0 {
		return nil
	}
	return s.ModifyMessageProperties(messageID, pv, deletes...)
}

func extractRetentionStamp(props mapi.PropertyValues) RetentionStamp {
	var st RetentionStamp
	if b := propOr[[]byte](props, mapi.PrPolicyTag, nil); len(b) == 16 {
		if g, ok := DecodeGUIDBytes(b); ok {
			st.PolicyTag = g
			st.HasPolicyTag = true
		}
	}
	if b := propOr[[]byte](props, mapi.PrArchiveTag, nil); len(b) == 16 {
		if g, ok := DecodeGUIDBytes(b); ok {
			st.ArchiveTag = g
			st.HasArchiveTag = true
		}
	}
	st.RetentionPeriod = propOr[int32](props, mapi.PrRetentionPeriod, 0)
	st.ArchivePeriod = propOr[int32](props, mapi.PrArchivePeriod, 0)
	st.RetentionFlags = propOr[int32](props, mapi.PrRetentionFlags, 0)
	st.RetentionDate = propTime(props, mapi.PrRetentionDate)
	st.ArchiveDate = propTime(props, mapi.PrArchiveDate)
	if raw := propOr[[]byte](props, mapi.PrStartDateEtc, nil); len(raw) == 12 {
		_, t, ok := DecodeStartDateEtc(raw)
		if ok {
			st.StartDate = t
		}
	}
	return st
}

func buildRetentionWriteSet(stamp RetentionStamp, isMessage bool) (pv mapi.PropertyValues, deletes []mapi.PropTag, err error) {
	if err := applyTagWritePair(&pv, &deletes, stamp.HasPolicyTag, stamp.PolicyTag, stamp.RetentionPeriod,
		mapi.PrPolicyTag, mapi.PrRetentionPeriod, mapi.PrRetentionDate); err != nil {
		return nil, nil, fmt.Errorf("objectstore: policy tag: %w", err)
	}
	if err := applyTagWritePair(&pv, &deletes, stamp.HasArchiveTag, stamp.ArchiveTag, stamp.ArchivePeriod,
		mapi.PrArchiveTag, mapi.PrArchivePeriod, mapi.PrArchiveDate); err != nil {
		return nil, nil, fmt.Errorf("objectstore: archive tag: %w", err)
	}
	if stamp.RetentionFlags != 0 {
		pv.Set(mapi.PrRetentionFlags, stamp.RetentionFlags)
	}
	if isMessage {
		appendMessageRetentionDates(&pv, &deletes, stamp)
	}
	return pv, deletes, nil
}

func applyTagWritePair(
	pv *mapi.PropertyValues,
	deletes *[]mapi.PropTag,
	hasTag bool,
	guidStr string,
	period int32,
	tagProp, periodProp, dateProp mapi.PropTag,
) error {
	if hasTag && strings.TrimSpace(guidStr) != "" {
		b, err := EncodeGUIDBytes(guidStr)
		if err != nil {
			return err
		}
		pv.Set(tagProp, b)
		pv.Set(periodProp, period)
		return nil
	}
	if !hasTag {
		*deletes = append(*deletes, tagProp, periodProp, dateProp)
	}
	return nil
}

func appendMessageRetentionDates(pv *mapi.PropertyValues, deletes *[]mapi.PropTag, stamp RetentionStamp) {
	if !stamp.StartDate.IsZero() {
		pv.Set(mapi.PrStartDateEtc, EncodeStartDateEtc(stamp.RetentionPeriod, stamp.StartDate))
	}
	if !stamp.RetentionDate.IsZero() {
		pv.Set(mapi.PrRetentionDate, mapi.UnixToNTTime(stamp.RetentionDate.UTC()))
	} else if stamp.HasPolicyTag && stamp.RetentionPeriod == 0 {
		*deletes = append(*deletes, mapi.PrRetentionDate)
	}
	if !stamp.ArchiveDate.IsZero() {
		pv.Set(mapi.PrArchiveDate, mapi.UnixToNTTime(stamp.ArchiveDate.UTC()))
	} else if stamp.HasArchiveTag && stamp.ArchivePeriod == 0 {
		*deletes = append(*deletes, mapi.PrArchiveDate)
	}
}

// ListFolderMessagesForMRM returns live non-associated messages in folderID along
// with timestamps, categories, and existing retention stamps for MRM evaluation.
func (s *Store) ListFolderMessagesForMRM(folderID int64, limit int) (_ []MRMMessageRow, err error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.objdb.Query(
		`SELECT message_id FROM messages WHERE parent_fid=? AND is_deleted=0 AND is_associated=0 ORDER BY message_id ASC LIMIT ?`,
		folderID, limit)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var ids []int64
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	uidByID, err := s.folderUIDMap(folderID)
	if err != nil {
		return nil, err
	}
	out := make([]MRMMessageRow, 0, len(ids))
	for _, id := range ids {
		row, rowErr := s.buildMRMMessageRow(id, uidByID[id])
		if rowErr != nil {
			return nil, rowErr
		}
		out = append(out, row)
	}
	return out, nil
}

func (s *Store) folderUIDMap(folderID int64) (_ map[int64]uint32, err error) {
	rows, err := s.idxdb.Query(`SELECT message_id, uid FROM messages WHERE folder_id=?`, folderID)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out := map[int64]uint32{}
	for rows.Next() {
		var id int64
		var uid uint32
		if scanErr := rows.Scan(&id, &uid); scanErr != nil {
			return nil, scanErr
		}
		out[id] = uid
	}
	return out, rows.Err()
}

func (s *Store) buildMRMMessageRow(id int64, uid uint32) (MRMMessageRow, error) {
	props, err := s.GetMessageProperties(id,
		mapi.PrMessageDeliveryTime, mapi.PrCreationTime,
		mapi.PrPolicyTag, mapi.PrRetentionPeriod, mapi.PrStartDateEtc,
		mapi.PrRetentionDate, mapi.PrRetentionFlags,
		mapi.PrArchiveTag, mapi.PrArchivePeriod, mapi.PrArchiveDate)
	if err != nil {
		return MRMMessageRow{}, err
	}
	cats, err := s.GetCategories(id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return MRMMessageRow{}, err
	}
	return MRMMessageRow{
		MessageID:    id,
		UID:          uid,
		ReceivedTime: propTime(props, mapi.PrMessageDeliveryTime),
		CreatedTime:  propTime(props, mapi.PrCreationTime),
		Categories:   cats,
		Stamp:        extractRetentionStamp(props),
	}, nil
}

// SyncMRMConfigFAI writes or updates Inbox's IPM.Configuration.MRM FAI message.
func (s *Store) SyncMRMConfigFAI(xmlBytes []byte) error {
	inbox := int64(mapi.PrivateFIDInbox)
	id, found, err := s.FindAssociatedByClass(inbox, oxcfg.MRMConfigClass)
	if err != nil {
		return err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrRoamingDatatypes, int32(2))
	props.Set(mapi.PrRoamingXmlStream, xmlBytes)
	if found && id != 0 {
		return s.SetMessageProperties(id, props)
	}
	props.Set(mapi.PrMessageClass, oxcfg.MRMConfigClass)
	props.Set(mapi.PrAssociated, true)
	createdID, err := s.CreateMessage(inbox, &oxcmail.Message{Props: props})
	if err != nil {
		return err
	}
	if createdID <= 0 {
		return errors.New("objectstore: failed creating MRM FAI message")
	}
	return nil
}
