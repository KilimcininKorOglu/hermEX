package objectstore

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"path"
	"strconv"
	"strings"

	"hermex/internal/mapi"
)

var managedAttachGUID = mapi.GUID{
	Data1: 0x7B3E9A10, Data2: 0x2C4D, Data3: 0x4F6A,
	Data4: [8]byte{0x9B, 0x1E, 0x8D, 0x2C, 0x5A, 0x7F, 0x0E, 0x31},
}

// NameManagedAttachID and NameManagedAttachRID identify RFC 8607 managed
// calendar attachments and optional RECURRENCE-ID targeting inside MAPI
// attachment_properties without colliding with MS-OXPROPS PidTag constants.
var (
	NameManagedAttachID  = mapi.PropertyName{Kind: mapi.MnidString, GUID: managedAttachGUID, Name: "ManagedAttachmentID"}
	NameManagedAttachRID = mapi.PropertyName{Kind: mapi.MnidString, GUID: managedAttachGUID, Name: "ManagedAttachmentRID"}
)

// ManagedAttachmentInfo summarizes a non-hidden, non-exception user file
// attachment stored on a calendar item.
type ManagedAttachmentInfo struct {
	MessageID    int64
	AttachmentID int64
	AttachNum    uint32
	ManagedID    string
	Filename     string
	MimeType     string
	Size         int64
	RecurrenceID string
}

func resolveManagedAttachTags(s *Store, create bool) (idTag, ridTag mapi.PropTag, err error) {
	ids, err := s.GetNamedPropIDs(create, []mapi.PropertyName{NameManagedAttachID, NameManagedAttachRID})
	if err != nil {
		return 0, 0, err
	}
	if len(ids) >= 1 && ids[0] != 0 {
		idTag = mapi.PropTag(uint32(ids[0])<<16 | uint32(mapi.PtUnicode))
	}
	if len(ids) >= 2 && ids[1] != 0 {
		ridTag = mapi.PropTag(uint32(ids[1])<<16 | uint32(mapi.PtUnicode))
	}
	return idTag, ridTag, nil
}

func newManagedAttachID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "cal-" + hex.EncodeToString(b[:]), nil
}

// IsUserAttachment reports whether an attachment property bag represents a user
// file attachment rather than a MAPI recurrence exception or inline mail ref
// ([MS-OXOCAL] §2.2.10.1).
func IsUserAttachment(props mapi.PropertyValues) bool {
	if hidden, ok := props.Get(mapi.PrAttachmentHidden); ok {
		if hb, isBool := hidden.(bool); isBool && hb {
			return false
		}
	}
	if flags, ok := propInt32Val(props, mapi.PrAttachmentFlags); ok && (flags&0x07) != 0 {
		return false
	}
	if method, ok := propInt32Val(props, mapi.PrAttachMethod); ok && method != mapi.AttachByValue {
		return false
	}
	return true
}

// ListCalendarAttachments lists user attachments belonging to messageID, excluding
// internal recurrence exception and inline attachments.
func (s *Store) ListCalendarAttachments(messageID int64) (out []ManagedAttachmentInfo, err error) {
	idTag, ridTag, err := resolveManagedAttachTags(s, false)
	if err != nil {
		return nil, err
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return nil, err
	}
	for _, att := range msg.Attachments {
		if !IsUserAttachment(att.Props) {
			continue
		}
		info := buildManagedInfo(messageID, 0, att.Props, idTag, ridTag)
		if aid, aerr := s.AttachmentIDByNumber(messageID, info.AttachNum); aerr == nil {
			info.AttachmentID = aid
		}
		out = append(out, info)
	}
	return out, nil
}

func buildManagedInfo(messageID, attachmentID int64, props mapi.PropertyValues, idTag, ridTag mapi.PropTag) ManagedAttachmentInfo {
	var num uint32
	if n, ok := propInt32Val(props, mapi.PrAttachNum); ok && n >= 0 {
		// #nosec G115 -- attachment number is non-negative int32
		num = uint32(n)
	}
	mid := ""
	if idTag != 0 {
		mid, _ = stringProp(props, idTag)
	}
	if mid == "" {
		mid = "att-" + strconv.FormatInt(messageID, 10) + "-" + strconv.FormatUint(uint64(num), 10)
	}
	rid := ""
	if ridTag != 0 {
		rid, _ = stringProp(props, ridTag)
	}
	fn := firstNonEmptyProp(props, mapi.PrAttachLongFilename, mapi.PrAttachFilename, mapi.PrDisplayName)
	mimeType, _ := stringProp(props, mapi.PrAttachMimeTag)
	size := attachmentDataSize(props)
	return ManagedAttachmentInfo{
		MessageID:    messageID,
		AttachmentID: attachmentID,
		AttachNum:    num,
		ManagedID:    mid,
		Filename:     fn,
		MimeType:     mimeType,
		Size:         size,
		RecurrenceID: rid,
	}
}

// CreateManagedAttachment attaches payload to messageID as a standard MAPI
// afByValue attachment carrying a unique managed ID and advances message change_number.
func (s *Store) CreateManagedAttachment(messageID int64, filename, mimeType, rid string, data []byte) (ManagedAttachmentInfo, uint64, error) {
	idTag, ridTag, err := resolveManagedAttachTags(s, true)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	managedID, err := newManagedAttachID()
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	props := managedAttachmentProps(idTag, ridTag, managedID, filename, mimeType, rid, data)
	aid, num, err := s.CreateAttachment(messageID, props)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	cn, err := s.TouchMessageChangeNumber(messageID)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	info := ManagedAttachmentInfo{
		MessageID:    messageID,
		AttachmentID: aid,
		AttachNum:    num,
		ManagedID:    managedID,
		Filename:     filename,
		MimeType:     mimeType,
		Size:         int64(len(data)),
		RecurrenceID: rid,
	}
	return info, cn, nil
}

// UpdateManagedAttachment replaces an existing managed attachment's content,
// filename, and MIME type while rotating its managed ID per RFC 8607 §3.4.
func (s *Store) UpdateManagedAttachment(messageID int64, oldManagedID, filename, mimeType string, data []byte) (ManagedAttachmentInfo, uint64, error) {
	items, err := s.ListCalendarAttachments(messageID)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	var target *ManagedAttachmentInfo
	for i := range items {
		if items[i].ManagedID == oldManagedID {
			target = &items[i]
			break
		}
	}
	if target == nil {
		return ManagedAttachmentInfo{}, 0, ErrNotFound
	}
	idTag, ridTag, err := resolveManagedAttachTags(s, true)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	newID, err := newManagedAttachID()
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	props := managedAttachmentProps(idTag, ridTag, newID, filename, mimeType, target.RecurrenceID, data)
	if err := s.SetAttachmentProperties(target.AttachmentID, props); err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	cn, err := s.TouchMessageChangeNumber(messageID)
	if err != nil {
		return ManagedAttachmentInfo{}, 0, err
	}
	info := ManagedAttachmentInfo{
		MessageID:    messageID,
		AttachmentID: target.AttachmentID,
		AttachNum:    target.AttachNum,
		ManagedID:    newID,
		Filename:     filename,
		MimeType:     mimeType,
		Size:         int64(len(data)),
		RecurrenceID: target.RecurrenceID,
	}
	return info, cn, nil
}

// DeleteManagedAttachment removes the identified attachment from messageID and
// bumps its change_number.
func (s *Store) DeleteManagedAttachment(messageID int64, managedID string) (uint64, error) {
	items, err := s.ListCalendarAttachments(messageID)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		if it.ManagedID == managedID {
			if err := s.DeleteAttachment(messageID, it.AttachNum); err != nil {
				return 0, err
			}
			return s.TouchMessageChangeNumber(messageID)
		}
	}
	return 0, ErrNotFound
}

// FindManagedAttachment resolves a managed attachment across non-deleted messages.
func (s *Store) FindManagedAttachment(managedID string) (info ManagedAttachmentInfo, data []byte, deletedMsg bool, found bool, err error) {
	idTag, ridTag, err := resolveManagedAttachTags(s, false)
	if err != nil {
		return ManagedAttachmentInfo{}, nil, false, false, err
	}
	msgID, aid, msgDeleted, ok, err := s.locateAttachmentByManagedID(managedID, idTag)
	if err != nil || !ok {
		return ManagedAttachmentInfo{}, nil, msgDeleted, false, err
	}
	props, err := s.GetAttachmentProperties(aid)
	if err != nil {
		return ManagedAttachmentInfo{}, nil, false, false, err
	}
	if !IsUserAttachment(props) {
		return ManagedAttachmentInfo{}, nil, false, false, nil
	}
	info = buildManagedInfo(msgID, aid, props, idTag, ridTag)
	if raw, ok := props.Get(mapi.PrAttachDataBin); ok {
		if b, isBytes := raw.([]byte); isBytes {
			data = b
		}
	}
	return info, data, false, true, nil
}

func (s *Store) locateAttachmentByManagedID(managedID string, idTag mapi.PropTag) (msgID, aid int64, msgDeleted, ok bool, err error) {
	if msgID, num, isFallback := parseFallbackManagedID(managedID); isFallback {
		return s.locateFallbackAttachment(msgID, num)
	}
	if idTag == 0 {
		return 0, 0, false, false, nil
	}
	enc, err := encodeValue(mapi.PtUnicode, managedID)
	if err != nil {
		return 0, 0, false, false, err
	}
	var isDel int
	err = s.objdb.QueryRow(
		`SELECT a.message_id, a.attachment_id, m.is_deleted
		   FROM attachment_properties ap
		   JOIN attachments a ON a.attachment_id = ap.attachment_id
		   JOIN messages m ON m.message_id = a.message_id
		  WHERE ap.proptag = ? AND ap.propval = ? LIMIT 1`,
		int64(uint32(idTag)), enc,
	).Scan(&msgID, &aid, &isDel)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, false, nil
	}
	if err != nil {
		return 0, 0, false, false, err
	}
	if isDel != 0 {
		return 0, 0, true, false, nil
	}
	return msgID, aid, false, true, nil
}

func (s *Store) locateFallbackAttachment(msgID int64, num uint32) (int64, int64, bool, bool, error) {
	var isDel int
	err := s.objdb.QueryRow(`SELECT is_deleted FROM messages WHERE message_id = ?`, msgID).Scan(&isDel)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, false, nil
	}
	if err != nil {
		return 0, 0, false, false, err
	}
	if isDel != 0 {
		return 0, 0, true, false, nil
	}
	aid, err := s.AttachmentIDByNumber(msgID, num)
	if errors.Is(err, ErrNotFound) {
		return 0, 0, false, false, nil
	}
	if err != nil {
		return 0, 0, false, false, err
	}
	return msgID, aid, false, true, nil
}

func parseFallbackManagedID(id string) (msgID int64, num uint32, ok bool) {
	if !strings.HasPrefix(id, "att-") {
		return 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(id, "att-"), "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	m, err1 := strconv.ParseInt(parts[0], 10, 64)
	n, err2 := strconv.ParseUint(parts[1], 10, 32)
	if err1 != nil || err2 != nil || m <= 0 {
		return 0, 0, false
	}
	return m, uint32(n), true
}

// TouchMessageChangeNumber advances messageID's change_number atomically and
// notifies ICS/push consumers.
func (s *Store) TouchMessageChangeNumber(messageID int64) (cn uint64, err error) {
	tx, err := s.objdb.Begin()
	if err != nil {
		return 0, err
	}
	defer rollbackTx(tx, &err)
	if err := requireMessageTx(tx, messageID); err != nil {
		return 0, err
	}
	cn, err = s.bumpMessagePropsTx(tx, messageID, nil)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.messageEdited(messageID)
	s.publishChange("modify", cn, "")
	return cn, nil
}

func managedAttachmentProps(idTag, ridTag mapi.PropTag, managedID, filename, mimeType, rid string, data []byte) mapi.PropertyValues {
	ext := path.Ext(filename)
	shortName := filename
	if len(shortName) > 64 {
		shortName = shortName[:64]
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrAttachMethod, int32(mapi.AttachByValue))
	props.Set(mapi.PrAttachmentHidden, false)
	props.Set(mapi.PrAttachmentFlags, int32(0))
	props.Set(mapi.PrAttachFlags, int32(0))
	props.Set(mapi.PrRenderingPosition, int32(-1))
	props.Set(mapi.PrAttachDataBin, data)
	// #nosec G115 -- attachment size bounded well within int32 max
	props.Set(mapi.PrAttachSize, int32(len(data)))
	if filename != "" {
		props.Set(mapi.PrAttachLongFilename, filename)
		props.Set(mapi.PrAttachFilename, shortName)
		props.Set(mapi.PrDisplayName, filename)
	}
	if ext != "" {
		props.Set(mapi.PrAttachExtension, ext)
	}
	if mimeType != "" {
		props.Set(mapi.PrAttachMimeTag, mimeType)
	}
	if idTag != 0 {
		props.Set(idTag, managedID)
	}
	if ridTag != 0 && rid != "" {
		props.Set(ridTag, rid)
	}
	return props
}

func propInt32Val(props mapi.PropertyValues, tag mapi.PropTag) (int32, bool) {
	v, ok := props.Get(tag)
	if !ok {
		return 0, false
	}
	n, isI32 := v.(int32)
	return n, isI32
}

func firstNonEmptyProp(props mapi.PropertyValues, tags ...mapi.PropTag) string {
	for _, t := range tags {
		if s, ok := stringProp(props, t); ok && s != "" {
			return s
		}
	}
	return ""
}

func attachmentDataSize(props mapi.PropertyValues) int64 {
	if v, ok := props.Get(mapi.PrAttachDataBin); ok {
		if b, isBytes := v.([]byte); isBytes {
			return int64(len(b))
		}
	}
	if n, ok := propInt32Val(props, mapi.PrAttachSize); ok && n > 0 {
		return int64(n)
	}
	return 0
}
