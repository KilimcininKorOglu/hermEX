package objectstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"hermex/internal/conversation"
	"hermex/internal/mapi"
)

// SnoozedMessage pairs a stored message inside PrivateFIDSnoozed with its target
// awaken timestamp and the original folder it came from.
type SnoozedMessage struct {
	Info         MessageInfo
	SnoozeUntil  time.Time
	OrigFolderID int64
}

// SnoozeSweepStats summarizes one ProcessDueSnoozes scan over PrivateFIDSnoozed.
type SnoozeSweepStats struct {
	Scanned  int
	Awakened int
	Failed   int
}

var errCannotSnoozeFolder = errors.New("objectstore: cannot snooze messages in this folder")

func canSnoozeSource(fid int64) bool {
	switch fid {
	case int64(mapi.PrivateFIDOutbox), int64(mapi.PrivateFIDDraft), int64(mapi.PrivateFIDDeletedItems):
		return false
	default:
		return fid > 0
	}
}

func (s *Store) copyMessageAnnotations(srcID, dstID int64) error {
	cats, err := s.GetCategories(srcID)
	if err != nil {
		return err
	}
	if len(cats) > 0 {
		if err := s.SetCategories(dstID, cats); err != nil {
			return err
		}
	}
	fl, err := s.GetFollowupFlag(srcID)
	if err != nil {
		return err
	}
	if fl.Status != FlagStatusNone || fl.Color != FlagColorClear || fl.Request != "" || !fl.DueBy.IsZero() {
		return s.SetFollowupFlag(dstID, fl)
	}
	return nil
}

func (s *Store) moveMessagePreservingMeta(src int64, uid uint32, dst int64, internalDate time.Time, flags int64) (MessageInfo, error) {
	m, err := s.MessageByUID(src, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	raw, err := s.GetMessageRaw(src, uid)
	if err != nil {
		return MessageInfo{}, err
	}
	info, err := s.AppendMessage(dst, raw, internalDate, flags)
	if err != nil {
		return MessageInfo{}, err
	}
	if err := s.copyMessageAnnotations(m.ID, info.ID); err != nil {
		return MessageInfo{}, err
	}
	if err := s.DeleteMessage(src, uid); err != nil {
		return MessageInfo{}, err
	}
	return info, nil
}

type snoozeMeta struct {
	until      time.Time
	origFolder int64
}

func (s *Store) readSnoozeProps(messageID int64) (snoozeMeta, error) {
	props, err := s.GetMessageProperties(messageID, mapi.PrSnoozeUntil, mapi.PrSnoozeOrigFolder)
	if err != nil {
		return snoozeMeta{}, err
	}
	var meta snoozeMeta
	if v, ok := props.Get(mapi.PrSnoozeUntil); ok {
		if nt, ok := v.(uint64); ok && nt != 0 {
			meta.until = mapi.NTTimeToUnix(nt).UTC()
		}
	}
	if v, ok := props.Get(mapi.PrSnoozeOrigFolder); ok {
		if fid, ok := v.(int64); ok {
			meta.origFolder = fid
		}
	}
	return meta, nil
}

// SnoozeMessage moves srcFolderID:uid into PrivateFIDSnoozed until until (UTC),
// recording the target timestamp and original folder. Calling it on a message
// already in PrivateFIDSnoozed reschedules the snooze time without losing the
// original return folder.
func (s *Store) SnoozeMessage(srcFolderID int64, uid uint32, until time.Time) (SnoozedMessage, error) {
	if !canSnoozeSource(srcFolderID) {
		return SnoozedMessage{}, errCannotSnoozeFolder
	}
	targetUntil := until.UTC()
	snoozedFID := int64(mapi.PrivateFIDSnoozed)
	if srcFolderID == snoozedFID {
		return s.rescheduleSnooze(snoozedFID, uid, targetUntil)
	}
	m, err := s.MessageByUID(srcFolderID, uid)
	if err != nil {
		return SnoozedMessage{}, err
	}
	moved, err := s.moveMessagePreservingMeta(srcFolderID, uid, snoozedFID, m.InternalDate, m.Flags)
	if err != nil {
		return SnoozedMessage{}, err
	}
	var pv mapi.PropertyValues
	pv.Set(mapi.PrSnoozeUntil, mapi.UnixToNTTime(targetUntil))
	pv.Set(mapi.PrSnoozeOrigFolder, srcFolderID)
	if err := s.SetMessageProperties(moved.ID, pv); err != nil {
		return SnoozedMessage{}, err
	}
	return SnoozedMessage{
		Info:         moved,
		SnoozeUntil:  targetUntil,
		OrigFolderID: srcFolderID,
	}, nil
}

func (s *Store) rescheduleSnooze(snoozedFID int64, uid uint32, targetUntil time.Time) (SnoozedMessage, error) {
	m, err := s.MessageByUID(snoozedFID, uid)
	if err != nil {
		return SnoozedMessage{}, err
	}
	meta, err := s.readSnoozeProps(m.ID)
	if err != nil {
		return SnoozedMessage{}, err
	}
	orig := meta.origFolder
	if orig <= 0 || orig == snoozedFID {
		orig = int64(mapi.PrivateFIDInbox)
	}
	var pv mapi.PropertyValues
	pv.Set(mapi.PrSnoozeUntil, mapi.UnixToNTTime(targetUntil))
	pv.Set(mapi.PrSnoozeOrigFolder, orig)
	if err := s.SetMessageProperties(m.ID, pv); err != nil {
		return SnoozedMessage{}, err
	}
	return SnoozedMessage{
		Info:         m,
		SnoozeUntil:  targetUntil,
		OrigFolderID: orig,
	}, nil
}

func (s *Store) resolveUnsnoozeTarget(origFolder int64) int64 {
	snoozedFID := int64(mapi.PrivateFIDSnoozed)
	outboxFID := int64(mapi.PrivateFIDOutbox)
	inboxFID := int64(mapi.PrivateFIDInbox)
	if origFolder <= 0 || origFolder == snoozedFID || origFolder == outboxFID {
		return inboxFID
	}
	ok, err := s.validNoteMoveTarget(origFolder)
	if err != nil || !ok {
		return inboxFID
	}
	return origFolder
}

// UnsnoozeMessage returns a snoozed message (by UID inside PrivateFIDSnoozed)
// back to its original folder (falling back to Inbox if deleted). When awaken
// is true (timer expiry or thread reply), the returned message is marked unread
// and stamped with now so it surfaces at the top of the folder.
func (s *Store) UnsnoozeMessage(uid uint32, awaken bool, now time.Time) (MessageInfo, int64, error) {
	snoozedFID := int64(mapi.PrivateFIDSnoozed)
	m, err := s.MessageByUID(snoozedFID, uid)
	if err != nil {
		return MessageInfo{}, 0, err
	}
	meta, err := s.readSnoozeProps(m.ID)
	if err != nil {
		return MessageInfo{}, 0, err
	}
	dst := s.resolveUnsnoozeTarget(meta.origFolder)
	flags := m.Flags
	date := m.InternalDate
	if awaken {
		flags &^= FlagSeen
		date = now.UTC()
	}
	restored, err := s.moveMessagePreservingMeta(snoozedFID, uid, dst, date, flags)
	if err != nil {
		return MessageInfo{}, 0, err
	}
	return restored, dst, nil
}

// ListSnoozedMessages returns all messages currently in PrivateFIDSnoozed ordered
// by ascending SnoozeUntil (unset timestamps last).
func (s *Store) ListSnoozedMessages() ([]SnoozedMessage, error) {
	snoozedFID := int64(mapi.PrivateFIDSnoozed)
	msgs, err := s.ListMessages(snoozedFID)
	if err != nil {
		return nil, err
	}
	out := make([]SnoozedMessage, 0, len(msgs))
	for i := range msgs {
		m := msgs[i]
		meta, err := s.readSnoozeProps(m.ID)
		if err != nil {
			s.logStoreError("snooze.list.props", err)
			continue
		}
		out = append(out, SnoozedMessage{
			Info:         m,
			SnoozeUntil:  meta.until,
			OrigFolderID: s.resolveUnsnoozeTarget(meta.origFolder),
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ui, uj := out[i].SnoozeUntil, out[j].SnoozeUntil
		if ui.IsZero() != uj.IsZero() {
			return !ui.IsZero()
		}
		if !ui.Equal(uj) {
			return ui.Before(uj)
		}
		return out[i].Info.UID < out[j].Info.UID
	})
	return out, nil
}

// ProcessDueSnoozes scans PrivateFIDSnoozed and awakens every message whose
// SnoozeUntil timestamp has arrived (!SnoozeUntil.After(now)).
func (s *Store) ProcessDueSnoozes(ctx context.Context, now time.Time) (SnoozeSweepStats, error) {
	var stats SnoozeSweepStats
	snoozedFID := int64(mapi.PrivateFIDSnoozed)
	msgs, err := s.ListMessages(snoozedFID)
	if err != nil {
		return stats, err
	}
	var errs []error
	for i := range msgs {
		m := msgs[i]
		if ctx.Err() != nil {
			return stats, errors.Join(errs...)
		}
		stats.Scanned++
		meta, err := s.readSnoozeProps(m.ID)
		if err != nil {
			stats.Failed++
			errs = append(errs, fmt.Errorf("uid %d: %w", m.UID, err))
			continue
		}
		if meta.until.IsZero() || meta.until.After(now) {
			continue
		}
		woken, dstFID, err := s.UnsnoozeMessage(m.UID, true, now)
		if err != nil || woken.UID == 0 || dstFID == 0 {
			stats.Failed++
			errs = append(errs, fmt.Errorf("awaken uid %d: %w", m.UID, err))
			continue
		}
		stats.Awakened++
	}
	return stats, errors.Join(errs...)
}

func extractRefIDs(th ThreadHeaders) map[string]bool {
	refs := map[string]bool{}
	add := func(raw string) {
		tokens := strings.Fields(raw)
		for i := range tokens {
			norm := strings.ToLower(strings.Trim(strings.TrimSpace(tokens[i]), "<>"))
			if norm != "" {
				refs[norm] = true
			}
		}
	}
	add(th.InReplyTo)
	add(th.References)
	return refs
}

func matchesThread(incConv []byte, incRefs map[string]bool, candConv []byte, candTh ThreadHeaders) bool {
	if len(incConv) == 16 && bytes.Equal(incConv, candConv) {
		return true
	}
	candMID := strings.ToLower(strings.Trim(strings.TrimSpace(candTh.MessageID), "<>"))
	if candMID != "" && incRefs[candMID] {
		return true
	}
	for k := range extractRefIDs(candTh) {
		if incRefs[k] {
			return true
		}
	}
	return false
}

func (s *Store) collectMatchingSnoozedUIDs(snoozed []MessageInfo, incoming MessageInfo) ([]uint32, error) {
	ids := make([]int64, 0, len(snoozed)+1)
	ids = append(ids, incoming.ID)
	for i := range snoozed {
		ids = append(ids, snoozed[i].ID)
	}
	threading, err := s.ConversationThreading(ids)
	if err != nil {
		return nil, err
	}
	incTh := threading[incoming.ID]
	incConv := conversation.Resolve(incTh.ConversationID, incTh.References, incTh.InReplyTo, incTh.MessageID, incoming.Subject)
	incRefs := extractRefIDs(incTh)
	if incMID := strings.ToLower(strings.Trim(strings.TrimSpace(incTh.MessageID), "<>")); incMID != "" {
		incRefs[incMID] = true
	}
	var toWake []uint32
	for i := range snoozed {
		m := snoozed[i]
		candTh := threading[m.ID]
		candConv := conversation.Resolve(candTh.ConversationID, candTh.References, candTh.InReplyTo, candTh.MessageID, m.Subject)
		if matchesThread(incConv, incRefs, candConv, candTh) {
			toWake = append(toWake, m.UID)
		}
	}
	slices.Sort(toWake)
	return toWake, nil
}

// AwakenSnoozedThread awakens any snoozed message belonging to the same thread as
// incoming when a new reply arrives.
func (s *Store) AwakenSnoozedThread(incoming MessageInfo, now time.Time) (int, error) {
	snoozed, err := s.ListMessages(int64(mapi.PrivateFIDSnoozed))
	if err != nil || len(snoozed) == 0 {
		return 0, err
	}
	toWake, err := s.collectMatchingSnoozedUIDs(snoozed, incoming)
	if err != nil {
		return 0, err
	}
	awakened := 0
	for i := range toWake {
		woken, dstFID, err := s.UnsnoozeMessage(toWake[i], true, now)
		if err != nil {
			return awakened, err
		}
		if woken.UID == 0 || dstFID == 0 {
			return awakened, fmt.Errorf("unexpected empty unsnooze result for uid %d", toWake[i])
		}
		awakened++
	}
	return awakened, nil
}
