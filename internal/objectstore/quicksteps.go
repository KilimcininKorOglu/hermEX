package objectstore

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

// QuickStepRunResult reports the outcome of running a Quick Step on messages.
type QuickStepRunResult struct {
	Processed      int    `json:"processed"`
	MovedTo        string `json:"moved_to,omitempty"`
	DraftMessageID int64  `json:"draft_message_id,omitempty"`
	DraftUID       uint32 `json:"draft_uid,omitempty"`
}

// EnsureQuickStepFolder locates or creates the hidden "Quick Step Settings"
// folder and records its long-term EntryID under RSF_PID_COMBINED_ACTIONS
// (0x8007) in the store's PidTagAdditionalRenEntryIdsEx property.
func (s *Store) EnsureQuickStepFolder() (int64, error) {
	if fid, ok := s.findQuickStepFolderFromRen(); ok {
		return fid, nil
	}
	parent := s.ipmSubtree()
	fid, ok, err := s.FolderByName(&parent, oxcfg.QuickStepFolderName)
	if err != nil {
		return 0, err
	}
	if !ok {
		fid, err = s.CreateFolder(&parent, oxcfg.QuickStepFolderName)
		if err != nil {
			return 0, err
		}
		if err := s.SetFolderProperties(fid, mapi.PropertyValues{
			{Tag: mapi.PrContainerClass, Value: "IPF.Configuration"},
			{Tag: mapi.PrAttrHidden, Value: true},
		}); err != nil {
			return 0, err
		}
	}
	if err := s.saveQuickStepFolderRen(fid); err != nil {
		return 0, err
	}
	return fid, nil
}

func (s *Store) findQuickStepFolderFromRen() (int64, bool) {
	props, err := s.GetStoreProperties(mapi.PrAdditionalRenEntryIdsEx)
	if err != nil {
		return 0, false
	}
	raw := faiStreamBytes(props, mapi.PrAdditionalRenEntryIdsEx)
	if len(raw) == 0 {
		return 0, false
	}
	blocks, err := oxcfg.DecodeAdditionalRenEntryIdsEx(raw)
	if err != nil {
		return 0, false
	}
	eid, ok := oxcfg.FindAdditionalRenEntryID(blocks, oxcfg.RenPersistCombinedActions)
	if !ok {
		return 0, false
	}
	fid, ok := s.ParseFolderLongTermEntryID(eid)
	if !ok {
		return 0, false
	}
	exists, err := s.FolderExists(fid)
	if err != nil || !exists {
		return 0, false
	}
	return fid, true
}

func (s *Store) saveQuickStepFolderRen(fid int64) error {
	eid, err := s.FolderLongTermEntryID(fid)
	if err != nil {
		return err
	}
	blocks, err := s.loadRenBlocks()
	if err != nil {
		return err
	}
	blocks = oxcfg.UpsertAdditionalRenEntryID(blocks, oxcfg.RenPersistCombinedActions, eid)
	raw, err := oxcfg.EncodeAdditionalRenEntryIdsEx(blocks)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{
		{Tag: mapi.PrAdditionalRenEntryIdsEx, Value: raw},
	})
}

func (s *Store) loadRenBlocks() ([]oxcfg.RenPersistBlock, error) {
	props, err := s.GetStoreProperties(mapi.PrAdditionalRenEntryIdsEx)
	if err != nil {
		return nil, err
	}
	raw := faiStreamBytes(props, mapi.PrAdditionalRenEntryIdsEx)
	if len(raw) == 0 {
		return nil, nil
	}
	blocks, err := oxcfg.DecodeAdditionalRenEntryIdsEx(raw)
	if err != nil {
		return nil, err
	}
	return blocks, nil
}

// BuildAdditionalRenEntryIdsEx merges stored PersistData blocks with the
// special folder EntryIDs for Conversation Action Settings (0x8006),
// Quick Step Settings (0x8007), IM Contacts List (0x800A), and Quick Contacts
// (0x800B), preserving any unknown blocks written by Outlook.
func (s *Store) BuildAdditionalRenEntryIdsEx() ([]byte, error) {
	blocks, err := s.loadRenBlocks()
	if err != nil {
		blocks = nil
	}
	pairs := []struct {
		pid uint16
		fid int64
	}{
		{oxcfg.RenPersistConvActions, int64(mapi.PrivateFIDConversationActionSettings)},
		{oxcfg.RenPersistIMContacts, int64(mapi.PrivateFIDIMContactList)},
		{oxcfg.RenPersistQuickContacts, int64(mapi.PrivateFIDQuickContacts)},
	}
	for i := range pairs {
		p := pairs[i]
		exists, eErr := s.FolderExists(p.fid)
		if eErr != nil || !exists {
			continue
		}
		if _, has := oxcfg.FindAdditionalRenEntryID(blocks, p.pid); has {
			continue
		}
		eid, idErr := s.FolderLongTermEntryID(p.fid)
		if idErr == nil {
			blocks = oxcfg.UpsertAdditionalRenEntryID(blocks, p.pid, eid)
		}
	}
	if qsFID, ok := s.findQuickStepFolderFromRen(); ok {
		eid, idErr := s.FolderLongTermEntryID(qsFID)
		if idErr == nil {
			blocks = oxcfg.UpsertAdditionalRenEntryID(blocks, oxcfg.RenPersistCombinedActions, eid)
		}
	}
	return oxcfg.EncodeAdditionalRenEntryIdsEx(blocks)
}

// ListQuickSteps returns all IPM.Microsoft.CustomAction Quick Steps sorted by
// Ordinal then message id.
func (s *Store) ListQuickSteps() ([]oxcfg.QuickStep, error) {
	fid, err := s.EnsureQuickStepFolder()
	if err != nil {
		return nil, err
	}
	ids, err := s.FindAssociatedMessagesByClass(fid, oxcfg.QuickStepMessageClass)
	if err != nil {
		return nil, err
	}
	out := make([]oxcfg.QuickStep, 0, len(ids))
	for _, id := range ids {
		qs, ok := s.readQuickStepMessage(id)
		if ok {
			out = append(out, qs)
		}
	}
	slices.SortFunc(out, func(a, b oxcfg.QuickStep) int {
		if a.Ordinal != b.Ordinal {
			return a.Ordinal - b.Ordinal
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

func (s *Store) readQuickStepMessage(id int64) (oxcfg.QuickStep, bool) {
	props, err := s.GetMessageProperties(id, mapi.PrSubject, mapi.PrRoamingXmlStream)
	if err != nil {
		return oxcfg.QuickStep{}, false
	}
	raw := faiStreamBytes(props, mapi.PrRoamingXmlStream)
	if len(raw) == 0 {
		return oxcfg.QuickStep{}, false
	}
	qs, err := oxcfg.DecodeQuickStepXML(raw)
	if err != nil {
		return oxcfg.QuickStep{}, false
	}
	qs.ID = id
	if qs.Name == "" {
		qs.Name = propOr(props, mapi.PrSubject, "")
	}
	for i := range qs.Actions {
		s.hydrateQuickStepFolderSlug(&qs.Actions[i])
	}
	return qs, true
}

func (s *Store) hydrateQuickStepFolderSlug(a *oxcfg.QuickStepAction) {
	if a.FolderSlug != "" || a.FolderEntryIDHex == "" {
		return
	}
	raw, err := hex.DecodeString(a.FolderEntryIDHex)
	if err != nil {
		return
	}
	fid, ok := s.ParseFolderLongTermEntryID(raw)
	if !ok {
		return
	}
	if slug, known := builtinFolderSlugs[fid]; known {
		a.FolderSlug = slug
	}
}

func (s *Store) resolveQuickStepFolderEntryID(a *oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool)) {
	if a.FolderEntryIDHex != "" || a.FolderSlug == "" || resolveSlug == nil {
		return
	}
	fid, ok := resolveSlug(a.FolderSlug)
	if !ok {
		return
	}
	eid, err := s.FolderLongTermEntryID(fid)
	if err == nil {
		a.FolderEntryIDHex = hex.EncodeToString(eid)
	}
}

// CreateQuickStep persists a new IPM.Microsoft.CustomAction FAI item inside the
// Quick Step Settings folder.
func (s *Store) CreateQuickStep(qs oxcfg.QuickStep, resolveSlug func(string) (int64, bool)) (oxcfg.QuickStep, error) {
	fid, err := s.EnsureQuickStepFolder()
	if err != nil {
		return oxcfg.QuickStep{}, err
	}
	for i := range qs.Actions {
		s.resolveQuickStepFolderEntryID(&qs.Actions[i], resolveSlug)
	}
	raw, err := oxcfg.EncodeQuickStepXML(qs)
	if err != nil {
		return oxcfg.QuickStep{}, err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, oxcfg.QuickStepMessageClass)
	props.Set(mapi.PrSubject, qs.Name)
	props.Set(mapi.PrAssociated, true)
	props.Set(mapi.PrRoamingDatatypes, int32(mapi.RoamingDatatypeXML))
	props.Set(mapi.PrRoamingXmlStream, raw)
	id, err := s.CreateMessage(fid, &oxcmail.Message{Props: props})
	if err != nil {
		return oxcfg.QuickStep{}, err
	}
	qs.ID = id
	return qs, nil
}

// UpdateQuickStep replaces a Quick Step's definition while preserving unknown
// XML attributes, child nodes, and unrelated MAPI properties written by Outlook.
func (s *Store) UpdateQuickStep(id int64, qs oxcfg.QuickStep, resolveSlug func(string) (int64, bool)) (oxcfg.QuickStep, error) {
	if err := s.requireQuickStep(id); err != nil {
		return oxcfg.QuickStep{}, err
	}
	if existing, ok := s.readQuickStepMessage(id); ok {
		qs.OtherAttrs = existing.OtherAttrs
		qs.ExtraNodes = existing.ExtraNodes
		if qs.Version == "" {
			qs.Version = existing.Version
		}
	}
	for i := range qs.Actions {
		s.resolveQuickStepFolderEntryID(&qs.Actions[i], resolveSlug)
	}
	raw, err := oxcfg.EncodeQuickStepXML(qs)
	if err != nil {
		return oxcfg.QuickStep{}, err
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrSubject, qs.Name)
	props.Set(mapi.PrRoamingDatatypes, int32(mapi.RoamingDatatypeXML))
	props.Set(mapi.PrRoamingXmlStream, raw)
	if err := s.SetMessageProperties(id, props); err != nil {
		return oxcfg.QuickStep{}, err
	}
	qs.ID = id
	return qs, nil
}

// DeleteQuickStep deletes the IPM.Microsoft.CustomAction FAI item with id.
func (s *Store) DeleteQuickStep(id int64) error {
	if err := s.requireQuickStep(id); err != nil {
		return err
	}
	return s.DeleteObject(id)
}

func (s *Store) requireQuickStep(id int64) error {
	fid, err := s.EnsureQuickStepFolder()
	if err != nil {
		return err
	}
	ids, err := s.FindAssociatedMessagesByClass(fid, oxcfg.QuickStepMessageClass)
	if err != nil {
		return err
	}
	if !slices.Contains(ids, id) {
		return ErrNotFound
	}
	return nil
}

// ExecuteQuickStep applies a Quick Step's action chain to messageIDs. For reply
// or forward actions it creates a prefilled draft in Drafts and reports its id.
func (s *Store) ExecuteQuickStep(stepID int64, messageIDs []int64, resolveSlug func(string) (int64, bool)) (QuickStepRunResult, error) {
	if err := s.requireQuickStep(stepID); err != nil {
		return QuickStepRunResult{}, err
	}
	qs, ok := s.readQuickStepMessage(stepID)
	if !ok {
		return QuickStepRunResult{}, ErrNotFound
	}
	var res QuickStepRunResult
	for _, mid := range messageIDs {
		curID := mid
		for i := range qs.Actions {
			nextID, err := s.applyQuickStepAction(&res, curID, qs.Actions[i], resolveSlug)
			if err != nil {
				return res, err
			}
			curID = nextID
		}
		res.Processed++
	}
	return res, nil
}

func (s *Store) applyQuickStepAction(res *QuickStepRunResult, msgID int64, act oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool)) (int64, error) {
	if handled, err := s.applyQuickStepStateAction(msgID, act); handled {
		return msgID, err
	}
	return s.applyQuickStepRoutingAction(res, msgID, act, resolveSlug)
}

func (s *Store) applyQuickStepStateAction(msgID int64, act oxcfg.QuickStepAction) (bool, error) {
	switch act.Type {
	case oxcfg.QuickStepMarkRead:
		return true, s.setQuickStepRead(msgID, true)
	case oxcfg.QuickStepMarkUnread:
		return true, s.setQuickStepRead(msgID, false)
	case oxcfg.QuickStepFlag:
		status := act.FlagStatus
		if status == 0 {
			status = FlagStatusFlagged
		}
		return true, s.SetFollowupFlag(msgID, FollowupFlag{Status: status, Color: FlagColorRed})
	case oxcfg.QuickStepClearFlag:
		return true, s.SetFollowupFlag(msgID, FollowupFlag{Status: FlagStatusNone, Color: FlagColorClear})
	case oxcfg.QuickStepCategorize:
		return true, s.addQuickStepCategories(msgID, act.Categories)
	default:
		return false, nil
	}
}

func (s *Store) applyQuickStepRoutingAction(res *QuickStepRunResult, msgID int64, act oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool)) (int64, error) {
	switch act.Type {
	case oxcfg.QuickStepMove:
		return s.moveOrArchiveQuickStep(res, msgID, act, resolveSlug, false)
	case oxcfg.QuickStepArchive:
		return s.moveOrArchiveQuickStep(res, msgID, act, resolveSlug, true)
	case oxcfg.QuickStepCopy:
		return msgID, s.copyQuickStepMessage(msgID, act, resolveSlug)
	case oxcfg.QuickStepDelete:
		res.MovedTo = "trash"
		return msgID, s.SoftDeleteObject(msgID)
	case oxcfg.QuickStepReply, oxcfg.QuickStepForward:
		return msgID, s.createQuickStepDraft(res, msgID, act)
	default:
		return msgID, fmt.Errorf("objectstore: unsupported quick step action %q", act.Type)
	}
}

func (s *Store) setQuickStepRead(msgID int64, read bool) error {
	fid, uid, err := s.indexLocation(msgID)
	if err != nil {
		return err
	}
	flags, err := s.MessageFlags(fid, uid)
	if err != nil {
		return err
	}
	if read {
		flags |= FlagSeen
	} else {
		flags &^= FlagSeen
	}
	return s.SetMessageFlags(fid, uid, flags)
}

func (s *Store) addQuickStepCategories(msgID int64, added []string) error {
	cur, err := s.GetCategories(msgID)
	if err != nil {
		return err
	}
	return s.SetCategories(msgID, mergeCategoryLists(cur, added))
}

func (s *Store) resolveActionTargetFID(act oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool), archive bool) (int64, string, error) {
	if archive {
		return int64(mapi.PrivateFIDArchive), "archive", nil
	}
	if act.FolderEntryIDHex != "" {
		raw, err := hex.DecodeString(act.FolderEntryIDHex)
		if err == nil {
			if fid, ok := s.ParseFolderLongTermEntryID(raw); ok {
				slug := builtinFolderSlugs[fid]
				return fid, slug, nil
			}
		}
	}
	if act.FolderSlug != "" && resolveSlug != nil {
		if fid, ok := resolveSlug(act.FolderSlug); ok {
			return fid, act.FolderSlug, nil
		}
	}
	return 0, "", ErrNotFound
}

func (s *Store) moveOrArchiveQuickStep(res *QuickStepRunResult, msgID int64, act oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool), archive bool) (int64, error) {
	dst, slug, err := s.resolveActionTargetFID(act, resolveSlug, archive)
	if err != nil {
		return msgID, err
	}
	src, uid, err := s.indexLocation(msgID)
	if err != nil {
		return msgID, err
	}
	if src == dst {
		res.MovedTo = slug
		return msgID, nil
	}
	info, err := s.MoveMessage(src, uid, dst)
	if err != nil {
		return msgID, err
	}
	res.MovedTo = slug
	return info.ID, nil
}

func (s *Store) copyQuickStepMessage(msgID int64, act oxcfg.QuickStepAction, resolveSlug func(string) (int64, bool)) error {
	dst, _, err := s.resolveActionTargetFID(act, resolveSlug, false)
	if err != nil {
		return err
	}
	src, uid, err := s.indexLocation(msgID)
	if err != nil {
		return err
	}
	info, err := s.CopyMessage(src, uid, dst)
	if err != nil || info.ID == 0 {
		return err
	}
	return nil
}

func (s *Store) createQuickStepDraft(res *QuickStepRunResult, msgID int64, act oxcfg.QuickStepAction) error {
	if res.DraftMessageID != 0 {
		return nil
	}
	orig, err := s.OpenMessage(msgID)
	if err != nil {
		return err
	}
	subj := buildQuickStepDraftSubject(act, propOr(orig.Props, mapi.PrSubject, ""))
	body := buildQuickStepDraftBody(act, propOr(orig.Props, mapi.PrBody, ""))
	var props mapi.PropertyValues
	props.Set(mapi.PrMessageClass, "IPM.Note")
	props.Set(mapi.PrMessageFlags, int32(mapi.MsgFlagUnsent))
	props.Set(mapi.PrSubject, subj)
	props.Set(mapi.PrBody, body)
	props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(time.Now().UTC()))
	if act.Type == oxcfg.QuickStepReply {
		if midHdr, ok := stringProp(orig.Props, mapi.PrInternetMessageID); ok && midHdr != "" {
			props.Set(mapi.PrInReplyToID, midHdr)
			props.Set(mapi.PrInternetReferences, midHdr)
		}
	}
	draft := &oxcmail.Message{
		Props:      props,
		Recipients: buildQuickStepDraftRecipients(act, orig.Props),
	}
	raw, err := oxcmail.Export(draft, s.ExportOptions())
	if err != nil {
		return err
	}
	info, err := s.AppendMessage(int64(mapi.PrivateFIDDraft), raw, time.Now().UTC(), FlagDraft)
	if err != nil {
		return err
	}
	res.DraftMessageID = info.ID
	res.DraftUID = info.UID
	return nil
}

func buildQuickStepDraftSubject(act oxcfg.QuickStepAction, origSubj string) string {
	if strings.TrimSpace(act.Subject) != "" {
		return act.Subject
	}
	prefix := "Fwd: "
	if act.Type == oxcfg.QuickStepReply {
		prefix = "Re: "
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(origSubj)), strings.ToLower(strings.TrimSpace(prefix))) {
		return origSubj
	}
	return prefix + origSubj
}

func buildQuickStepDraftBody(act oxcfg.QuickStepAction, origBody string) string {
	if strings.TrimSpace(origBody) == "" {
		return act.Body
	}
	if strings.TrimSpace(act.Body) == "" {
		return "\n\n" + origBody
	}
	return act.Body + "\n\n" + origBody
}

func buildQuickStepDraftRecipients(act oxcfg.QuickStepAction, origProps mapi.PropertyValues) []mapi.PropertyValues {
	addrs := act.Recipients
	if len(addrs) == 0 && act.Type == oxcfg.QuickStepReply {
		if from, ok := stringProp(origProps, mapi.PrSenderSmtpAddress); ok && strings.TrimSpace(from) != "" {
			addrs = []string{strings.TrimSpace(from)}
		}
	}
	out := make([]mapi.PropertyValues, 0, len(addrs))
	for _, addr := range addrs {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			continue
		}
		var bag mapi.PropertyValues
		bag.Set(mapi.PrRecipientType, int32(mapi.RecipTo))
		bag.Set(mapi.PrAddrType, "SMTP")
		bag.Set(mapi.PrEmailAddress, trimmed)
		bag.Set(mapi.PrSmtpAddress, trimmed)
		bag.Set(mapi.PrDisplayName, trimmed)
		out = append(out, bag)
	}
	return out
}

func (s *Store) indexLocation(messageID int64) (int64, uint32, error) {
	var fid int64
	var uid uint32
	err := s.idxdb.QueryRow(`SELECT folder_id, uid FROM messages WHERE message_id=?`, messageID).Scan(&fid, &uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrNotFound
	}
	return fid, uid, err
}
