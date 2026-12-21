package objectstore

import (
	"encoding/binary"
	"errors"
	"time"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
	"hermex/internal/oxcmail"
)

// SearchFolderDefInfo describes one persistent IPM.Microsoft.WunderBar.SFInfo
// search folder definition stored in Common Views.
type SearchFolderDefInfo struct {
	MessageID  int64
	ID         mapi.GUID
	Tag        uint32
	TemplateID int32
	Name       string
	LastUsed   int32
	Expiration int32
	EfpFlags   int32
	Definition oxcfg.SearchFolderDefinition
}

// FolderLongTermEntryID builds a long-term folder EntryID bound to this store's
// replica GUID ([MS-OXCDATA] 2.2.4.1).
func (s *Store) FolderLongTermEntryID(fid int64) ([]byte, error) {
	guid, err := s.StoreGUID()
	if err != nil {
		return nil, err
	}
	eidType := mapi.EitLTPrivateFolder
	if s.IsPublic() {
		eidType = mapi.EitLTPublicFolder
	}
	p := ext.NewPush(0)
	p.FolderEntryID(mapi.FolderEntryID{
		ProviderUID:  guid.Flat(),
		EIDType:      eidType,
		FolderDBGUID: guid,
		FolderGC:     mapi.ValueToGC(uint64(fid)), // #nosec G115 -- non-negative folder id
	})
	return p.Bytes(), nil
}

// ParseFolderLongTermEntryID extracts the local folder id from raw when it is a
// long-term folder EntryID belonging to this store.
func (s *Store) ParseFolderLongTermEntryID(raw []byte) (int64, bool) {
	guid, err := s.StoreGUID()
	if err != nil || len(raw) == 0 {
		return 0, false
	}
	fe, err := ext.NewPull(raw, 0).FolderEntryID()
	if err != nil || fe.FolderDBGUID != guid {
		return 0, false
	}
	fid := int64(mapi.GCToValue(fe.FolderGC)) // #nosec G115 -- 48-bit global counter fits int64
	if fid <= 0 {
		return 0, false
	}
	return fid, true
}

// SyncSearchFolderDefinition updates the search folder container's
// PidTagExtendedFolderFlags and creates or updates its matching
// IPM.Microsoft.WunderBar.SFInfo FAI definition message in Common Views
// ([MS-OXOSRCH] 2.2.4 and 3.1.4).
func (s *Store) SyncSearchFolderDefinition(fid int64) error {
	if err := s.requireSearchFolder(fid); err != nil {
		return err
	}
	name, err := s.folderDisplayName(fid)
	if err != nil {
		return err
	}
	criteria, _, err := s.GetSearchCriteria(fid)
	if err != nil {
		return err
	}
	extFlags, err := s.loadExtendedFolderFlags(fid)
	if err != nil {
		return err
	}
	guid := extFlags.SearchFolderID
	if !extFlags.HasSearchFolderID {
		guid, err = randomGUID()
		if err != nil {
			return err
		}
		extFlags.HasSearchFolderID = true
		extFlags.SearchFolderID = guid
	}
	tag := nextSearchFolderTag(extFlags.SearchFolderTag)
	extFlags.HasSearchFolderTag = true
	extFlags.SearchFolderTag = tag
	if !extFlags.HasExtendedFlags {
		extFlags.HasExtendedFlags = true
		extFlags.ExtendedFlags = oxcfg.ExtFolderDisplayUnread
	}
	if err := s.saveExtendedFolderFlags(fid, extFlags); err != nil {
		return err
	}
	return s.upsertSFInfoMessage(name, guid, tag, criteria)
}

// DeleteSearchFolderDefinition removes the IPM.Microsoft.WunderBar.SFInfo FAI
// definition matching fid's SearchFolderID GUID from Common Views.
func (s *Store) DeleteSearchFolderDefinition(fid int64) error {
	extFlags, err := s.loadExtendedFolderFlags(fid)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if !extFlags.HasSearchFolderID {
		return nil
	}
	msgID, ok, err := s.findSFInfoByGUID(extFlags.SearchFolderID)
	if err != nil || !ok {
		return err
	}
	return s.DeleteObject(msgID)
}

// ListSearchFolderDefinitions returns all valid IPM.Microsoft.WunderBar.SFInfo
// FAI definition messages stored in Common Views.
func (s *Store) ListSearchFolderDefinitions() ([]SearchFolderDefInfo, error) {
	ids, err := s.FindAssociatedMessagesByClass(int64(mapi.PrivateFIDCommonViews), oxcfg.SearchFolderDefClass)
	if err != nil {
		return nil, err
	}
	out := make([]SearchFolderDefInfo, 0, len(ids))
	for _, id := range ids {
		info, ok := s.readSFInfoMessage(id)
		if ok {
			out = append(out, info)
		}
	}
	return out, nil
}

// MaterializeSearchFolderDefinitions ensures every persistent
// IPM.Microsoft.WunderBar.SFInfo definition in Common Views with usable criteria
// has an active search folder container under Finder with matching GUID and tag.
func (s *Store) MaterializeSearchFolderDefinitions() error {
	defs, err := s.ListSearchFolderDefinitions()
	if err != nil {
		return err
	}
	byGUID, err := s.finderSearchFoldersByGUID()
	if err != nil {
		return err
	}
	for i := range defs {
		d := defs[i]
		if existing, exists := byGUID[d.ID]; exists {
			if err := s.reconcileSFContainer(existing, d); err != nil {
				return err
			}
			continue
		}
		if err := s.materializeNewSFContainer(d); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) materializeNewSFContainer(d SearchFolderDefInfo) error {
	if d.Definition.Restriction == nil || d.Name == "" {
		return nil
	}
	scope := s.resolveSFScope(d.Definition.FolderList2)
	if len(scope) == 0 {
		return nil
	}
	fid, err := s.CreateSearchFolder(int64(mapi.PrivateFIDFinder), d.Name)
	if err != nil {
		return err
	}
	flags := mapi.SearchRestart | mapi.SearchShallow
	if d.Definition.DeepSearch {
		flags = mapi.SearchRestart | mapi.SearchRecursive
	}
	if err := s.SetSearchCriteria(fid, SearchCriteria{Restriction: d.Definition.Restriction, Scope: scope, Flags: flags}); err != nil {
		return errors.Join(err, s.DeleteFolder(fid))
	}
	return s.saveExtendedFolderFlags(fid, oxcfg.ExtendedFolderFlags{
		HasExtendedFlags:   true,
		ExtendedFlags:      oxcfg.ExtFolderDisplayUnread,
		HasSearchFolderID:  true,
		SearchFolderID:     d.ID,
		HasSearchFolderTag: true,
		SearchFolderTag:    d.Tag,
	})
}

func (s *Store) reconcileSFContainer(fid int64, d SearchFolderDefInfo) error {
	ef, err := s.loadExtendedFolderFlags(fid)
	if err != nil {
		return err
	}
	if ef.HasSearchFolderTag && ef.SearchFolderTag == d.Tag {
		return nil
	}
	if err := s.applySFName(fid, d.Name); err != nil {
		return err
	}
	if err := s.applySFCriteria(fid, d.Definition); err != nil {
		return err
	}
	ef.HasSearchFolderID = true
	ef.SearchFolderID = d.ID
	ef.HasSearchFolderTag = true
	ef.SearchFolderTag = d.Tag
	return s.saveExtendedFolderFlags(fid, ef)
}

func (s *Store) applySFName(fid int64, name string) error {
	if name == "" {
		return nil
	}
	err := s.SetFolderName(fid, name)
	if errors.Is(err, ErrFolderExists) {
		return nil
	}
	return err
}

func (s *Store) applySFCriteria(fid int64, def oxcfg.SearchFolderDefinition) error {
	if def.Restriction == nil {
		return nil
	}
	scope := s.resolveSFScope(def.FolderList2)
	if len(scope) == 0 {
		return nil
	}
	flags := mapi.SearchRestart | mapi.SearchShallow
	if def.DeepSearch {
		flags = mapi.SearchRestart | mapi.SearchRecursive
	}
	return s.SetSearchCriteria(fid, SearchCriteria{Restriction: def.Restriction, Scope: scope, Flags: flags})
}

func (s *Store) resolveSFScope(entries [][]byte) []int64 {
	var scope []int64
	for i := range entries {
		fid, ok := s.ParseFolderLongTermEntryID(entries[i])
		if ok {
			exists, err := s.FolderExists(fid)
			if err == nil && exists {
				scope = append(scope, fid)
			}
		}
	}
	if len(scope) > 0 {
		return scope
	}
	return []int64{int64(mapi.PrivateFIDInbox), int64(mapi.PrivateFIDSentItems), int64(mapi.PrivateFIDArchive)}
}

func (s *Store) finderSearchFoldersByGUID() (map[mapi.GUID]int64, error) {
	children, err := s.SearchFolderChildren(int64(mapi.PrivateFIDFinder))
	if err != nil {
		return nil, err
	}
	out := make(map[mapi.GUID]int64, len(children))
	for i := range children {
		ef, eErr := s.loadExtendedFolderFlags(children[i].ID)
		if eErr == nil && ef.HasSearchFolderID {
			out[ef.SearchFolderID] = children[i].ID
		}
	}
	return out, nil
}

func (s *Store) upsertSFInfoMessage(name string, guid mapi.GUID, tag uint32, c SearchCriteria) error {
	defBlob, storageType, err := s.buildSearchFolderDefBlob(c)
	if err != nil {
		return err
	}
	nowMin := oxcfg.MinutesSince1601(time.Now())
	props := mapi.PropertyValues{
		{Tag: mapi.PrDisplayName, Value: name},
		{Tag: mapi.PrSearchFolderID, Value: guidBytesLE(guid)},
		// #nosec G115 -- wire PtypInteger32 carries the 32-bit tag bits
		{Tag: mapi.PrSearchFolderTag, Value: int32(tag)},
		{Tag: mapi.PrSearchFolderTemplateID, Value: oxcfg.SearchFolderTemplateCustom},
		{Tag: mapi.PrSearchFolderLastUsed, Value: nowMin},
		{Tag: mapi.PrSearchFolderExpiration, Value: nowMin},
		// #nosec G115 -- wire PtypInteger32 carries storage flags
		{Tag: mapi.PrSearchFolderStorageType, Value: int32(storageType)},
		{Tag: mapi.PrSearchFolderEfpFlags, Value: int32(oxcfg.ExtFolderDisplayUnread)},
		{Tag: mapi.PrSearchFolderDefinition, Value: defBlob},
	}
	msgID, found, err := s.findSFInfoByGUID(guid)
	if err != nil {
		return err
	}
	if found {
		return s.SetMessageProperties(msgID, props)
	}
	props.Set(mapi.PrMessageClass, oxcfg.SearchFolderDefClass)
	props.Set(mapi.PrSubject, name)
	props.Set(mapi.PrAssociated, true)
	_, err = s.CreateMessage(int64(mapi.PrivateFIDCommonViews), &oxcmail.Message{Props: props})
	return err
}

func (s *Store) buildSearchFolderDefBlob(c SearchCriteria) ([]byte, uint32, error) {
	entries := make([][]byte, 0, len(c.Scope))
	for _, fid := range c.Scope {
		eid, err := s.FolderLongTermEntryID(fid)
		if err != nil {
			return nil, 0, err
		}
		entries = append(entries, eid)
	}
	st := uint32(0)
	if len(entries) > 0 {
		st |= oxcfg.SFStorageFlagB
	}
	if c.Restriction != nil {
		st |= oxcfg.SFStorageFlagE
	}
	def := oxcfg.SearchFolderDefinition{
		Version:     oxcfg.SearchFolderDefVersion,
		StorageType: st,
		DeepSearch:  c.Flags&mapi.SearchRecursive != 0,
		FolderList2: entries,
		Restriction: c.Restriction,
	}
	blob, err := oxcfg.EncodeSearchFolderDef(def)
	return blob, st, err
}

func (s *Store) findSFInfoByGUID(guid mapi.GUID) (int64, bool, error) {
	ids, err := s.FindAssociatedMessagesByClass(int64(mapi.PrivateFIDCommonViews), oxcfg.SearchFolderDefClass)
	if err != nil {
		return 0, false, err
	}
	want := guidBytesLE(guid)
	for _, id := range ids {
		props, pErr := s.GetMessageProperties(id, mapi.PrSearchFolderID)
		if pErr != nil {
			continue
		}
		raw, ok := props.Get(mapi.PrSearchFolderID)
		b, isBytes := raw.([]byte)
		if ok && isBytes && len(b) == 16 && string(b) == string(want) {
			return id, true, nil
		}
	}
	return 0, false, nil
}

func (s *Store) readSFInfoMessage(id int64) (SearchFolderDefInfo, bool) {
	props, err := s.GetMessageProperties(id,
		mapi.PrDisplayName, mapi.PrSubject, mapi.PrSearchFolderID,
		mapi.PrSearchFolderTag, mapi.PrSearchFolderTemplateID,
		mapi.PrSearchFolderLastUsed, mapi.PrSearchFolderExpiration,
		mapi.PrSearchFolderEfpFlags, mapi.PrSearchFolderDefinition)
	if err != nil {
		return SearchFolderDefInfo{}, false
	}
	rawGUID := faiStreamBytes(props, mapi.PrSearchFolderID)
	if len(rawGUID) != 16 {
		return SearchFolderDefInfo{}, false
	}
	info := SearchFolderDefInfo{
		MessageID:  id,
		ID:         decodeGUIDBytesLE(rawGUID),
		Tag:        uint32(propOr[int32](props, mapi.PrSearchFolderTag, 0)), // #nosec G115 -- 32-bit wire tag
		TemplateID: propOr[int32](props, mapi.PrSearchFolderTemplateID, 0),
		Name:       firstNonEmpty(propOr(props, mapi.PrDisplayName, ""), propOr(props, mapi.PrSubject, "")),
		LastUsed:   propOr[int32](props, mapi.PrSearchFolderLastUsed, 0),
		Expiration: propOr[int32](props, mapi.PrSearchFolderExpiration, 0),
		EfpFlags:   propOr[int32](props, mapi.PrSearchFolderEfpFlags, 0),
	}
	if defBytes := faiStreamBytes(props, mapi.PrSearchFolderDefinition); len(defBytes) > 0 {
		def, dErr := oxcfg.DecodeSearchFolderDef(defBytes)
		if dErr == nil {
			info.Definition = def
		}
	}
	return info, true
}

func (s *Store) loadExtendedFolderFlags(fid int64) (oxcfg.ExtendedFolderFlags, error) {
	props, err := s.GetFolderProperties(fid, mapi.PrExtendedFolderFlags)
	if err != nil {
		return oxcfg.ExtendedFolderFlags{}, err
	}
	raw := faiStreamBytes(props, mapi.PrExtendedFolderFlags)
	if len(raw) == 0 {
		return oxcfg.ExtendedFolderFlags{}, nil
	}
	return oxcfg.DecodeExtendedFolderFlags(raw)
}

func (s *Store) saveExtendedFolderFlags(fid int64, ef oxcfg.ExtendedFolderFlags) error {
	raw, err := oxcfg.EncodeExtendedFolderFlags(ef)
	if err != nil {
		return err
	}
	return s.SetFolderProperties(fid, mapi.PropertyValues{
		{Tag: mapi.PrExtendedFolderFlags, Value: raw},
	})
}

func nextSearchFolderTag(cur uint32) uint32 {
	if cur == 0 {
		return 1
	}
	return cur + 1
}

func guidBytesLE(g mapi.GUID) []byte {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:4], g.Data1)
	binary.LittleEndian.PutUint16(b[4:6], g.Data2)
	binary.LittleEndian.PutUint16(b[6:8], g.Data3)
	copy(b[8:16], g.Data4[:])
	return b[:]
}

func decodeGUIDBytesLE(b []byte) mapi.GUID {
	var g mapi.GUID
	g.Data1 = binary.LittleEndian.Uint32(b[0:4])
	g.Data2 = binary.LittleEndian.Uint16(b[4:6])
	g.Data3 = binary.LittleEndian.Uint16(b[6:8])
	copy(g.Data4[:], b[8:16])
	return g
}
