package ews

import (
	"encoding/json"
	"strconv"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// ewsState is the whole mailbox's EWS sync state, persisted as JSON in the
// store-root PrEwsSyncState property. It mirrors the ActiveSync state store: one
// blob per mailbox, no dedicated table.
type ewsState struct {
	HierarchyState   string                      `json:"hierarchyState,omitempty"`
	HierarchyFolders []int64                     `json:"hierarchyFolders,omitempty"`
	Folders          map[string]*folderItemState `json:"folders,omitempty"`
}

// folderItemState is one folder's item sync state for SyncFolderItems: the
// current sync-state token and the item snapshot (opaque ItemId -> flag bits)
// the snapshot-diff compares the live folder against. Change numbers cannot
// drive this (they are INSERT-only, read/flag changes and deletes never bump
// them), so a snapshot diff is the only channel-agnostic way to detect them.
type folderItemState struct {
	SyncState string           `json:"syncState,omitempty"`
	Items     map[string]int64 `json:"items,omitempty"`
}

// folder returns a folder's item sync state, creating it if absent.
func (s *ewsState) folder(key string) *folderItemState {
	if s.Folders == nil {
		s.Folders = map[string]*folderItemState{}
	}
	f := s.Folders[key]
	if f == nil {
		f = &folderItemState{}
		s.Folders[key] = f
	}
	return f
}

// loadState reads the mailbox's EWS state, returning an empty state when no
// client has synced yet.
func loadState(st *objectstore.Store) (*ewsState, error) {
	raw, err := st.GetEwsState()
	if err != nil {
		return nil, err
	}
	s := &ewsState{}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// updateState applies change to the mailbox's EWS state as stored at the moment
// of the write, inside one store transaction. Every client of the mailbox shares
// the one stored value, so a request must not write back a copy it read earlier:
// that would erase another request's folder state committed in between. change
// edits only the fields its request owns and must not use the store.
func updateState(st *objectstore.Store, change func(*ewsState)) error {
	return st.UpdateEwsState(func(raw string) (string, bool, error) {
		s := &ewsState{}
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), s); err != nil {
				return "", false, err
			}
		}
		change(s)
		b, err := json.Marshal(s)
		return string(b), err == nil, err
	})
}

// nextSyncState returns the successor of an opaque integer sync-state token; an
// empty or unparseable token yields "1" (a fresh prime). The token is opaque to
// the client; a stale token after a re-prime is treated as a fresh sync.
func nextSyncState(token string) string {
	n, err := strconv.ParseUint(token, 10, 64)
	if err != nil {
		return "1"
	}
	return strconv.FormatUint(n+1, 10)
}

// distinguishedFolders maps EWS distinguished folder ids to built-in folder ids.
var distinguishedFolders = map[string]int64{
	"msgfolderroot": mapi.PrivateFIDIPMSubtree,
	"root":          mapi.PrivateFIDRoot,
	"inbox":         mapi.PrivateFIDInbox,
	"sentitems":     mapi.PrivateFIDSentItems,
	"deleteditems":  mapi.PrivateFIDDeletedItems,
	"drafts":        mapi.PrivateFIDDraft,
	"outbox":        mapi.PrivateFIDOutbox,
	"junkemail":     mapi.PrivateFIDJunk,
	"calendar":      mapi.PrivateFIDCalendar,
	"contacts":      mapi.PrivateFIDContacts,
	"tasks":         mapi.PrivateFIDTasks,
	"notes":         mapi.PrivateFIDNotes,
	"journal":       mapi.PrivateFIDJournal,
	// Folders a desktop client asks for by name. The recipient cache is where it
	// keeps the addresses it has autocompleted; without a folder to put them in,
	// the client creates one of its own and the two never agree.
	"archive":             mapi.PrivateFIDArchive,
	"snoozed":             mapi.PrivateFIDSnoozed,
	"conversationhistory": mapi.PrivateFIDConversationHistory,
	"recipientcache":      mapi.PrivateFIDRecipientCache,
	// The rest of the built-in hierarchy, by the name EWS gives it. Every mailbox
	// holds these folders, so answering ErrorFolderNotFound for one names a folder
	// absent that the client can then see in the folder listing. searchfolders is the
	// Finder folder, the search-folder root PR_FINDER_ENTRYID points at.
	"searchfolders":  mapi.PrivateFIDFinder,
	"syncissues":     mapi.PrivateFIDSyncIssues,
	"conflicts":      mapi.PrivateFIDConflicts,
	"localfailures":  mapi.PrivateFIDLocalFailures,
	"serverfailures": mapi.PrivateFIDServerFailures,
	"quickcontacts":  mapi.PrivateFIDQuickContacts,
	"imcontactlist":  mapi.PrivateFIDIMContactList,
}

// archiveDistinguishedFolders maps Online Archive distinguished folder IDs
// ([MS-OXWSCDATA] §2.2.5.10) to the archive store's corresponding folder IDs.
var archiveDistinguishedFolders = map[string]int64{
	"archiveroot":          mapi.PrivateFIDRoot,
	"archivemsgfolderroot": mapi.PrivateFIDIPMSubtree,
	"archiveinbox":         mapi.PrivateFIDInbox,
	"archivedeleteditems":  mapi.PrivateFIDDeletedItems,
}
