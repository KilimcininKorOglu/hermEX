package dav

import (
	"context"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

// sharedCollection is one owner collection the caller may read, with the rights
// they hold on it.
type sharedCollection struct {
	owner   directory.SharedMailbox
	rights  uint32
	syncMax uint64
	remote  bool
}

// readableShared returns the shared mailboxes whose fid collection the caller may
// read, the owners whose collections are shared with the caller (collection
// sharing, #117). The folder rights decide it, as they decide every request on the
// collection (access.go); a directory without shared-mailbox enumeration yields
// none, so sharing is simply inert.
func (s *Server) listCandidateMailboxes(user string) ([]directory.SharedMailbox, error) {
	if sl, ok := s.accounts.(directory.ScopedMailboxLister); ok {
		return sl.ScopedMailboxes(user)
	}
	if l, ok := s.accounts.(directory.SharedMailboxLister); ok {
		return l.SharedMailboxes(user)
	}
	return nil, nil
}

func (s *Server) readableShared(user string, fid int64) ([]sharedCollection, error) {
	mboxes, err := s.listCandidateMailboxes(user)
	if err != nil {
		return nil, err
	}
	var out []sharedCollection
	for _, m := range mboxes {
		if strings.EqualFold(m.Address, user) {
			continue
		}
		rights, syncMax, remote, ok := s.sharedRightsMeta(m.Address, m.StorePath, fid, user)
		if ok && rights&mapi.FrightsReadAny != 0 {
			out = append(out, sharedCollection{owner: m, rights: rights, syncMax: syncMax, remote: remote})
		}
	}
	return out, nil
}

func (s *Server) sharedRightsMeta(owner, storePath string, fid int64, user string) (uint32, uint64, bool, bool) {
	if nodeID, remote := s.remoteUserNode(owner); remote {
		resp, err := s.Bridge.AdminStore(context.Background(), nodeID, podbridge.AdminStoreReq{
			Op:       "resolve_perm",
			Maildir:  storePath,
			FolderID: fid,
			Username: permissionName(user),
		})
		if err != nil {
			return 0, 0, true, false
		}
		return resp.Rights, resp.SyncMax, true, true
	}
	rights, ok := s.sharedRights(storePath, fid, user)
	return rights, 0, false, ok
}

// sharedRights reads the caller's rights on fid in one owner's mailbox. A mailbox
// that cannot be opened or read shares nothing, so it is left out of the listing
// rather than failing the caller's own home set.
func (s *Server) sharedRights(storePath string, fid int64, user string) (uint32, bool) {
	ost, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return 0, false
	}
	defer s.closeStore(ost)
	rights, err := ost.ResolvePermission(fid, permissionName(user))
	return rights, err == nil
}

// sharedCalendars builds the home-set responses for the owner Calendar collections
// the caller may read, each under the owner's principal href so a client can open
// it, and each reporting the privileges the caller holds there.
func (s *Server) sharedCalendars(user string) ([]msResponse, error) {
	return s.sharedResponses(user, int64(mapi.PrivateFIDCalendar), func(st *objectstore.Store, owner string) (msResponse, error) {
		return calCollectionResponse(st, owner, calendarName, owner+" calendar", int64(mapi.PrivateFIDCalendar))
	})
}

// sharedAddressBooks builds the home-set responses for the owner contacts
// collections the caller may read, each under the owner's principal href.
func (s *Server) sharedAddressBooks(user string) ([]msResponse, error) {
	return s.sharedResponses(user, int64(mapi.PrivateFIDContacts), func(st *objectstore.Store, owner string) (msResponse, error) {
		return cardCollectionResponse(st, owner, addressbookName, owner+" contacts", int64(mapi.PrivateFIDContacts))
	})
}

// sharedTasks builds the home-set responses for the owner Tasks (VTODO)
// collections the caller may read, each under the owner's principal href.
func (s *Server) sharedTasks(user string) ([]msResponse, error) {
	return s.sharedResponses(user, int64(mapi.PrivateFIDTasks), func(st *objectstore.Store, owner string) (msResponse, error) {
		return calCollectionResponse(st, owner, tasksName, owner+" tasks", int64(mapi.PrivateFIDTasks))
	})
}

// sharedResponses builds one response per readable shared fid collection.
func (s *Server) sharedResponses(user string, fid int64, build func(*objectstore.Store, string) (msResponse, error)) ([]msResponse, error) {
	shared, err := s.readableShared(user, fid)
	if err != nil {
		return nil, err
	}
	var out []msResponse
	for _, c := range shared {
		if c.remote {
			cr := remoteSharedCollectionResponse(c.owner.Address, fid, c.syncMax, c.rights)
			out = append(out, cr)
			continue
		}
		ost, err := objectstore.OpenExisting(c.owner.StorePath)
		if err != nil {
			continue
		}
		cr, cerr := build(ost, c.owner.Address)
		s.closeStore(ost)
		if cerr != nil {
			continue
		}
		setPrivileges(&cr, c.rights)
		out = append(out, cr)
	}
	return out, nil
}

func remoteSharedCollectionResponse(owner string, fid int64, syncMax uint64, rights uint32) msResponse {
	if fid == int64(mapi.PrivateFIDContacts) {
		cr := msResponse{
			Href: addressbookPathColl(owner, addressbookName),
			Propstat: []msPropstat{{
				Status: statusOK,
				Prop: msProp{
					ResourceType:       collectionResourceType(),
					DisplayName:        owner + " contacts",
					GetCTag:            ctag(syncMax),
					PushKey:            addressbookPathColl(owner, addressbookName),
					PushTransports:     pushTransportSet(),
					SyncToken:          syncToken(syncMax),
					Owner:              &href{Href: principalPath(owner)},
					CurrentUserPrivSet: ownerPrivilegeSet(),
					SupportedReportSet: addressbookReportSet(),
				},
			}},
		}
		setPrivileges(&cr, rights)
		return cr
	}
	collName, label := calendarName, owner+" calendar"
	if fid == int64(mapi.PrivateFIDTasks) {
		collName, label = tasksName, owner+" tasks"
	}
	cr := msResponse{
		Href: calendarPathColl(owner, collName),
		Propstat: []msPropstat{{
			Status: statusOK,
			Prop: msProp{
				ResourceType:       calendarResourceType(),
				DisplayName:        label,
				GetCTag:            ctag(syncMax),
				PushKey:            calendarPathColl(owner, collName),
				PushTransports:     pushTransportSet(),
				SyncToken:          syncToken(syncMax),
				SupportedCalComp:   componentSetFor(fid),
				SupportedReportSet: calendarReportSet(),
				Owner:              &href{Href: principalPath(owner)},
				CurrentUserPrivSet: ownerPrivilegeSet(),
			},
		}},
	}
	setPrivileges(&cr, rights)
	return cr
}
