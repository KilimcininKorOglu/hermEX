package jmap

import (
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type sharedAccount struct {
	accountID    string
	email        string
	name         string
	maildir      string
	isPersonal   bool
	isReadOnly   bool
	hasMail      bool
	hasContacts  bool
	hasCalendars bool
	hasTasks     bool
}

func (s *Server) discoverSharedAccounts(callerEmail string) map[string]sharedAccount {
	candidates, virtualSet := s.listSharedCandidates(callerEmail)
	if len(candidates) == 0 {
		return nil
	}
	out := make(map[string]sharedAccount)
	for i := range candidates {
		addr := strings.ToLower(strings.TrimSpace(candidates[i].Address))
		if addr == "" || addr == callerEmail || candidates[i].StorePath == "" {
			continue
		}
		if acc, ok := s.inspectSharedStore(callerEmail, addr, candidates[i].StorePath, virtualSet[addr]); ok {
			out[acc.accountID] = acc
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) listSharedCandidates(callerEmail string) ([]directory.SharedMailbox, map[string]bool) {
	virtualSet := map[string]bool{}
	if vl, ok := s.accounts.(directory.SharedMailboxLister); ok {
		if vlist, err := vl.SharedMailboxes(callerEmail); err == nil {
			for i := range vlist {
				virtualSet[strings.ToLower(strings.TrimSpace(vlist[i].Address))] = true
			}
		}
	}
	if sl, ok := s.accounts.(directory.ScopedMailboxLister); ok {
		list, err := sl.ScopedMailboxes(callerEmail)
		if err == nil {
			return list, virtualSet
		}
	}
	if vl, ok := s.accounts.(directory.SharedMailboxLister); ok {
		list, err := vl.SharedMailboxes(callerEmail)
		if err == nil {
			return list, virtualSet
		}
	}
	return nil, virtualSet
}

func (s *Server) inspectSharedStore(callerEmail, addr, storePath string, isVirtual bool) (sharedAccount, bool) {
	st, err := objectstore.OpenExisting(storePath)
	if err != nil {
		return sharedAccount{}, false
	}
	defer closeStoreLogged(s, st)

	isOwner, err := st.IsStoreOwner(callerEmail)
	if err == nil && isOwner {
		return sharedAccount{
			accountID:    AccountIDFor(addr),
			email:        addr,
			name:         addr,
			maildir:      storePath,
			isPersonal:   !isVirtual,
			isReadOnly:   false,
			hasMail:      true,
			hasContacts:  true,
			hasCalendars: true,
			hasTasks:     true,
		}, true
	}
	return scanSharedFolderAccess(st, callerEmail, addr, storePath, isVirtual)
}

func scanSharedFolderAccess(st *objectstore.Store, callerEmail, addr, storePath string, isVirtual bool) (sharedAccount, bool) {
	paths, err := st.FolderPaths()
	if err != nil {
		return sharedAccount{}, false
	}
	acc := sharedAccount{
		accountID:  AccountIDFor(addr),
		email:      addr,
		name:       addr,
		maildir:    storePath,
		isPersonal: !isVirtual,
		isReadOnly: true,
	}
	const writeMask = mapi.FrightsCreate | mapi.FrightsEditOwned | mapi.FrightsEditAny |
		mapi.FrightsDeleteOwned | mapi.FrightsDeleteAny | mapi.FrightsCreateSubfolder | mapi.FrightsOwner
	readable := false
	for i := range paths {
		fid := paths[i].ID
		rights, rerr := st.ResolvePermission(fid, callerEmail)
		if rerr != nil || (rights&mapi.FrightsReadAny) == 0 {
			continue
		}
		readable = true
		if rights&writeMask != 0 {
			acc.isReadOnly = false
		}
		markAccountCapability(st, fid, &acc)
	}
	if !readable {
		return sharedAccount{}, false
	}
	return acc, true
}

func markAccountCapability(st *objectstore.Store, fid int64, acc *sharedAccount) {
	if isContactFolder(st, fid) {
		acc.hasContacts = true
		return
	}
	if isCalendarFolder(st, fid) {
		acc.hasCalendars = true
		return
	}
	if isTaskFolder(st, fid) {
		acc.hasTasks = true
		return
	}
	if isMail, err := st.IsMailFolder(fid); err == nil && isMail {
		acc.hasMail = true
	}
}

func isContactFolder(st *objectstore.Store, fid int64) bool {
	if fid == int64(mapi.PrivateFIDContacts) {
		return true
	}
	return folderContainerClass(st, fid) == mapi.ContainerClassContact
}

func isCalendarFolder(st *objectstore.Store, fid int64) bool {
	if fid == int64(mapi.PrivateFIDCalendar) {
		return true
	}
	return folderContainerClass(st, fid) == mapi.ContainerClassAppointment
}

func isTaskFolder(st *objectstore.Store, fid int64) bool {
	if fid == int64(mapi.PrivateFIDTasks) {
		return true
	}
	return folderContainerClass(st, fid) == mapi.ContainerClassTask
}

func folderContainerClass(st *objectstore.Store, fid int64) string {
	props, err := st.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return ""
	}
	for i := range props {
		if props[i].Tag == mapi.PrContainerClass {
			if s, ok := props[i].Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func sharedAccountCapabilities(sh sharedAccount, base map[string]any) map[string]any {
	out := map[string]any{CapCore: map[string]any{}}
	if sh.hasMail {
		copyCapKeys(out, base, CapMail, CapBlob, CapQuota)
	}
	if sh.hasContacts {
		copyCapKeys(out, base, CapContacts)
	}
	if sh.hasCalendars {
		copyCapKeys(out, base, CapCalendars)
	}
	if sh.hasTasks {
		copyCapKeys(out, base, CapTasks, CapTasksParse)
	}
	return out
}

func copyCapKeys(dst, src map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
}

func folderRightsForCaller(st *objectstore.Store, c caller, reqAcct string, fid int64) uint32 {
	sh := c.shared[reqAcct]
	if sh.accountID != "" {
		rights, err := st.ResolvePermission(fid, c.email)
		if err != nil {
			return 0
		}
		return rights
	}
	return mapi.RightsMaxROP
}

func requireWritableAccount(c caller, reqAcct string) *SetError {
	if sh, ok := c.shared[reqAcct]; ok && sh.isReadOnly {
		return &SetError{Type: "accountReadOnly", Description: "shared account is read-only"}
	}
	return nil
}

func requireFolderRight(st *objectstore.Store, c caller, reqAcct string, fid int64, bit uint32) bool {
	sh := c.shared[reqAcct]
	if sh.accountID == "" {
		return true
	}
	return folderRightsForCaller(st, c, reqAcct, fid)&bit != 0
}
