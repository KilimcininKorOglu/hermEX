package rop

import (
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const publicReplID uint16 = 1

// publicLogonFolderFIDs are the 13 public-folder special slots in LOGON_PUB_RESPONSE
// ([MS-OXCROPS] 2.2.3.1.3 / [MS-OXCSTOR] 2.2.1.1.4). Slots 4..12 are zero in Exchange 2013+.
var publicLogonFolderFIDs = [13]uint64{
	mapi.PublicFIDRoot,
	mapi.PublicFIDIPMSubtree,
	mapi.PublicFIDNonIPMSubtree,
	mapi.PublicFIDEFormsRegistry,
}

func (s *Session) ropPublicLogon(out *ext.Push, handles []uint32, hindex uint8, logonFlags uint8, openFlags uint32) bool {
	if openFlags&openFlagAlternateServer != 0 || s.publicFolderSvc == nil {
		writeErr(out, ropLogon, hindex, ecLoginFailure)
		return true
	}
	domain := directory.AddressDomain(s.owner)
	if domain == "" {
		writeErr(out, ropLogon, hindex, ecLoginFailure)
		return true
	}
	if s.writePublicWrongServer(out, hindex, logonFlags, domain) {
		return true
	}
	st, ok, err := s.publicFolderSvc.OpenForCaller(s.owner)
	if err != nil {
		writeErr(out, ropLogon, hindex, ecError)
		return true
	}
	if !ok {
		writeErr(out, ropLogon, hindex, ecLoginFailure)
		return true
	}
	replGUID, gerr := st.StoreGUID()
	if gerr != nil {
		s.closeStore(st)
		writeErr(out, ropLogon, hindex, ecError)
		return true
	}
	s.registerPublicLogon(handles, hindex, st, domain)
	writePublicLogonResponse(out, hindex, logonFlags, replGUID)
	return true
}

func (s *Session) writePublicWrongServer(out *ext.Push, hindex, logonFlags uint8, domain string) bool {
	if s.router == nil {
		return false
	}
	dec, ok := s.router.ResolveDomain(domain)
	if !ok || dec.Local {
		return false
	}
	writeWrongServerResponse(out, hindex, logonFlags&logonFlagEchoMask, serverESSDNFor(dec))
	return true
}

func (s *Session) registerPublicLogon(handles []uint32, hindex uint8, st *objectstore.Store, domain string) {
	if s.publicStores == nil {
		s.publicStores = make(map[*objectstore.Store]string)
	}
	s.publicStores[st] = domain
	s.publicLogonIDs[s.logonID] = true
	h := s.alloc(&object{
		kind:      kindLogon,
		store:     st,
		logon:     s.publicLogonIdentity(),
		logonSlot: s.logonID,
	})
	setHandle(handles, hindex, h)
	s.notifyWatchChanged()
}

func writePublicLogonResponse(out *ext.Push, hindex, logonFlags uint8, replGUID mapi.GUID) {
	out.Uint8(ropLogon)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(logonFlags & logonFlagEchoMask)
	for i := range publicLogonFolderFIDs {
		fid := publicLogonFolderFIDs[i]
		if fid == 0 {
			out.Uint64(0)
			continue
		}
		out.Uint64(uint64(mapi.MakeEIDEx(1, fid)))
	}
	out.Uint16(publicReplID)
	out.GUID(replGUID)
	var zeroGUID mapi.GUID
	out.GUID(zeroGUID) // PerUserGuid (16 bytes zero, [MS-OXCSTOR] 2.2.1.1.4)
}

func (s *Session) localServerESSDN() string {
	host := strings.TrimSpace(s.hostname)
	if host == "" {
		host = "hermex"
	}
	dn := serverESSDNPrefix + host
	if len(dn) > 254 {
		dn = dn[:254]
	}
	return dn
}

func (s *Session) publicReplicaServerESSDN(store *objectstore.Store) (string, bool) {
	domain, isPublic := s.publicStores[store]
	if isPublic && s.router != nil {
		dec, ok := s.router.ResolveDomain(domain)
		if ok && !dec.Local {
			return serverESSDNFor(dec), true
		}
	}
	return s.localServerESSDN(), false
}

func (s *Session) resolvePublicTargetStore(out *ext.Push, ropID uint8, handles []uint32, hindex uint8) (*objectstore.Store, bool) {
	obj := s.get(handleAt(handles, hindex))
	if obj == nil || obj.store == nil || (obj.kind != kindLogon && obj.kind != kindFolder) {
		writeErr(out, ropID, hindex, ecError)
		return nil, false
	}
	return obj.store, true
}

func (s *Session) ropPublicFolderIsGhosted(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	folderEID, err := p.Uint64()
	if err != nil {
		return false
	}
	store, ok := s.resolvePublicTargetStore(out, ropPublicFolderIsGhosted, handles, hindex)
	if !ok {
		return true
	}
	if !store.IsPublic() {
		writeIsGhostedLocal(out, hindex)
		return true
	}
	// #nosec G115 -- SQLite folder_id column is signed 64-bit wrapper over non-negative EID counter
	fid := int64(mapi.EID(folderEID).GCValue())
	exists, ferr := store.FolderExists(fid)
	if ferr != nil {
		writeErr(out, ropPublicFolderIsGhosted, hindex, ecError)
		return true
	}
	if !exists {
		writeErr(out, ropPublicFolderIsGhosted, hindex, ecNotFound)
		return true
	}
	serverDN, remote := s.publicReplicaServerESSDN(store)
	if !remote || fid == int64(mapi.PublicFIDIPMSubtree) || fid == int64(mapi.PublicFIDNonIPMSubtree) {
		writeIsGhostedLocal(out, hindex)
		return true
	}
	out.Uint8(ropPublicFolderIsGhosted)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(1) // IsGhosted = TRUE
	out.Uint16(1)
	out.Uint16(1)
	out.String8(serverDN)
	return true
}

func writeIsGhostedLocal(out *ext.Push, hindex uint8) {
	out.Uint8(ropPublicFolderIsGhosted)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint8(0) // IsGhosted = FALSE (response ends at 7 bytes per [MS-OXCROPS] 2.2.3.7)
}

func (s *Session) ropGetOwningServers(p *ext.Pull, out *ext.Push, handles []uint32, hindex uint8) bool {
	folderEID, err := p.Uint64()
	if err != nil {
		return false
	}
	store, ok := s.resolvePublicTargetStore(out, ropGetOwningServers, handles, hindex)
	if !ok {
		return true
	}
	if !store.IsPublic() {
		writeErr(out, ropGetOwningServers, hindex, ecNotSupported)
		return true
	}
	// #nosec G115 -- SQLite folder_id column is signed 64-bit wrapper over non-negative EID counter
	fid := int64(mapi.EID(folderEID).GCValue())
	exists, ferr := store.FolderExists(fid)
	if ferr != nil {
		writeErr(out, ropGetOwningServers, hindex, ecError)
		return true
	}
	if !exists {
		writeErr(out, ropGetOwningServers, hindex, ecNotFound)
		return true
	}
	serverDN, errDN := s.owningServerDN(store)
	if errDN != "" {
		serverDN = errDN
	}
	out.Uint8(ropGetOwningServers)
	out.Uint8(hindex)
	out.Uint32(ecSuccess)
	out.Uint16(1) // OwningServersCount
	out.Uint16(1) // CheapServersCount
	out.String8(serverDN)
	return true
}

func (s *Session) owningServerDN(store *objectstore.Store) (string, string) {
	serverDN, remote := s.publicReplicaServerESSDN(store)
	if remote {
		return "", serverDN
	}
	return serverDN, ""
}
