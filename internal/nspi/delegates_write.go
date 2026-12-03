package nspi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
)

// ModLinkAtt flags and address-book EntryID type markers ([MS-OXNSPI] 2.2.9).
const (
	modFlagDelete uint32 = 0x00000001 // remove the entry ids rather than add them

	entryidTypeEphemeral  byte   = 0x87       // EphemeralEntryID first byte
	entryidTypePermanent  uint32 = 0x00000000 // PermanentEntryID flags word
	permanentEIDHeaderLen        = 28         // flags(4) + provider GUID(16) + version(4) + display type(4)
)

// modLinkAttRequest is the decoded NspiModLinkAtt body ([MS-OXCMAPIHTTP] 2.2.5.10):
// flags, the property tag being modified, the target MId, and the array of entry
// ids to add or remove.
type modLinkAttRequest struct {
	flags    uint32
	proptag  uint32
	mid      uint32
	entryIDs [][]byte
}

// pullModLinkAtt decodes a ModLinkAtt request body: flags, proptag, mid, an
// optional binary-array of entry ids (a present byte then count + each {cb, bytes}),
// then the AuxiliaryBuffer.
func pullModLinkAtt(body []byte) (modLinkAttRequest, error) {
	p := ext.NewPull(body, abkFlags)
	var r modLinkAttRequest
	var err error
	if r.flags, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.proptag, err = p.Uint32(); err != nil {
		return r, err
	}
	if r.mid, err = p.Uint32(); err != nil {
		return r, err
	}
	hasEntries, err := p.Uint8()
	if err != nil {
		return r, err
	}
	if hasEntries != 0 {
		entryIDs, err := pullEntryIDSlice(p)
		if err != nil {
			return r, err
		}
		r.entryIDs = entryIDs
	}
	return r, skipAuxIn(p)
}

func pullEntryIDSlice(p *ext.Pull) ([][]byte, error) {
	count, err := p.Uint32()
	if err != nil {
		return nil, err
	}
	if count > maxNDRBinaryArray {
		return nil, fmt.Errorf("nspi: ModLinkAtt EntryIdCount %d exceeds limit", count)
	}
	if int64(count)*4 > int64(p.Remaining()) {
		return nil, ext.ErrUnderflow
	}
	out := make([][]byte, 0, count)
	for range count {
		cb, err := p.Uint32()
		if err != nil {
			return nil, err
		}
		if cb > maxNDRBinaryLen {
			return nil, fmt.Errorf("nspi: ModLinkAtt EntryId cb %d exceeds limit", cb)
		}
		b, err := p.Raw(int(cb))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// ModLinkAtt handles NspiModLinkAtt ([MS-OXNSPI] 3.1.4.1.15 / [MS-OXCMAPIHTTP]
// 2.2.5.10) over MAPI/HTTP; both MAPI/HTTP and RPC/HTTP delegate to modLinkAttCore.
func (s *Server) ModLinkAtt(body []byte, user string) []byte {
	req, err := pullModLinkAtt(body)
	if err != nil {
		return s.encodeModLinkAtt(ecError)
	}
	return s.encodeModLinkAtt(s.modLinkAttCore(req, user))
}

// modLinkAttCore runs the [MS-OXNSPI] 3.1.4.1.15 ModLinkAtt semantics:
// PidTagAddressBookPublicDelegates on DT_MAILUSER (syncing PrAbDelegates and
// PrAbSendOnBehalf) and PidTagAddressBookMember on DT_DISTLIST.
func (s *Server) modLinkAttCore(req modLinkAttRequest, user string) uint32 {
	switch req.proptag {
	case uint32(mapi.PrEmsAbPublicDelegates), uint32(mapi.PrEmsAbMember):
	default:
		return ecNotFound
	}
	if req.mid == 0 {
		return ecInvalidParam
	}
	g := s.snapshot(user)
	target, ok := g.byMID(req.mid)
	if !ok {
		return ecInvalidParam
	}
	if req.proptag == uint32(mapi.PrEmsAbMember) {
		return s.modDistListMembers(g, target, req, user)
	}
	return s.modPublicDelegates(g, target, req, user)
}

func (s *Server) modPublicDelegates(g gal, target galUser, req modLinkAttRequest, user string) uint32 {
	if target.dt != dtMailuser {
		return ecAccessDenied
	}
	if !callerMatchesAccount(s.gal, user, target.smtp) {
		return ecAccessDenied
	}
	writer, ok := s.gal.(delegateWriter)
	if !ok {
		return ecAccessDenied
	}
	selfSet := accountIdentities(s.gal, target.smtp)
	err := writer.UpdatePublicDelegates(target.smtp, func(list []string) []string {
		return g.applyLinkEdits(list, req.entryIDs, req.flags&modFlagDelete != 0, selfSet)
	})
	if err != nil {
		return ecAccessDenied
	}
	return ecSuccess
}

func (s *Server) modDistListMembers(g gal, target galUser, req modLinkAttRequest, user string) uint32 {
	if target.dt != dtDistlist || target.owner == "" {
		return ecAccessDenied
	}
	if !callerMatchesAccount(s.gal, user, target.owner) {
		return ecAccessDenied
	}
	writer, ok := s.gal.(mlistMemberWriter)
	if !ok {
		return ecAccessDenied
	}
	existed, err := writer.UpdateMembers(target.smtp, func(list []string) []string {
		return g.applyLinkEdits(list, req.entryIDs, req.flags&modFlagDelete != 0, []string{target.smtp})
	})
	if err != nil || !existed {
		return ecAccessDenied
	}
	return ecSuccess
}

func callerMatchesAccount(src directory.GAL, caller, account string) bool {
	caller = strings.TrimSpace(caller)
	if caller == "" || account == "" {
		return false
	}
	if strings.EqualFold(caller, account) {
		return true
	}
	idSrc, ok := src.(directory.Identifier)
	if !ok {
		return false
	}
	ids, err := idSrc.Identities(caller)
	if err != nil || len(ids) == 0 {
		return false
	}
	return containsAddr(ids, account)
}

func accountIdentities(src directory.GAL, account string) []string {
	out := []string{account}
	idSrc, ok := src.(directory.Identifier)
	if !ok {
		return out
	}
	ids, err := idSrc.Identities(account)
	if err != nil {
		return out
	}
	for _, id := range ids {
		if !containsAddr(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// applyLinkEdits adds or removes each resolvable entry from list. Self-targets
// and out-of-scope entries are skipped on add (safe no-op) while removals
// remain allowed so pre-existing entries can always be cleaned up.
func (g gal) applyLinkEdits(list []string, entryIDs [][]byte, remove bool, selfSet []string) []string {
	for _, eid := range entryIDs {
		addr, ok := g.entryIDToAddress(eid)
		if !ok {
			continue
		}
		if remove {
			list = removeAddr(list, addr)
			continue
		}
		if g.canAddLinkEntry(list, addr, selfSet) {
			list = append(list, addr)
		}
	}
	return list
}

func (g gal) canAddLinkEntry(list []string, addr string, selfSet []string) bool {
	if !g.inScope(addr) || containsAddr(selfSet, addr) {
		return false
	}
	return !containsAddr(list, addr)
}

// inScope reports whether addr is an entry of this caller-scoped GAL snapshot.
func (g gal) inScope(addr string) bool {
	for _, u := range g.users {
		if strings.EqualFold(u.smtp, addr) {
			return true
		}
	}
	return false
}

// entryIDToAddress reverses an address-book EntryID to its SMTP address. An
// ephemeral id (32 bytes, first byte 0x87) carries the MId at offset 28; a
// permanent id (flags word 0) carries the X500 DN, NUL-terminated, after the
// 28-byte header. An id of any other type, too short, or with an unterminated DN
// yields no address, a malformed id from a client must not panic.
func (g gal) entryIDToAddress(eid []byte) (string, bool) {
	if len(eid) < 20 {
		return "", false
	}
	if len(eid) == 32 && eid[0] == entryidTypeEphemeral {
		mid := binary.LittleEndian.Uint32(eid[28:32])
		if u, ok := g.byMID(mid); ok {
			return u.smtp, true
		}
		return "", false
	}
	if len(eid) > permanentEIDHeaderLen && binary.LittleEndian.Uint32(eid[:4]) == entryidTypePermanent {
		// The DN runs from the header to its NUL terminator; an unterminated DN
		// (idx < 0) is rejected rather than read past the buffer.
		if idx := bytes.IndexByte(eid[permanentEIDHeaderLen:], 0); idx >= 0 {
			dn := string(eid[permanentEIDHeaderLen : permanentEIDHeaderLen+idx])
			if smtp, ok := dnToSMTP(dn); ok {
				return smtp, true
			}
		}
	}
	return "", false
}

// removeAddr returns list without any (case-insensitive) occurrence of addr,
// clearing a pre-existing duplicate fully. It does not alias the input.
func removeAddr(list []string, addr string) []string {
	var out []string
	for _, a := range list {
		if !strings.EqualFold(a, addr) {
			out = append(out, a)
		}
	}
	return out
}

// containsAddr reports whether list already holds addr (case-insensitive).
func containsAddr(list []string, addr string) bool {
	for _, a := range list {
		if strings.EqualFold(a, addr) {
			return true
		}
	}
	return false
}

// encodeModLinkAtt frames a ModLinkAtt response: status + result + an empty
// AuxiliaryBuffer.
func (s *Server) encodeModLinkAtt(result uint32) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0)      // status
	p.Uint32(result) // result
	p.Uint32(0)      // AuxiliaryBufferSize
	return p.Bytes()
}
