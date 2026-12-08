package rop

import (
	"errors"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func (s *Session) resolverArchive() directory.ArchiveResolver {
	if s.archiveResolver != nil {
		return s.archiveResolver
	}
	r, ok := s.accounts.(directory.ArchiveResolver)
	if !ok {
		return nil
	}
	return r
}

// parseArchiveESSDN extracts an archive GUID when dn targets an Online Archive
// via either "/cn=archive-<guid>" or "/cn=<guid>@<domain>".
func parseArchiveESSDN(dn string) (string, bool) {
	dn = strings.TrimRight(dn, "\x00")
	stem := dn
	if i := strings.LastIndex(strings.ToLower(dn), "/cn="); i >= 0 {
		stem = dn[i+len("/cn="):]
	}
	if strings.HasPrefix(strings.ToLower(stem), "archive-") {
		guid := strings.TrimSpace(stem[len("archive-"):])
		return guid, guid != ""
	}
	if at := strings.IndexByte(stem, '@'); at > 0 {
		local := strings.TrimSpace(stem[:at])
		if isUUIDLike(local) {
			return local, true
		}
	}
	return "", false
}

func isUUIDLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	return s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-'
}

func (s *Session) archiveTargetSMTP(essdn []byte) string {
	guid, ok := parseArchiveESSDN(string(essdn))
	if !ok {
		return ""
	}
	ar := s.resolverArchive()
	if ar == nil {
		return s.owner
	}
	info, found, err := ar.ResolveArchiveByGUID(guid)
	if err != nil || !found || info.Username == "" {
		return s.owner
	}
	return info.Username
}

// tryOpenArchiveStore handles RopLogon when Essdn names an Online Archive.
// matched=true means Essdn targeted an archive (ok=false already wrote the error).
func (s *Session) tryOpenArchiveStore(out *ext.Push, hindex uint8, essdn []byte) (st *objectstore.Store, quotaBytes int64, matched, ok bool) {
	guid, isArchive := parseArchiveESSDN(string(essdn))
	if !isArchive {
		return nil, 0, false, false
	}
	info, allowed := s.lookupOwnedArchive(out, hindex, guid)
	if !allowed {
		return nil, 0, true, false
	}
	st, ec := s.openLogonStore(info.Maildir)
	if ec != ecSuccess {
		writeErr(out, ropLogon, hindex, ec)
		return nil, 0, true, false
	}
	quotaBytes = int64(info.QuotaKB) * 1024
	if s.archiveStores == nil {
		s.archiveStores = make(map[*objectstore.Store]int64)
	}
	s.archiveStores[st] = quotaBytes
	return st, quotaBytes, true, true
}

func (s *Session) lookupOwnedArchive(out *ext.Push, hindex uint8, guid string) (directory.ArchiveInfo, bool) {
	ar := s.resolverArchive()
	if ar == nil {
		writeErr(out, ropLogon, hindex, ecUnknownUser)
		return directory.ArchiveInfo{}, false
	}
	info, found, err := ar.ResolveArchiveByGUID(guid)
	if err != nil {
		writeErr(out, ropLogon, hindex, ecError)
		return directory.ArchiveInfo{}, false
	}
	if !found || !info.Enabled || info.Maildir == "" {
		writeErr(out, ropLogon, hindex, ecUnknownUser)
		return directory.ArchiveInfo{}, false
	}
	if !strings.EqualFold(info.Username, s.owner) {
		s.recordROPAudit("mailbox.archive_open", directory.AuditOutcomeDenied, info.Username, "not_owner")
		writeErr(out, ropLogon, hindex, ecAccessDenied)
		return directory.ArchiveInfo{}, false
	}
	return info, true
}

// isOwnStorePair reports whether a and b are distinct physical stores that both
// belong to the authenticated owner (primary mailbox paired with Online Archive).
func (s *Session) isOwnStorePair(a, b *objectstore.Store) bool {
	if a == nil || b == nil || a.Dir() == b.Dir() {
		return false
	}
	if _, aDel := s.delegateCallers[a]; aDel {
		return false
	}
	if _, bDel := s.delegateCallers[b]; bDel {
		return false
	}
	_, aArch := s.archiveStores[a]
	_, bArch := s.archiveStores[b]
	if !aArch && !bArch {
		return false
	}
	return a.Dir() == s.mailbox || b.Dir() == s.mailbox
}

func (s *Session) dstQuotaBytes(dst *objectstore.Store) (int64, error) {
	if q, isArch := s.archiveStores[dst]; isArch {
		return q, nil
	}
	q, err := dst.GetQuota()
	if err != nil {
		return 0, err
	}
	return int64(q.ReceiveKB) * 1024, nil
}

func moveCopyCrossStoreOne(src, dst *object, msgID, msgSize int64, move bool, dstQuotaBytes int64) error {
	if move {
		_, err := objectstore.MoveMessageCrossStore(src.store, dst.store, src.folderID, msgID, dst.folderID, dstQuotaBytes)
		return err
	}
	if err := checkCopyDstQuota(dst.store, msgSize, dstQuotaBytes); err != nil {
		return err
	}
	_, err := objectstore.CopyMessageCrossStore(src.store, dst.store, src.folderID, msgID, dst.folderID)
	return err
}

func checkCopyDstQuota(dst *objectstore.Store, itemSize, dstQuotaBytes int64) error {
	if dstQuotaBytes <= 0 {
		return nil
	}
	used, err := dst.MailboxSize()
	if err != nil {
		return err
	}
	if used+itemSize > dstQuotaBytes {
		return objectstore.ErrQuotaExceeded
	}
	return nil
}

func moveCopyCrossStoreEach(src, dst *object, ids []uint64, move bool, dstQuotaBytes int64) (partial uint8, quotaHit bool, moved int) {
	sizeByID := map[int64]int64{}
	if msgs, err := src.store.ListMessages(src.folderID); err == nil {
		for _, m := range msgs {
			sizeByID[m.ID] = m.Size
		}
	}
	for _, eid := range ids {
		// #nosec G115 -- a store id crosses SQLite's signed 64-bit column; both widths hold the same bits
		msgID := int64(mapi.EID(eid).GCValue())
		msgSize, known := sizeByID[msgID]
		if !known {
			partial = 1
			continue
		}
		err := moveCopyCrossStoreOne(src, dst, msgID, msgSize, move, dstQuotaBytes)
		if err != nil {
			partial = 1
			if errors.Is(err, objectstore.ErrQuotaExceeded) {
				quotaHit = true
			}
			continue
		}
		moved++
	}
	return partial, quotaHit, moved
}
