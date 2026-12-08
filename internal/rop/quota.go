package rop

import (
	"errors"

	"hermex/internal/ext"
	"hermex/internal/objectstore"
)

// errQuotaExceeded refuses a write that would add to a mailbox past its receive
// quota; folderCopyError maps it to ecQuotaExceeded.
var errQuotaExceeded = errors.New("rop: mailbox is over its quota")

// refuseOverQuota writes the failure response for rop and reports true when st
// is past its receive quota (or archive quota when st is an opened Online
// Archive store).
func (s *Session) refuseOverQuota(out *ext.Push, rop, hindex uint8, st *objectstore.Store) bool {
	if s != nil {
		if quotaBytes, isArchive := s.archiveStores[st]; isArchive {
			return refuseArchiveOverQuota(out, rop, hindex, st, quotaBytes)
		}
	}
	over, err := st.OverReceiveQuota()
	switch {
	case err != nil:
		writeErr(out, rop, hindex, ecError)
		return true
	case over:
		writeErr(out, rop, hindex, ecQuotaExceeded)
		return true
	}
	return false
}

func refuseArchiveOverQuota(out *ext.Push, rop, hindex uint8, st *objectstore.Store, quotaBytes int64) bool {
	if quotaBytes <= 0 {
		return false
	}
	size, err := st.MailboxSize()
	if err != nil {
		writeErr(out, rop, hindex, ecError)
		return true
	}
	if size > quotaBytes {
		writeErr(out, rop, hindex, ecQuotaExceeded)
		return true
	}
	return false
}
