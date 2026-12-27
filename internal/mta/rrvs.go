package mta

import (
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/smtp"
)

// RRVSStore is optionally implemented by directory backends that track RFC 7293
// continuous-ownership timestamps on users and aliases.
type RRVSStore interface {
	LookupAddressValidSince(addr string) (validSince int64, isAlias bool, found bool, err error)
}

var rrvsRejectUnknown atomic.Bool

// SetRRVSRejectUnknown updates whether unknown (valid_since == 0) mailboxes
// are rejected with 550 5.7.19 when a sender requests RFC 7293 RRVS.
func SetRRVSRejectUnknown(reject bool) {
	rrvsRejectUnknown.Store(reject)
}

// SetPeer implements smtp.PeerObserver so authorized XCLIENT proxies can
// override client IP, HELO, and (when permitted) pre-authenticated login.
func (s *session) SetPeer(remoteAddr, _, login string) {
	if strings.TrimSpace(remoteAddr) != "" {
		s.remoteAddr = remoteAddr
	}
	if strings.TrimSpace(login) == "" {
		return
	}
	s.authUser = strings.TrimSpace(login)
	if path, ok := s.accounts.Resolve(s.authUser); ok {
		s.authMailbox = path
	}
}

// CheckRRVS implements smtp.RRVSChecker to prevent misdelivery to recycled
// mailbox or alias addresses (RFC 7293).
func (s *session) CheckRRVS(addr string, since time.Time, _ string) error {
	if smtp.IsRFC2142RoleAccount(addr) {
		return nil
	}
	store, ok := s.accounts.(RRVSStore)
	if !ok {
		return nil
	}
	validSince, _, found, err := store.LookupAddressValidSince(addr)
	if err != nil {
		return &smtp.TempError{Code: 451, Message: "4.3.0 temporary RRVS lookup failure"}
	}
	if !found {
		return nil
	}
	if validSince <= 0 {
		if rrvsRejectUnknown.Load() {
			return &smtp.PermError{Code: 550, Message: "5.7.19 RRVS test cannot be completed"}
		}
		return nil
	}
	if time.Unix(validSince, 0).After(since) {
		return &smtp.PermError{Code: 550, Message: "5.7.17 mailbox owner has changed"}
	}
	return nil
}
