package objectstore

import (
	"bufio"
	"net/textproto"
	"strings"

	"hermex/internal/mapi"
)

// SecurityBadgeFlags summarizes trusted server-stamped external-sender and
// Anti-BEC warning headers stored on a message for list-row rendering.
type SecurityBadgeFlags struct {
	External  bool
	BECAlert  string
	BECReason string
}

// SecurityFlagsOf reads trusted X-Hermex-External and X-Hermex-BEC-* headers
// from PR_TRANSPORT_MESSAGE_HEADERS for a batch of message IDs in chunked SQL
// queries without opening raw message bodies.
func (s *Store) SecurityFlagsOf(messageIDs []int64) (map[int64]SecurityBadgeFlags, error) {
	out := make(map[int64]SecurityBadgeFlags)
	if len(messageIDs) == 0 {
		return out, nil
	}
	for start := 0; start < len(messageIDs); start += categoriesChunk {
		end := min(start+categoriesChunk, len(messageIDs))
		if err := s.readSecurityFlags(messageIDs[start:end], out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) readSecurityFlags(ids []int64, out map[int64]SecurityBadgeFlags) (err error) {
	tag := mapi.PrTransportMessageHeaders
	args := make([]any, 0, len(ids)+1)
	args = append(args, int64(uint32(tag)))
	for i := range ids {
		args = append(args, ids[i])
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	// #nosec G202 -- the concatenated text is a run of "?" placeholders; every value is bound
	rows, err := s.objdb.Query(`SELECT message_id, propval FROM message_properties WHERE proptag=? AND message_id IN (`+placeholders+`)`, args...)
	if err != nil {
		return err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		id, flags, ok, scanErr := s.scanSecurityFlagRow(tag, rows)
		if scanErr != nil {
			return scanErr
		}
		if ok {
			out[id] = flags
		}
	}
	return rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanSecurityFlagRow(tag mapi.PropTag, rows rowScanner) (int64, SecurityBadgeFlags, bool, error) {
	var id int64
	var col any
	if err := rows.Scan(&id, &col); err != nil {
		return 0, SecurityBadgeFlags{}, false, err
	}
	val, err := s.loadPropval(tag, col)
	if err != nil {
		return 0, SecurityBadgeFlags{}, false, err
	}
	rawHdr, ok := val.(string)
	if !ok || rawHdr == "" {
		return id, SecurityBadgeFlags{}, false, nil
	}
	flags := parseSecurityHeaderFlags(rawHdr)
	if !flags.External && flags.BECAlert == "" {
		return id, SecurityBadgeFlags{}, false, nil
	}
	return id, flags, true, nil
}

func parseSecurityHeaderFlags(rawHdr string) SecurityBadgeFlags {
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(rawHdr + "\r\n\r\n")))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return SecurityBadgeFlags{}
	}
	var out SecurityBadgeFlags
	extVal := strings.TrimSpace(hdr.Get("X-Hermex-External"))
	out.External = strings.EqualFold(extVal, "true") || extVal == "1"
	out.BECAlert = strings.TrimSpace(hdr.Get("X-Hermex-BEC-Alert"))
	out.BECReason = strings.TrimSpace(hdr.Get("X-Hermex-BEC-Reason"))
	return out
}
