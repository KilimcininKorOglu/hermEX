package oxmsg

import (
	"bytes"
	"errors"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// ImportOptions configures single .msg import behavior into an objectstore.
type ImportOptions struct {
	DryRun    bool
	SkipDedup bool
}

// ImportStats summarizes one .msg import operation.
type ImportStats struct {
	Total   int64 `json:"total"`
	Copied  int64 `json:"copied"`
	Skipped int64 `json:"skipped"`
	Failed  int64 `json:"failed"`
}

// ExportStoreMessage reads (folderID, uid) from st and returns MS-OXMSG .msg bytes.
func ExportStoreMessage(st *objectstore.Store, folderID int64, uid uint32) ([]byte, error) {
	if st == nil {
		return nil, errors.New("oxmsg: nil objectstore")
	}
	raw, err := st.GetMessageRaw(folderID, uid)
	if err != nil {
		return nil, err
	}
	return ExportMessage(raw)
}

// ImportStoreMessage converts one MS-OXMSG .msg payload to RFC 5322 MIME and
// appends it to defaultFolderID (falling back to Inbox when 0).
func ImportStoreMessage(st *objectstore.Store, defaultFolderID int64, data []byte, opts ImportOptions) (ImportStats, error) {
	if st == nil {
		return ImportStats{}, errors.New("oxmsg: nil objectstore")
	}
	raw, err := ParseToEML(data)
	if err != nil {
		return ImportStats{Total: 1, Failed: 1}, err
	}
	fid := defaultFolderID
	if fid <= 0 {
		fid = int64(mapi.PrivateFIDInbox)
	}
	msgID, when := extractEMLDateAndID(raw)
	if !opts.SkipDedup && msgID != "" {
		dup, dErr := isStoreDuplicate(st, fid, msgID)
		if dErr != nil {
			return ImportStats{Total: 1, Failed: 1}, dErr
		}
		if dup {
			return ImportStats{Total: 1, Skipped: 1}, nil
		}
	}
	if opts.DryRun {
		return ImportStats{Total: 1, Copied: 1}, nil
	}
	if _, err := st.AppendMessage(fid, raw, when, 0); err != nil {
		return ImportStats{Total: 1, Failed: 1}, err
	}
	return ImportStats{Total: 1, Copied: 1}, nil
}

func isStoreDuplicate(st *objectstore.Store, fid int64, msgID string) (bool, error) {
	norm := objectstore.NormalizeDedupMessageID(msgID)
	if norm == "" {
		return false, nil
	}
	keys, err := st.FolderDedupKeys(fid)
	if err != nil {
		return false, err
	}
	return keys[norm], nil
}

func extractEMLDateAndID(raw []byte) (string, time.Time) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", time.Now().UTC()
	}
	msgID := strings.TrimSpace(m.Header.Get("Message-ID"))
	when, err := m.Header.Date()
	if err != nil || when.IsZero() {
		when = time.Now().UTC()
	}
	return msgID, when
}
