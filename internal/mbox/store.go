package mbox

import (
	"bytes"
	"errors"
	"io"
	"net/mail"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

const hermexFolderHeader = "X-Hermex-Folder"

// Stats summarizes an MBOX export or import run.
type Stats struct {
	Total   int64 `json:"total"`
	Copied  int64 `json:"copied"`
	Skipped int64 `json:"skipped"`
	Failed  int64 `json:"failed"`
	Folders int   `json:"folders"`
}

// ImportOptions configures store import behavior from an mbox stream.
type ImportOptions struct {
	DryRun          bool
	SkipDedup       bool
	MaxMessageBytes int64
}

// ExportFolder writes all mail messages in folderID to w in MBOXRD format.
func ExportFolder(st *objectstore.Store, folderID int64, w io.Writer) (Stats, error) {
	if st == nil {
		return Stats{}, errors.New("mbox: nil objectstore")
	}
	mw := NewWriter(w)
	msgs, err := st.ListMessages(folderID)
	if err != nil {
		return Stats{}, err
	}
	var stats Stats
	stats.Folders = 1
	for _, m := range msgs {
		stats.Total++
		raw, rErr := st.GetMessageRaw(folderID, m.UID)
		if rErr != nil {
			stats.Failed++
			continue
		}
		if err := mw.WriteMessage(raw, m.InternalDate, envelopeSender(raw)); err != nil {
			return stats, err
		}
		stats.Copied++
	}
	return stats, nil
}

// ExportMailbox exports every client-visible mail folder to w, tagging X-Hermex-Folder for folder fidelity.
func ExportMailbox(st *objectstore.Store, w io.Writer) (Stats, error) {
	if st == nil {
		return Stats{}, errors.New("mbox: nil objectstore")
	}
	folders, err := st.MailFolderIDs()
	if err != nil {
		return Stats{}, err
	}
	mw := NewWriter(w)
	var stats Stats
	for _, fp := range folders {
		if err := exportOneFolder(st, mw, fp, &stats); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func exportOneFolder(st *objectstore.Store, mw *Writer, fp objectstore.FolderPathInfo, stats *Stats) error {
	msgs, err := st.ListMessages(fp.ID)
	if err != nil {
		return err
	}
	stats.Folders++
	for _, m := range msgs {
		stats.Total++
		raw, rErr := st.GetMessageRaw(fp.ID, m.UID)
		if rErr != nil {
			stats.Failed++
			continue
		}
		tagged := prependFolderHeader(raw, fp.Path)
		if err := mw.WriteMessage(tagged, m.InternalDate, envelopeSender(raw)); err != nil {
			return err
		}
		stats.Copied++
	}
	return nil
}

func prependFolderHeader(raw []byte, folderPath string) []byte {
	clean := strings.ReplaceAll(strings.ReplaceAll(folderPath, "\r", ""), "\n", "")
	if clean == "" {
		return raw
	}
	hdrLine := []byte(hermexFolderHeader + ": " + clean + "\r\n")
	out := make([]byte, 0, len(hdrLine)+len(raw))
	out = append(out, hdrLine...)
	out = append(out, raw...)
	return out
}

// Import reads messages from r and appends them to st, using defaultFolderID unless
// defaultFolderID is 0 (which resolves X-Hermex-Folder or falls back to Inbox).
func Import(st *objectstore.Store, defaultFolderID int64, r io.Reader, opts ImportOptions) (Stats, error) {
	if st == nil {
		return Stats{}, errors.New("mbox: nil objectstore")
	}
	rd := NewReader(r, opts.MaxMessageBytes)
	dedupCache := map[int64]map[string]bool{}
	seenFolders := map[int64]bool{}
	var stats Stats
	for {
		msg, err := rd.Next()
		if err != nil {
			return stats, err
		}
		if msg == nil {
			break
		}
		stats.Total++
		if err := importOneMessage(st, defaultFolderID, msg, opts, dedupCache, seenFolders, &stats); err != nil {
			stats.Failed++
		}
	}
	stats.Folders = len(seenFolders)
	return stats, nil
}

func importOneMessage(
	st *objectstore.Store,
	defaultFolderID int64,
	msg *Message,
	opts ImportOptions,
	dedupCache map[int64]map[string]bool,
	seenFolders map[int64]bool,
	stats *Stats,
) error {
	hdrs := parseTopHeaders(msg.Raw)
	fid, err := resolveImportFolder(st, defaultFolderID, hdrs.folderPath)
	if err != nil {
		return err
	}
	seenFolders[fid] = true
	if !opts.SkipDedup {
		dup, dErr := isDuplicateInFolder(st, dedupCache, fid, hdrs.messageID)
		if dErr != nil {
			return dErr
		}
		if dup {
			stats.Skipped++
			return nil
		}
	}
	if opts.DryRun {
		stats.Copied++
		return nil
	}
	if _, err := st.AppendMessage(fid, msg.Raw, msg.Date, hdrs.flags); err != nil {
		return err
	}
	markImportedKey(dedupCache, fid, hdrs.messageID)
	stats.Copied++
	return nil
}

func resolveImportFolder(st *objectstore.Store, defaultFolderID int64, taggedPath string) (int64, error) {
	if defaultFolderID > 0 {
		return defaultFolderID, nil
	}
	if taggedPath == "" {
		return int64(mapi.PrivateFIDInbox), nil
	}
	parts := strings.Split(taggedPath, "/")
	return st.EnsureMigrationFolder(parts, "", mapi.ContainerClassNote)
}

func isDuplicateInFolder(st *objectstore.Store, cache map[int64]map[string]bool, fid int64, msgID string) (bool, error) {
	norm := objectstore.NormalizeDedupMessageID(msgID)
	if norm == "" {
		return false, nil
	}
	keys, ok := cache[fid]
	if !ok {
		loaded, err := st.FolderDedupKeys(fid)
		if err != nil {
			return false, err
		}
		keys = loaded
		cache[fid] = keys
	}
	return keys[norm], nil
}

func markImportedKey(cache map[int64]map[string]bool, fid int64, msgID string) {
	norm := objectstore.NormalizeDedupMessageID(msgID)
	if norm == "" {
		return
	}
	if cache[fid] == nil {
		cache[fid] = map[string]bool{}
	}
	cache[fid][norm] = true
}

type parsedHeaders struct {
	folderPath string
	messageID  string
	flags      int64
}

func parseTopHeaders(raw []byte) parsedHeaders {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return parsedHeaders{}
	}
	var out parsedHeaders
	out.folderPath = strings.TrimSpace(m.Header.Get(hermexFolderHeader))
	out.messageID = strings.TrimSpace(m.Header.Get("Message-ID"))
	out.flags = mboxStatusFlags(m.Header.Get("Status"), m.Header.Get("X-Status"))
	return out
}

func mboxStatusFlags(status, xStatus string) int64 {
	var flags int64
	if strings.ContainsRune(status, 'R') || strings.ContainsRune(xStatus, 'R') {
		flags |= objectstore.FlagSeen
	}
	if strings.ContainsRune(xStatus, 'A') {
		flags |= objectstore.FlagAnswered
	}
	if strings.ContainsRune(xStatus, 'F') {
		flags |= objectstore.FlagFlagged
	}
	if strings.ContainsRune(xStatus, 'D') {
		flags |= objectstore.FlagDraft
	}
	return flags
}

func envelopeSender(raw []byte) string {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "MAILER-DAEMON"
	}
	addrs, err := mail.ParseAddressList(m.Header.Get("From"))
	if err != nil || len(addrs) == 0 {
		return "MAILER-DAEMON"
	}
	return sanitizeMboxSender(addrs[0].Address)
}
