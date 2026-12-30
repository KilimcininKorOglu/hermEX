package migrateops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/pst"
)

func buildSourceParitySnapshot(ctx context.Context, opts VerifyOptions) (objectstore.ParitySnapshot, []string, error) {
	switch opts.SourceKind {
	case directory.MigrationVerifySourceIMAP:
		cfg := opts.IMAP
		if cfg.FolderPrefix == "" {
			cfg.FolderPrefix = opts.FolderPrefix
		}
		if len(cfg.Exclude) == 0 {
			cfg.Exclude = opts.Exclude
		}
		snap, err := SnapshotIMAP(ctx, cfg, opts.Deep)
		return snap, nil, err
	case directory.MigrationVerifySourceGraph:
		return SnapshotGraph(ctx, opts.Graph, opts.Deep)
	case directory.MigrationVerifySourceGoogle:
		return SnapshotGoogle(ctx, opts.Google, opts.Deep)
	case directory.MigrationVerifySourcePST:
		if opts.PSTReader == nil || opts.PSTSize <= 0 {
			return objectstore.ParitySnapshot{}, nil, errors.New("migrateops: PST reader and positive size are required")
		}
		snap, err := pst.BuildParitySnapshot(opts.PSTReader, opts.PSTSize, opts.Deep)
		return snap, nil, err
	default:
		return objectstore.ParitySnapshot{}, nil, fmt.Errorf("migrateops: unsupported verification source %q", opts.SourceKind)
	}
}

// SnapshotIMAP builds a read-only ParitySnapshot from a remote IMAP server using EXAMINE.
func SnapshotIMAP(ctx context.Context, cfg IMAPSyncConfig, deep bool) (objectstore.ParitySnapshot, error) {
	if err := ctx.Err(); err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = directory.DefaultMigrationIMAPBatchSize
	}
	client, err := dialIMAP(ctx, cfg.Host, cfg.Port, cfg.TLSMode, cfg.VerifyTLS, cfg.AllowInternal)
	if err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	defer func() {
		client.logout()
		if cerr := client.close(); cerr != nil {
			return
		}
	}()
	if err := authenticateIMAPClient(ctx, client, cfg); err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	folders, err := client.listFolders()
	if err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	return collectIMAPSnapshot(ctx, client, filterSelectableIMAPFolders(folders, cfg.Exclude), cfg.FolderPrefix, batch, deep)
}

func collectIMAPSnapshot(ctx context.Context, client *imapClient, folders []imapFolderInfo, prefix string, batch int, deep bool) (objectstore.ParitySnapshot, error) {
	snap := objectstore.ParitySnapshot{
		Folders:  make([]objectstore.ParityFolder, 0, len(folders)),
		Messages: []objectstore.ParityMessage{},
	}
	for _, f := range folders {
		if err := ctx.Err(); err != nil {
			return objectstore.ParitySnapshot{}, err
		}
		pf, msgs, err := snapshotOneIMAPFolder(ctx, client, f, prefix, batch, deep)
		if err != nil {
			return objectstore.ParitySnapshot{}, err
		}
		snap.Folders = append(snap.Folders, pf)
		snap.Messages = append(snap.Messages, msgs...)
		snap.TotalBytes += pf.TotalBytes
	}
	return snap, nil
}

func snapshotOneIMAPFolder(ctx context.Context, client *imapClient, f imapFolderInfo, prefix string, batch int, deep bool) (objectstore.ParityFolder, []objectstore.ParityMessage, error) {
	segs := applyFolderPrefix(splitDecodedFolderPath(f), prefix)
	path := strings.Join(segs, "/")
	key := imapParityFolderKey(segs, path, f.SpecialUse)
	uids, _, err := client.examineAndSearchAfter(f.RawName, 0, 0)
	if err != nil {
		return objectstore.ParityFolder{}, nil, err
	}
	pf := objectstore.ParityFolder{Key: key, Path: path, MessageCount: len(uids)}
	out := make([]objectstore.ParityMessage, 0, len(uids))
	for off := 0; off < len(uids); off += batch {
		if err := ctx.Err(); err != nil {
			return objectstore.ParityFolder{}, nil, err
		}
		chunk := uids[off:min(off+batch, len(uids))]
		msgs, err := fetchIMAPParityChunk(client, key, chunk, deep)
		if err != nil {
			return objectstore.ParityFolder{}, nil, err
		}
		for _, pm := range msgs {
			pf.TotalBytes += pm.Size
			out = append(out, pm)
		}
	}
	return pf, out, nil
}

func imapParityFolderKey(segs []string, path, specialUse string) string {
	if len(segs) == 1 {
		switch strings.ToLower(strings.TrimSpace(specialUse)) {
		case `\sent`:
			return "sent"
		case `\drafts`:
			return "drafts"
		case `\trash`:
			return "trash"
		case `\junk`:
			return "junk"
		case `\archive`:
			return "archive"
		}
	}
	return objectstore.NormalizeParityFolderPath(path)
}

func fetchIMAPParityChunk(client *imapClient, folderKey string, chunk []uint32, deep bool) ([]objectstore.ParityMessage, error) {
	metas, err := client.fetchBatchParityMeta(chunk)
	if err != nil {
		return nil, err
	}
	var bodies map[uint32][]byte
	if deep {
		bodies, err = client.fetchBatchBodies(chunk)
		if err != nil {
			return nil, err
		}
	}
	out := make([]objectstore.ParityMessage, 0, len(metas))
	for _, m := range metas {
		out = append(out, buildIMAPParityMessage(folderKey, m, bodies, deep))
	}
	return out, nil
}

func buildIMAPParityMessage(folderKey string, m imapMsgMeta, bodies map[uint32][]byte, deep bool) objectstore.ParityMessage {
	if deep {
		if raw, ok := bodies[m.UID]; ok && len(raw) > 0 {
			pm := objectstore.ExtractEMLParityMeta(folderKey, raw, true)
			if pm.DateUnix == 0 && !m.InternalDate.IsZero() {
				pm.DateUnix = m.InternalDate.UTC().Unix()
				pm.Digest = objectstore.CanonicalMessageDigest(pm, true)
			}
			if m.Size > 0 {
				pm.Size = m.Size
			}
			return pm
		}
	}
	return imapMetaToParity(folderKey, m)
}

func imapMetaToParity(folderKey string, m imapMsgMeta) objectstore.ParityMessage {
	var dateUnix int64
	if dt, err := mail.ParseDate(m.DateHeader); err == nil && !dt.IsZero() {
		dateUnix = dt.UTC().Unix()
	} else if !m.InternalDate.IsZero() {
		dateUnix = m.InternalDate.UTC().Unix()
	}
	pm := objectstore.ParityMessage{
		FolderKey: folderKey,
		MessageID: objectstore.NormalizeDedupMessageID(m.MessageID),
		Subject:   objectstore.NormalizeParitySubject(m.Subject),
		From:      objectstore.NormalizeParityAddress(m.From),
		DateUnix:  dateUnix,
		Size:      m.Size,
	}
	pm.Digest = objectstore.CanonicalMessageDigest(pm, false)
	return pm
}

// SnapshotGraph builds a read-only ParitySnapshot from Microsoft Graph v1.0.
func SnapshotGraph(ctx context.Context, cfg GraphConfig, deep bool) (objectstore.ParitySnapshot, []string, error) {
	gc := newGraphClient(cfg)
	wm := GraphWatermark{Folders: map[string]graphFolderInfo{}}
	if err := gc.syncMailFolders(ctx, &wm); err != nil {
		return objectstore.ParitySnapshot{}, nil, err
	}
	snap := objectstore.ParitySnapshot{
		Folders:  make([]objectstore.ParityFolder, 0, len(wm.Folders)),
		Messages: []objectstore.ParityMessage{},
	}
	var warnings []string
	for fid, fInfo := range wm.Folders {
		if err := ctx.Err(); err != nil {
			return objectstore.ParitySnapshot{}, warnings, err
		}
		pf, msgs, w, err := snapshotGraphFolder(ctx, gc, fid, fInfo, wm.Folders, deep)
		warnings = append(warnings, w...)
		if err != nil {
			return objectstore.ParitySnapshot{}, warnings, err
		}
		snap.Folders = append(snap.Folders, pf)
		snap.Messages = append(snap.Messages, msgs...)
		snap.TotalBytes += pf.TotalBytes
	}
	return snap, warnings, nil
}

type graphParityMsg struct {
	ID                string `json:"id"`
	InternetMessageID string `json:"internetMessageId"`
	Subject           string `json:"subject"`
	ReceivedDateTime  string `json:"receivedDateTime"`
	Size              int64  `json:"size"`
	From              struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"from"`
}

func snapshotGraphFolder(ctx context.Context, gc *graphClient, fid string, fInfo graphFolderInfo, all map[string]graphFolderInfo, deep bool) (objectstore.ParityFolder, []objectstore.ParityMessage, []string, error) {
	segs := resolveGraphFolderPath(fInfo, all)
	path := strings.Join(segs, "/")
	key := objectstore.NormalizeParityFolderPath(path)
	start := gc.userPath("/mailFolders/" + url.PathEscape(fid) + "/messages?$select=id,internetMessageId,subject,from,receivedDateTime,size&$top=100")
	items, _, err := gc.collectDelta(ctx, start)
	if err != nil {
		return objectstore.ParityFolder{}, nil, nil, err
	}
	pf := objectstore.ParityFolder{Key: key, Path: path}
	msgs := make([]objectstore.ParityMessage, 0, len(items))
	var warnings []string
	for _, raw := range items {
		pm, warn, ok := decodeGraphParityMessage(ctx, gc, key, raw, deep)
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if !ok {
			continue
		}
		pf.MessageCount++
		pf.TotalBytes += pm.Size
		msgs = append(msgs, pm)
	}
	return pf, msgs, warnings, nil
}

func decodeGraphParityMessage(ctx context.Context, gc *graphClient, key string, raw json.RawMessage, deep bool) (objectstore.ParityMessage, string, bool) {
	var m graphParityMsg
	if err := json.Unmarshal(raw, &m); err != nil || m.ID == "" {
		return objectstore.ParityMessage{}, "", false
	}
	if deep {
		eml, err := gc.getRaw(ctx, gc.userPath("/messages/"+url.PathEscape(m.ID)+"/$value"))
		if err != nil {
			return objectstore.ParityMessage{}, fmt.Sprintf("graph msg %s: %v", m.ID, err), false
		}
		pm := objectstore.ExtractEMLParityMeta(key, eml, true)
		if pm.DateUnix == 0 {
			if ts := parseISO8601OrZero(m.ReceivedDateTime); !ts.IsZero() {
				pm.DateUnix = ts.Unix()
				pm.Digest = objectstore.CanonicalMessageDigest(pm, true)
			}
		}
		if m.Size > 0 {
			pm.Size = m.Size
		}
		return pm, "", true
	}
	var dateUnix int64
	if ts := parseISO8601OrZero(m.ReceivedDateTime); !ts.IsZero() {
		dateUnix = ts.Unix()
	}
	pm := objectstore.ParityMessage{
		FolderKey: key,
		MessageID: objectstore.NormalizeDedupMessageID(m.InternetMessageID),
		Subject:   objectstore.NormalizeParitySubject(m.Subject),
		From:      objectstore.NormalizeParityAddress(m.From.EmailAddress.Address),
		DateUnix:  dateUnix,
		Size:      m.Size,
	}
	pm.Digest = objectstore.CanonicalMessageDigest(pm, false)
	return pm, "", true
}

// SnapshotGoogle builds a read-only ParitySnapshot from Gmail API v1.
func SnapshotGoogle(ctx context.Context, cfg GoogleConfig, deep bool) (objectstore.ParitySnapshot, []string, error) {
	gc := newGoogleClient(cfg)
	wm := GoogleWatermark{Labels: map[string]string{}}
	var warnings []string
	if err := gc.refreshLabels(ctx, &wm); err != nil {
		warnings = append(warnings, fmt.Sprintf("gmail labels: %v", err))
	}
	ids, err := listAllGmailMessageIDs(ctx, gc)
	if err != nil {
		return objectstore.ParitySnapshot{}, warnings, err
	}
	return collectGmailSnapshot(ctx, gc, &wm, ids, deep, warnings)
}

func listAllGmailMessageIDs(ctx context.Context, gc *googleClient) ([]string, error) {
	var ids []string
	pageToken := ""
	for {
		u := gc.gmailBase + "/users/me/messages?includeSpamTrash=true&maxResults=100"
		if pageToken != "" {
			u += "&pageToken=" + url.QueryEscape(pageToken)
		}
		raw, _, err := gc.getBytes(ctx, u)
		if err != nil {
			return nil, err
		}
		var page struct {
			Messages []struct {
				ID string `json:"id"`
			} `json:"messages"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, err
		}
		for _, m := range page.Messages {
			if strings.TrimSpace(m.ID) != "" {
				ids = append(ids, m.ID)
			}
		}
		if page.NextPageToken == "" {
			return ids, nil
		}
		pageToken = page.NextPageToken
	}
}

func collectGmailSnapshot(ctx context.Context, gc *googleClient, wm *GoogleWatermark, ids []string, deep bool, warnings []string) (objectstore.ParitySnapshot, []string, error) {
	snap := objectstore.ParitySnapshot{
		Folders:  []objectstore.ParityFolder{},
		Messages: []objectstore.ParityMessage{},
	}
	folderIdx := map[string]int{}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return objectstore.ParitySnapshot{}, warnings, err
		}
		pm, rawPath, warn, ok := fetchGmailParityMessage(ctx, gc, wm, id, deep)
		if warn != "" {
			warnings = append(warnings, warn)
		}
		if !ok {
			continue
		}
		idx, exists := folderIdx[pm.FolderKey]
		if !exists {
			idx = len(snap.Folders)
			folderIdx[pm.FolderKey] = idx
			snap.Folders = append(snap.Folders, objectstore.ParityFolder{Key: pm.FolderKey, Path: rawPath})
		}
		snap.Folders[idx].MessageCount++
		snap.Folders[idx].TotalBytes += pm.Size
		snap.TotalBytes += pm.Size
		snap.Messages = append(snap.Messages, pm)
	}
	return snap, warnings, nil
}

func fetchGmailParityMessage(ctx context.Context, gc *googleClient, wm *GoogleWatermark, id string, deep bool) (objectstore.ParityMessage, string, string, bool) {
	u := gc.gmailBase + "/users/me/messages/" + url.PathEscape(id) + "?format=metadata&metadataHeaders=Message-ID&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date"
	if deep {
		u = gc.gmailBase + "/users/me/messages/" + url.PathEscape(id) + "?format=raw"
	}
	raw, _, err := gc.getBytes(ctx, u)
	if err != nil {
		return objectstore.ParityMessage{}, "", fmt.Sprintf("gmail msg %s: %v", id, err), false
	}
	return decodeGmailParityPayload(raw, wm, deep)
}

type gmailParityPayload struct {
	ID           string   `json:"id"`
	Raw          string   `json:"raw"`
	LabelIDs     []string `json:"labelIds"`
	InternalDate string   `json:"internalDate"`
	SizeEstimate int64    `json:"sizeEstimate"`
	Payload      struct {
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
	} `json:"payload"`
}

func decodeGmailParityPayload(raw []byte, wm *GoogleWatermark, deep bool) (objectstore.ParityMessage, string, string, bool) {
	var msg gmailParityPayload
	if err := json.Unmarshal(raw, &msg); err != nil {
		return objectstore.ParityMessage{}, "", fmt.Sprintf("gmail decode: %v", err), false
	}
	segs, _ := resolveGmailFolder(msg.LabelIDs, wm.Labels)
	rawPath := strings.Join(segs, "/")
	key := objectstore.NormalizeParityFolderPath(rawPath)
	if deep {
		return gmailRawToParity(key, rawPath, msg)
	}
	return gmailMetadataToParity(key, rawPath, msg), rawPath, "", true
}

func gmailRawToParity(key, rawPath string, msg gmailParityPayload) (objectstore.ParityMessage, string, string, bool) {
	eml, err := decodeGmailRaw(msg.Raw)
	if err != nil {
		return objectstore.ParityMessage{}, "", fmt.Sprintf("gmail raw %s: %v", msg.ID, err), false
	}
	pm := objectstore.ExtractEMLParityMeta(key, eml, true)
	if pm.DateUnix == 0 {
		if ts := parseGmailInternalDate(msg.InternalDate); !ts.IsZero() {
			pm.DateUnix = ts.Unix()
			pm.Digest = objectstore.CanonicalMessageDigest(pm, true)
		}
	}
	if msg.SizeEstimate > 0 {
		pm.Size = msg.SizeEstimate
	}
	return pm, rawPath, "", true
}

func gmailMetadataToParity(key, rawPath string, msg gmailParityPayload) objectstore.ParityMessage {
	hdrs := map[string]string{}
	for _, h := range msg.Payload.Headers {
		hdrs[strings.ToLower(strings.TrimSpace(h.Name))] = h.Value
	}
	var dateUnix int64
	if dt, dErr := mail.ParseDate(hdrs["date"]); dErr == nil && !dt.IsZero() {
		dateUnix = dt.UTC().Unix()
	} else if ts := parseGmailInternalDate(msg.InternalDate); !ts.IsZero() {
		dateUnix = ts.Unix()
	}
	pm := objectstore.ParityMessage{
		FolderKey: key,
		MessageID: objectstore.NormalizeDedupMessageID(hdrs["message-id"]),
		Subject:   objectstore.NormalizeParitySubject(hdrs["subject"]),
		From:      objectstore.NormalizeParityAddress(hdrs["from"]),
		DateUnix:  dateUnix,
		Size:      msg.SizeEstimate,
	}
	pm.Digest = objectstore.CanonicalMessageDigest(pm, false)
	return pm
}
