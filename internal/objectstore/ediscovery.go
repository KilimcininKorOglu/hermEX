package objectstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"hermex/internal/kql"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
	"hermex/internal/textextract"
)

// EDiscoverySearchOpts controls single-store compliance search scope and caps.
type EDiscoverySearchOpts struct {
	Query              string
	IncludeRecoverable bool
	IncludeVersions    bool
	Limit              int
}

// EDiscoveryItem describes one matched mailbox item returned by eDiscovery search.
type EDiscoveryItem struct {
	MessageID       int64     `json:"message_id"`
	FolderID        int64     `json:"folder_id"`
	FolderPath      string    `json:"folder_path"`
	State           int       `json:"state"`
	StateLabel      string    `json:"state_label"`
	VersionOf       int64     `json:"version_of,omitempty"`
	Subject         string    `json:"subject"`
	Sender          string    `json:"sender"`
	Recipients      string    `json:"recipients"`
	DeliveryTime    time.Time `json:"delivery_time"`
	DeletedAt       time.Time `json:"deleted_at"`
	Size            int64     `json:"size"`
	ItemClass       string    `json:"item_class"`
	MessageIDHeader string    `json:"internet_message_id,omitempty"`
	ContentSHA256   string    `json:"content_sha256"`
	Preview         string    `json:"preview,omitempty"`
	HasAttachment   bool      `json:"has_attachment"`
}

// EDiscoveryUnindexedItem describes an item with partial/failed full-text extraction.
type EDiscoveryUnindexedItem struct {
	MessageID  int64  `json:"message_id"`
	FolderID   int64  `json:"folder_id"`
	FolderPath string `json:"folder_path"`
	ErrorCode  string `json:"error_code"`
	Reason     string `json:"reason"`
	Size       int64  `json:"size"`
}

// EDiscoveryKeywordHit summarizes hit counts and byte totals for one KQL term.
type EDiscoveryKeywordHit struct {
	Keyword string `json:"keyword"`
	Hits    int64  `json:"hits"`
	Bytes   int64  `json:"bytes"`
}

// EDiscoveryStoreResult aggregates matched items, keyword statistics, and unindexed entries in one store.
type EDiscoveryStoreResult struct {
	Items        []EDiscoveryItem          `json:"items"`
	Unindexed    []EDiscoveryUnindexedItem `json:"unindexed"`
	KeywordStats []EDiscoveryKeywordHit    `json:"keyword_stats"`
	TotalMatched int64                     `json:"total_matched"`
	TotalBytes   int64                     `json:"total_bytes"`
}

// DeletedStateLabel maps messages.is_deleted values to standard Exchange compliance layer names.
func DeletedStateLabel(state int) string {
	switch state {
	case DeletedStateLive:
		return "live"
	case DeletedStateRecoverable:
		return "deletions"
	case DeletedStatePurgedHeld:
		return "purges"
	case DeletedStateVersion:
		return "versions"
	case DeletedStateDiscoveryHold:
		return "discovery_holds"
	default:
		return "unknown"
	}
}

type ediscRawRow struct {
	id, folderID, size int64
	state              int
}

// SearchEDiscovery scans all requested lifecycle states (live, Deletions, Purges,
// Versions, DiscoveryHolds) across both mail and PIM items matching opts.Query.
func (s *Store) SearchEDiscovery(ctx context.Context, opts EDiscoverySearchOpts) (EDiscoveryStoreResult, error) {
	parsed, err := kql.Parse(opts.Query)
	if err != nil {
		return EDiscoveryStoreResult{}, err
	}
	folderMap, err := s.folderPathLookup()
	if err != nil {
		return EDiscoveryStoreResult{}, err
	}
	verOrig, err := s.versionOriginMap()
	if err != nil {
		return EDiscoveryStoreResult{}, err
	}
	candidates, err := s.ediscoveryCandidates(ctx, parsed, opts)
	if err != nil {
		return EDiscoveryStoreResult{}, err
	}
	return s.evaluateEDiscoveryCandidates(ctx, parsed, opts, candidates, folderMap, verOrig)
}

func (s *Store) folderPathLookup() (map[int64]string, error) {
	paths, err := s.FolderPaths()
	if err != nil {
		return map[int64]string{}, nil
	}
	out := make(map[int64]string, len(paths))
	for _, p := range paths {
		out[p.ID] = p.Path
	}
	return out, nil
}

func (s *Store) ediscoveryCandidates(ctx context.Context, q *kql.Query, opts EDiscoverySearchOpts) ([]ediscRawRow, error) {
	states := allowedEDiscoveryStates(opts)
	hints := kql.RequiredTextHints(q.Root)
	if len(hints) == 0 {
		return s.listRowsByStates(states)
	}
	liveIDs, err := s.searchLiveHintIDs(ctx, hints)
	if err != nil {
		return s.listRowsByStates(states)
	}
	liveNonIndexed, err := s.listLiveNonIndexedRows()
	if err != nil {
		return nil, err
	}
	nonLiveStates := slicesWithoutLive(states)
	var nonLive []ediscRawRow
	if len(nonLiveStates) > 0 {
		nonLive, err = s.listRowsByStates(nonLiveStates)
		if err != nil {
			return nil, err
		}
	}
	return mergeCandidateRows(liveIDs, liveNonIndexed, nonLive), nil
}

func allowedEDiscoveryStates(opts EDiscoverySearchOpts) []int {
	states := []int{DeletedStateLive}
	if opts.IncludeRecoverable {
		states = append(states, DeletedStateRecoverable, DeletedStatePurgedHeld, DeletedStateDiscoveryHold)
	}
	if opts.IncludeVersions {
		states = append(states, DeletedStateVersion)
	}
	return states
}

func slicesWithoutLive(states []int) []int {
	var out []int
	for _, st := range states {
		if st != DeletedStateLive {
			out = append(out, st)
		}
	}
	return out
}

func (s *Store) searchLiveHintIDs(ctx context.Context, hints []string) ([]ediscRawRow, error) {
	res, err := s.SearchMessages(ctx, SearchQuery{General: hints, Limit: 0})
	if err != nil {
		return nil, err
	}
	out := make([]ediscRawRow, 0, len(res.Hits))
	for _, h := range res.Hits {
		out = append(out, ediscRawRow{
			id:       h.Message.ID,
			folderID: h.FolderID,
			size:     h.Message.Size,
			state:    DeletedStateLive,
		})
	}
	return out, nil
}

func (s *Store) listLiveNonIndexedRows() ([]ediscRawRow, error) {
	allLive, err := s.listRowsByStates([]int{DeletedStateLive})
	if err != nil {
		return nil, err
	}
	indexed, err := s.indexedIDSet()
	if err != nil {
		return allLive, nil
	}
	var out []ediscRawRow
	for _, row := range allLive {
		if !indexed[row.id] {
			out = append(out, row)
		}
	}
	return out, nil
}

func (s *Store) indexedIDSet() (out map[int64]bool, err error) {
	rows, err := s.idxdb.Query(`SELECT message_id FROM messages`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	out = map[int64]bool{}
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, scanErr
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (s *Store) listRowsByStates(states []int) (out []ediscRawRow, err error) {
	args := make([]any, 0, len(states))
	for _, st := range states {
		args = append(args, st)
	}
	rows, err := s.objdb.Query(
		// #nosec G202 -- static SQL clause assembly; values are parameterized
		`SELECT message_id, COALESCE(parent_fid, 0), is_deleted, message_size
		   FROM messages
		  WHERE is_deleted IN (`+placeholders(len(states))+`)
		    AND COALESCE(is_associated, 0) = 0
		  ORDER BY message_id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var r ediscRawRow
		if scanErr := rows.Scan(&r.id, &r.folderID, &r.state, &r.size); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func mergeCandidateRows(groups ...[]ediscRawRow) []ediscRawRow {
	seen := map[int64]bool{}
	var out []ediscRawRow
	for _, grp := range groups {
		for _, row := range grp {
			if seen[row.id] {
				continue
			}
			seen[row.id] = true
			out = append(out, row)
		}
	}
	return out
}

func (s *Store) evaluateEDiscoveryCandidates(
	ctx context.Context,
	q *kql.Query,
	opts EDiscoverySearchOpts,
	candidates []ediscRawRow,
	folderMap map[int64]string,
	verOrig map[int64]int64,
) (EDiscoveryStoreResult, error) {
	now := time.Now().UTC()
	kwCompiled := compileKeywordQueries(q.Keywords)
	res := EDiscoveryStoreResult{
		KeywordStats: initKeywordStats(q.Keywords),
	}
	for _, row := range candidates {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		msg, err := s.OpenMessage(row.id)
		if err != nil {
			res.Unindexed = append(res.Unindexed, EDiscoveryUnindexedItem{
				MessageID:  row.id,
				FolderID:   row.folderID,
				FolderPath: resolveDisplayFolderPath(row.folderID, row.state, folderMap),
				ErrorCode:  "DocumentParserFailure",
				Reason:     err.Error(),
				Size:       row.size,
			})
			continue
		}
		cats, cErr := s.GetCategories(row.id)
		if cErr != nil {
			cats = nil
		}
		doc := s.buildHoldKQLDocument(row.folderID, row.size, msg, cats)
		if unidxReason := detectUnindexedReason(msg, doc); unidxReason != "" {
			res.Unindexed = append(res.Unindexed, EDiscoveryUnindexedItem{
				MessageID:  row.id,
				FolderID:   row.folderID,
				FolderPath: resolveDisplayFolderPath(row.folderID, row.state, folderMap),
				ErrorCode:  "DocumentParserFailure",
				Reason:     unidxReason,
				Size:       row.size,
			})
		}
		if !kql.Eval(q.Root, doc, now, time.UTC) {
			continue
		}
		res.TotalMatched++
		res.TotalBytes += row.size
		bumpKeywordStats(kwCompiled, res.KeywordStats, doc, row.size, now)
		if opts.Limit > 0 && len(res.Items) >= opts.Limit {
			continue
		}
		res.Items = append(res.Items, buildEDiscoveryItem(row, msg, doc, folderMap, verOrig))
	}
	return res, nil
}

func resolveDisplayFolderPath(fid int64, state int, folderMap map[int64]string) string {
	base := folderMap[fid]
	if base == "" {
		base = "Root"
	}
	switch state {
	case DeletedStateRecoverable:
		return "Recoverable Items/Deletions/" + base
	case DeletedStatePurgedHeld:
		return "Recoverable Items/Purges/" + base
	case DeletedStateVersion:
		return "Recoverable Items/Versions/" + base
	case DeletedStateDiscoveryHold:
		return "Recoverable Items/DiscoveryHolds/" + base
	default:
		return base
	}
}

func buildEDiscoveryItem(
	row ediscRawRow,
	msg *oxcmail.Message,
	doc kql.Document,
	folderMap map[int64]string,
	verOrig map[int64]int64,
) EDiscoveryItem {
	return EDiscoveryItem{
		MessageID:       row.id,
		FolderID:        row.folderID,
		FolderPath:      resolveDisplayFolderPath(row.folderID, row.state, folderMap),
		State:           row.state,
		StateLabel:      DeletedStateLabel(row.state),
		VersionOf:       verOrig[row.id],
		Subject:         doc.Subject,
		Sender:          doc.Sender,
		Recipients:      strings.TrimSpace(strings.Join([]string{doc.RcptTo, doc.RcptCc, doc.RcptBcc}, " ")),
		DeliveryTime:    doc.ReceivedTime,
		DeletedAt:       sysTimeProp(msg.Props, mapi.PrDeletedOn),
		Size:            row.size,
		ItemClass:       doc.ItemClass,
		MessageIDHeader: doc.MessageID,
		ContentSHA256:   computeDocDigest(doc),
		Preview:         projectPreview(msg.Props),
		HasAttachment:   doc.HasAttachment,
	}
}

func computeDocDigest(doc kql.Document) string {
	h := sha256.New()
	for _, s := range []string{
		doc.ItemClass, doc.Subject, doc.Sender, doc.RcptTo, doc.RcptCc, doc.RcptBcc,
		doc.Body, doc.AttachmentNames, doc.AttachmentText,
		doc.ReceivedTime.UTC().Format(time.RFC3339),
	} {
		_, err := h.Write([]byte(s))
		if err != nil {
			return ""
		}
		_, err = h.Write([]byte{0})
		if err != nil {
			return ""
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func detectUnindexedReason(msg *oxcmail.Message, doc kql.Document) string {
	if strings.Contains(strings.ToLower(doc.ItemClass), "smime") {
		return "encrypted_smime_payload"
	}
	for _, att := range msg.Attachments {
		if isInlineMHTMLAttachment(att) {
			continue
		}
		ct, ok := stringProp(att.Props, mapi.PrAttachMimeTag)
		if ok && strings.Contains(strings.ToLower(ct), "pkcs7") {
			return "encrypted_smime_attachment"
		}
		if len(doc.AttachmentText) >= textextract.MaxTotalMessageTextBytes {
			return "attachment_text_truncated"
		}
	}
	return ""
}

func compileKeywordQueries(keywords []string) []*kql.Query {
	out := make([]*kql.Query, len(keywords))
	for i, kw := range keywords {
		if q, err := kql.Parse(kw); err == nil {
			out[i] = q
		}
	}
	return out
}

func initKeywordStats(keywords []string) []EDiscoveryKeywordHit {
	out := make([]EDiscoveryKeywordHit, len(keywords))
	for i, kw := range keywords {
		out[i] = EDiscoveryKeywordHit{Keyword: kw}
	}
	return out
}

func bumpKeywordStats(compiled []*kql.Query, stats []EDiscoveryKeywordHit, doc kql.Document, size int64, now time.Time) {
	for i, q := range compiled {
		if q != nil && kql.Eval(q.Root, doc, now, time.UTC) {
			stats[i].Hits++
			stats[i].Bytes += size
		}
	}
}

// ExportEDiscoveryEML exports any non-FAI item (is_deleted IN 0..4) as RFC 5322 wire bytes.
func (s *Store) ExportEDiscoveryEML(messageID int64) ([]byte, error) {
	var isAssoc int
	err := s.objdb.QueryRow(`SELECT COALESCE(is_associated, 0) FROM messages WHERE message_id=?`, messageID).Scan(&isAssoc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if isAssoc != 0 {
		return nil, ErrNotFound
	}
	msg, err := s.OpenMessage(messageID)
	if err != nil {
		return nil, err
	}
	return oxcmail.Export(msg, s.ExportOptions())
}

// OpenEDiscoveryMessage opens any item (states 0..4) together with its parent folder ID
// and lifecycle state so callers such as [MS-PST] eDiscovery export can serialize it.
func (s *Store) OpenEDiscoveryMessage(messageID int64) (*oxcmail.Message, int64, int, error) {
	var fid int64
	var state, isAssoc int
	err := s.objdb.QueryRow(
		`SELECT COALESCE(parent_fid, 0), is_deleted, COALESCE(is_associated, 0) FROM messages WHERE message_id=?`,
		messageID).Scan(&fid, &state, &isAssoc)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, 0, err
	}
	if isAssoc != 0 {
		return nil, 0, 0, ErrNotFound
	}
	msg, err := s.openTransferMessage(messageID)
	if err != nil {
		return nil, 0, 0, err
	}
	return msg, fid, state, nil
}
