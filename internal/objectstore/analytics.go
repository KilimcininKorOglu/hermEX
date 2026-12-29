package objectstore

import (
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hermex/internal/mapi"
)

// AttachmentTypeStat summarizes active attachment storage for one normalized file type.
type AttachmentTypeStat struct {
	FileType   string `json:"file_type"`
	MimeType   string `json:"mime_type"`
	TotalBytes int64  `json:"total_bytes"`
	ItemCount  int64  `json:"item_count"`
}

// StoreStorageAnalytics holds a single mailbox's live storage and attachment breakdown.
type StoreStorageAnalytics struct {
	UsedBytes       int64                `json:"used_bytes"`
	QuotaBytes      int64                `json:"quota_bytes"`
	MessageCount    int64                `json:"message_count"`
	AttachmentBytes int64                `json:"attachment_bytes"`
	AttachmentCount int64                `json:"attachment_count"`
	LastMessageAt   int64                `json:"last_message_at"`
	AttachmentTypes []AttachmentTypeStat `json:"attachment_types"`
}

// StorageAnalytics scans active messages and attachment properties in this mailbox store.
func (s *Store) StorageAnalytics() (StoreStorageAnalytics, error) {
	q, err := s.GetQuota()
	if err != nil {
		return StoreStorageAnalytics{}, err
	}
	var out StoreStorageAnalytics
	out.QuotaBytes = int64(q.StorageKB) * 1024
	if err := s.objdb.QueryRow(
		`SELECT COALESCE(SUM(message_size), 0), COUNT(*) FROM messages WHERE is_deleted = 0`,
	).Scan(&out.UsedBytes, &out.MessageCount); err != nil {
		return StoreStorageAnalytics{}, err
	}
	lastAt, err := s.latestMessageTimestamp()
	if err != nil {
		return StoreStorageAnalytics{}, err
	}
	out.LastMessageAt = lastAt
	stats, totalAttBytes, totalAttCount, err := s.aggregateAttachmentTypes()
	if err != nil {
		return StoreStorageAnalytics{}, err
	}
	out.AttachmentTypes = stats
	out.AttachmentBytes = totalAttBytes
	out.AttachmentCount = totalAttCount
	return out, nil
}

func (s *Store) latestMessageTimestamp() (last int64, err error) {
	rows, err := s.objdb.Query(
		`SELECT mp.propval
		   FROM message_properties mp
		   JOIN messages m ON m.message_id = mp.message_id
		  WHERE m.is_deleted = 0 AND mp.proptag IN (?, ?)`,
		int64(uint32(mapi.PrMessageDeliveryTime)),
		int64(uint32(mapi.PrClientSubmitTime)),
	)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var raw any
		if err := rows.Scan(&raw); err != nil {
			return 0, err
		}
		if ts := decodeSysTimeUnix(raw); ts > last {
			last = ts
		}
	}
	return last, rows.Err()
}

func decodeSysTimeUnix(col any) int64 {
	v, err := decodeValue(mapi.PtSysTime, col)
	if err != nil {
		return 0
	}
	ft, ok := v.(uint64)
	if !ok || ft == 0 {
		return 0
	}
	t := mapi.NTTimeToUnix(ft)
	if t.IsZero() || t.After(time.Now().Add(365*24*time.Hour)) {
		return 0
	}
	return t.Unix()
}

type attAggRow struct {
	extName  string
	filename string
	mimeType string
	size     int64
	cid      string
}

func (s *Store) aggregateAttachmentTypes() (stats []AttachmentTypeStat, totalBytes, totalCount int64, err error) {
	byID, err := s.loadAttachmentAggRows()
	if err != nil {
		return nil, 0, 0, err
	}
	agg := map[string]*AttachmentTypeStat{}
	for _, r := range byID {
		size := s.resolveAttachmentBytes(r)
		ft := normalizeAttachmentType(r.extName, r.filename, r.mimeType)
		entry := agg[ft]
		if entry == nil {
			entry = &AttachmentTypeStat{FileType: ft, MimeType: r.mimeType}
			agg[ft] = entry
		}
		if entry.MimeType == "" && r.mimeType != "" {
			entry.MimeType = r.mimeType
		}
		entry.TotalBytes += size
		entry.ItemCount++
		totalBytes += size
		totalCount++
	}
	stats = make([]AttachmentTypeStat, 0, len(agg))
	for _, v := range agg {
		stats = append(stats, *v)
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].TotalBytes != stats[j].TotalBytes {
			return stats[i].TotalBytes > stats[j].TotalBytes
		}
		return stats[i].FileType < stats[j].FileType
	})
	return stats, totalBytes, totalCount, nil
}

func (s *Store) loadAttachmentAggRows() (byID map[int64]*attAggRow, err error) {
	byID = map[int64]*attAggRow{}
	rows, err := s.objdb.Query(
		`SELECT a.attachment_id, ap.proptag, ap.propval
		   FROM attachments a
		   JOIN messages m ON m.message_id = a.message_id
		   JOIN attachment_properties ap ON ap.attachment_id = a.attachment_id
		  WHERE m.is_deleted = 0 AND ap.proptag IN (?, ?, ?, ?, ?)`,
		int64(uint32(mapi.PrAttachExtension)),
		int64(uint32(mapi.PrAttachLongFilename)),
		int64(uint32(mapi.PrAttachMimeTag)),
		int64(uint32(mapi.PrAttachSize)),
		int64(uint32(mapi.PrAttachDataBin)),
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	for rows.Next() {
		var aid, tagNum int64
		var raw any
		if err := rows.Scan(&aid, &tagNum, &raw); err != nil {
			return nil, err
		}
		// #nosec G115 -- SQLite stores 32-bit unsigned MAPI proptag in int64 column
		applyAttachmentAggProp(byID, aid, mapi.PropTag(uint32(tagNum)), raw)
	}
	return byID, rows.Err()
}

func (s *Store) resolveAttachmentBytes(r *attAggRow) int64 {
	if r.size > 0 || r.cid == "" {
		return r.size
	}
	data, err := s.getContent(r.cid)
	if err != nil {
		return 0
	}
	return int64(len(data))
}

func applyAttachmentAggProp(byID map[int64]*attAggRow, aid int64, tag mapi.PropTag, col any) {
	row := byID[aid]
	if row == nil {
		row = &attAggRow{}
		byID[aid] = row
	}
	if tag == mapi.PrAttachDataBin {
		recordAttachDataProp(row, col)
		return
	}
	val, err := decodeValue(tag.Type(), col)
	if err != nil {
		return
	}
	applyAttachmentScalarProp(row, tag, val)
}

func applyAttachmentScalarProp(row *attAggRow, tag mapi.PropTag, val any) {
	if s, ok := val.(string); ok {
		switch tag {
		case mapi.PrAttachExtension:
			row.extName = s
		case mapi.PrAttachLongFilename:
			row.filename = s
		case mapi.PrAttachMimeTag:
			row.mimeType = strings.ToLower(strings.TrimSpace(s))
		}
		return
	}
	if tag == mapi.PrAttachSize {
		if n, ok := val.(int32); ok && int64(n) > row.size {
			row.size = int64(n)
		}
	}
}

func recordAttachDataProp(row *attAggRow, col any) {
	switch v := col.(type) {
	case []byte:
		if int64(len(v)) > row.size {
			row.size = int64(len(v))
		}
	case string:
		if strings.HasPrefix(v, "S-") {
			row.cid = v
		}
	}
}

func normalizeAttachmentType(extName, filename, mimeType string) string {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(extName), "."))
	if clean == "" && filename != "" {
		clean = strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	}
	if clean != "" {
		if len(clean) > 24 {
			clean = clean[:24]
		}
		return clean
	}
	if mimeType != "" {
		if _, sub, ok := strings.Cut(mimeType, "/"); ok && sub != "" {
			if base, _, hasSemi := strings.Cut(sub, ";"); hasSemi {
				sub = base
			}
			if len(sub) > 24 {
				sub = sub[:24]
			}
			return strings.TrimSpace(sub)
		}
	}
	return "unknown"
}
