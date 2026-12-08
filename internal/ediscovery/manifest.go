package ediscovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
)

func buildExportManifest(
	exp directory.EDiscoveryExport,
	search directory.EDiscoverySearch,
	legalCase *directory.EDiscoveryCase,
	totals ManifestTotals,
	files []ManifestFileEntry,
	nodeID int,
) ExportManifest {
	m := ExportManifest{
		SchemaVersion: "1.0",
		ExportGUID:    exp.ExportGUID,
		ExportName:    exp.Name,
		SearchID:      search.ID,
		SearchName:    search.Name,
		Query:         search.Query,
		Format:        exp.Format,
		Deduplicated:  exp.Deduplicate,
		GeneratedBy:   exp.CreatedBy,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		WorkerNodeID:  nodeID,
		Totals:        totals,
		Files:         files,
	}
	if legalCase != nil {
		m.CaseID = legalCase.ID
		m.CaseName = legalCase.Name
		m.CaseNumber = legalCase.CaseNumber
	}
	return m
}

func writeManifestJSON(path string, m ExportManifest) (ManifestFileEntry, error) {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return ManifestFileEntry{}, err
	}
	raw = append(raw, '\n')
	if err := atomicfile.WriteFile(path, raw, 0o640); err != nil {
		return ManifestFileEntry{}, err
	}
	return fileEntryFromBytes("manifest.json", "manifest", raw), nil
}

func writeManifestXML(path string, m ExportManifest) (ManifestFileEntry, error) {
	body, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		return ManifestFileEntry{}, err
	}
	full := append([]byte(xml.Header), body...)
	full = append(full, '\n')
	if err := atomicfile.WriteFile(path, full, 0o640); err != nil {
		return ManifestFileEntry{}, err
	}
	return fileEntryFromBytes("Manifest.xml", "manifest", full), nil
}

func writeResultsCSV(path string, items []MatchedItem, relByKey map[itemKey]string) (ManifestFileEntry, error) {
	var buf bytes.Buffer
	if wErr := writeCSVRecords(&buf, items, relByKey); wErr != nil {
		return ManifestFileEntry{}, wErr
	}
	raw := buf.Bytes()
	if aErr := atomicfile.WriteFile(path, raw, 0o640); aErr != nil {
		return ManifestFileEntry{}, aErr
	}
	return fileEntryFromBytes("Results.csv", "csv", raw), nil
}

func writeCSVRecords(w io.Writer, items []MatchedItem, relByKey map[itemKey]string) error {
	cw := csv.NewWriter(w)
	hdr := []string{
		"mailbox", "store_kind", "message_id", "folder_path", "state_label",
		"delivery_time", "subject", "sender", "recipients", "size_bytes",
		"content_sha256", "internet_message_id", "duplicate_count", "export_file",
	}
	if err := cw.Write(hdr); err != nil {
		return err
	}
	for _, it := range items {
		k := itemKey{storePath: it.StorePath, messageID: it.MessageID}
		row := []string{
			it.Mailbox,
			it.StoreKind,
			strconv.FormatInt(it.MessageID, 10),
			it.FolderPath,
			it.StateLabel,
			it.DeliveryTime.UTC().Format(time.RFC3339),
			it.Subject,
			it.Sender,
			it.Recipients,
			strconv.FormatInt(it.Size, 10),
			it.ContentSHA256,
			it.MessageIDHeader,
			strconv.Itoa(it.DuplicateCount),
			relByKey[k],
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func writeUnindexedCSV(path string, unindexed []UnindexedEntry) (ManifestFileEntry, error) {
	var b strings.Builder
	cw := csv.NewWriter(&b)
	if err := cw.Write([]string{"mailbox", "store_kind", "message_id", "folder_path", "error_code", "reason", "size_bytes"}); err != nil {
		return ManifestFileEntry{}, err
	}
	for _, u := range unindexed {
		row := []string{
			u.Mailbox, u.StoreKind, strconv.FormatInt(u.MessageID, 10),
			u.FolderPath, u.ErrorCode, u.Reason, strconv.FormatInt(u.Size, 10),
		}
		if err := cw.Write(row); err != nil {
			return ManifestFileEntry{}, err
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return ManifestFileEntry{}, err
	}
	raw := []byte(b.String())
	if err := atomicfile.WriteFile(path, raw, 0o640); err != nil {
		return ManifestFileEntry{}, err
	}
	return fileEntryFromBytes("UnindexedItems.csv", "csv", raw), nil
}

func writeSHA256SUMS(path string, entries []ManifestFileEntry) (int64, error) {
	sorted := make([]ManifestFileEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].RelPath < sorted[j].RelPath })
	var b strings.Builder
	for _, e := range sorted {
		fmt.Fprintf(&b, "%s  %s\n", e.SHA256, e.RelPath)
	}
	raw := []byte(b.String())
	if err := atomicfile.WriteFile(path, raw, 0o640); err != nil {
		return 0, err
	}
	return int64(len(raw)), nil
}

func fileEntryFromBytes(relPath, format string, data []byte) ManifestFileEntry {
	sum := sha256.Sum256(data)
	return ManifestFileEntry{
		RelPath:   relPath,
		Format:    format,
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
	}
}
