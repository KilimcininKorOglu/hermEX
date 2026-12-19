package ediscovery

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/pst"
)

// RunExportJob executes one claimed eDiscovery legal export job end-to-end.
func (m *Manager) RunExportJob(ctx context.Context, exp directory.EDiscoveryExport) directory.EDiscoveryExport {
	if err := m.validateExportPreconditions(exp); err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	settings, err := m.dir.GetEDiscoverySettings()
	if err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	search, ok, err := m.dir.GetEDiscoverySearch(exp.SearchID)
	if err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("ediscovery: search %d not found", exp.SearchID)
		}
		return failExportResult(exp, m.nodeID, err)
	}
	legalCase := m.loadOptionalCase(search.CaseID)
	payload, err := m.resolveExportPayload(ctx, search, exp.Deduplicate)
	if err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	return m.buildAndFinalizePackage(ctx, exp, search, legalCase, settings, payload)
}

func (m *Manager) validateExportPreconditions(exp directory.EDiscoveryExport) error {
	if m == nil || m.dir == nil || m.paths == nil {
		return errors.New("ediscovery: manager paths or directory unavailable")
	}
	if strings.TrimSpace(m.paths.EDiscoveryDir()) == "" {
		return errors.New("ediscovery: ediscovery output directory unconfigured")
	}
	if !directory.ValidEDiscoveryExportFormat(exp.Format) {
		return fmt.Errorf("ediscovery: unsupported format %q", exp.Format)
	}
	return nil
}

func (m *Manager) loadOptionalCase(caseID *int64) *directory.EDiscoveryCase {
	if caseID == nil || *caseID <= 0 {
		return nil
	}
	c, ok, err := m.dir.GetEDiscoveryCase(*caseID)
	if err != nil || !ok {
		return nil
	}
	return &c
}

func (m *Manager) resolveExportPayload(ctx context.Context, search directory.EDiscoverySearch, dedup bool) (SearchResultsPayload, error) {
	if search.Status == directory.EDiscoveryJobDone && search.ResultsJSON != "" && search.Deduplicate == dedup {
		var cached SearchResultsPayload
		if err := json.Unmarshal([]byte(search.ResultsJSON), &cached); err == nil && !cached.Truncated {
			return cached, nil
		}
	}
	return m.RunSearchNow(ctx, SearchRequest{
		Query:                search.Query,
		ScopeType:            search.ScopeType,
		ScopeTargets:         search.ScopeTargets,
		CaseID:               search.CaseID,
		IncludePrimary:       search.IncludePrimary,
		IncludeArchive:       search.IncludeArchive,
		IncludePublicFolders: search.IncludePublicFolders,
		IncludeRecoverable:   search.IncludeRecoverable,
		IncludeVersions:      search.IncludeVersions,
		Deduplicate:          dedup,
		PreviewLimit:         0,
	})
}

func (m *Manager) buildAndFinalizePackage(
	ctx context.Context,
	exp directory.EDiscoveryExport,
	search directory.EDiscoverySearch,
	legalCase *directory.EDiscoveryCase,
	settings directory.EDiscoverySettings,
	payload SearchResultsPayload,
) directory.EDiscoveryExport {
	root := m.paths.EDiscoveryDir()
	outDir := filepath.Join(root, exp.ExportGUID)
	stageDir := filepath.Join(root, exp.ExportGUID+"_staging")
	if err := os.MkdirAll(stageDir, 0o750); err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	defer func() {
		if rmErr := os.RemoveAll(stageDir); rmErr != nil && m.logger != nil {
			m.logger.Warn(logging.Admin, "ediscovery.stage_cleanup.fail", logging.Fields{"dir": stageDir, "err": rmErr.Error()})
		}
	}()

	entries, relByKey, exportedBytes, err := m.stageExportItems(ctx, exp, settings, payload, stageDir)
	if err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	entries, manifestRaw, err := m.stageManifestFiles(exp, search, legalCase, payload, stageDir, entries, relByKey, exportedBytes)
	if err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	return m.packageStageIntoZip(exp, payload, settings, outDir, stageDir, entries, manifestRaw, exportedBytes)
}

func (m *Manager) stageExportItems(
	ctx context.Context,
	exp directory.EDiscoveryExport,
	settings directory.EDiscoverySettings,
	payload SearchResultsPayload,
	stageDir string,
) ([]ManifestFileEntry, map[itemKey]string, int64, error) {
	if exp.Format == directory.EDiscoveryFormatZipEML {
		return m.stageZipEMLItems(ctx, exp, settings, payload.Items, stageDir)
	}
	return m.stagePSTExportItems(ctx, exp, settings, payload.Items, stageDir)
}

func (m *Manager) stageZipEMLItems(
	ctx context.Context,
	exp directory.EDiscoveryExport,
	settings directory.EDiscoverySettings,
	items []MatchedItem,
	stageDir string,
) ([]ManifestFileEntry, map[itemKey]string, int64, error) {
	total := int64(len(items))
	var entries []ManifestFileEntry
	relByKey := make(map[itemKey]string, len(items))
	var bytesOut int64
	maxBytes := settings.MaxExportSizeMB * 1024 * 1024

	for i, it := range items {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		raw, _, _, err := m.FetchItemEML(ctx, it.StorePath, it.NodeID, it.MessageID)
		if err != nil {
			return nil, nil, 0, err
		}
		bytesOut += int64(len(raw))
		if maxBytes > 0 && bytesOut > maxBytes {
			return nil, nil, 0, fmt.Errorf("ediscovery: export exceeds max_export_size_mb (%d MiB)", settings.MaxExportSizeMB)
		}
		rel := buildEMLRelPath(it)
		full := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			return nil, nil, 0, err
		}
		if err := atomicfile.WriteFile(full, raw, 0o640); err != nil {
			return nil, nil, 0, err
		}
		fe := fileEntryFromBytes(rel, "eml", raw)
		fe.Mailbox = it.Mailbox
		fe.StoreKind = it.StoreKind
		fe.MessageID = it.MessageID
		entries = append(entries, fe)
		relByKey[itemKey{storePath: it.StorePath, messageID: it.MessageID}] = rel
		if err := m.reportExportProgress(exp.ID, total, int64(i+1), bytesOut); err != nil {
			return nil, nil, 0, err
		}
	}
	return entries, relByKey, bytesOut, nil
}

func (m *Manager) reportExportProgress(exportID, total, exported, bytesWritten int64) error {
	if m.dir == nil {
		return nil
	}
	return m.dir.UpdateEDiscoveryExportProgress(exportID, total, exported, bytesWritten)
}

func buildEMLRelPath(it MatchedItem) string {
	mbox := sanitizeRelSegment(it.Mailbox)
	folder := sanitizeFolderSegmentPath(it.FolderPath)
	state := sanitizeRelSegment(it.StateLabel)
	name := strconv.FormatInt(it.MessageID, 10) + ".eml"
	return strings.Join([]string{mbox, it.StoreKind, folder, state, name}, "/")
}

func sanitizeFolderSegmentPath(p string) string {
	parts := strings.Split(strings.Trim(strings.ReplaceAll(p, "\\", "/"), "/"), "/")
	var clean []string
	for _, seg := range parts {
		if s := sanitizeRelSegment(seg); s != "" && s != "." && s != ".." {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return "Root"
	}
	return strings.Join(clean, "/")
}

func sanitizeRelSegment(s string) string {
	var b []byte
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b = utf8.AppendRune(b, r)
		case r == '-', r == '_', r == '.', r == '@':
			b = utf8.AppendRune(b, r)
		default:
			b = append(b, '_')
		}
	}
	res := strings.Trim(string(b), ".")
	if res == "" {
		return "item"
	}
	return res
}

func (m *Manager) stagePSTExportItems(
	ctx context.Context,
	exp directory.EDiscoveryExport,
	settings directory.EDiscoverySettings,
	items []MatchedItem,
	stageDir string,
) ([]ManifestFileEntry, map[itemKey]string, int64, error) {
	splitBytes := resolvePSTSplitBytes(exp.PSTSplitMB, settings.DefaultPSTSplitMB)
	nodeByStore := make(map[string]int, len(items))
	groups := groupPSTEntriesByTarget(exp, items, nodeByStore)
	var allFiles []ManifestFileEntry
	relByKey := make(map[itemKey]string, len(items))
	var bytesOut int64

	loader := func(ent pst.EDiscoveryPSTEntry) (pst.EDiscoveryLoadedItem, error) {
		return m.LoadPSTItem(ctx, ent, nodeByStore)
	}
	includeRoot := exp.Format == directory.EDiscoveryFormatPSTMerged
	for _, g := range groups {
		exportedFiles, err := pst.ExportEDiscoveryPSTSplit(stageDir, g.baseName, splitBytes, includeRoot, g.entries, loader)
		if err != nil {
			return nil, nil, 0, err
		}
		for _, pf := range exportedFiles {
			bytesOut += pf.SizeBytes
			if settings.MaxExportSizeMB > 0 && bytesOut > settings.MaxExportSizeMB*1024*1024 {
				return nil, nil, 0, fmt.Errorf("ediscovery: export exceeds max_export_size_mb (%d MiB)", settings.MaxExportSizeMB)
			}
			allFiles = append(allFiles, ManifestFileEntry{
				RelPath: pf.Filename, Mailbox: g.mailbox, Format: "pst", SizeBytes: pf.SizeBytes, SHA256: pf.SHA256,
			})
		}
		firstFile := ""
		if len(exportedFiles) > 0 {
			firstFile = exportedFiles[0].Filename
		}
		for _, ent := range g.entries {
			relByKey[itemKey{storePath: ent.StorePath, messageID: ent.MessageID}] = firstFile
		}
	}
	if err := m.reportExportProgress(exp.ID, int64(len(items)), int64(len(items)), bytesOut); err != nil {
		return nil, nil, 0, err
	}
	return allFiles, relByKey, bytesOut, nil
}

func resolvePSTSplitBytes(expSplitMB, defaultSplitMB int) int64 {
	mb := expSplitMB
	if mb <= 0 {
		mb = defaultSplitMB
	}
	if mb <= 0 {
		return 0
	}
	return int64(mb) * 1024 * 1024
}

type pstGroup struct {
	baseName string
	mailbox  string
	entries  []pst.EDiscoveryPSTEntry
}

func groupPSTEntriesByTarget(exp directory.EDiscoveryExport, items []MatchedItem, nodeByStore map[string]int) []pstGroup {
	if exp.Format == directory.EDiscoveryFormatPSTMerged {
		entries := make([]pst.EDiscoveryPSTEntry, 0, len(items))
		for _, it := range items {
			nodeByStore[it.StorePath] = it.NodeID
			entries = append(entries, toPSTEntry(it))
		}
		if len(entries) == 0 {
			return nil
		}
		return []pstGroup{{baseName: sanitizeRelSegment(exp.Name), entries: entries}}
	}
	order := []string{}
	byMbox := map[string][]pst.EDiscoveryPSTEntry{}
	for _, it := range items {
		nodeByStore[it.StorePath] = it.NodeID
		if _, exists := byMbox[it.Mailbox]; !exists {
			order = append(order, it.Mailbox)
		}
		byMbox[it.Mailbox] = append(byMbox[it.Mailbox], toPSTEntry(it))
	}
	groups := make([]pstGroup, 0, len(order))
	for _, mb := range order {
		groups = append(groups, pstGroup{
			baseName: sanitizeRelSegment(mb),
			mailbox:  mb,
			entries:  byMbox[mb],
		})
	}
	return groups
}

func toPSTEntry(it MatchedItem) pst.EDiscoveryPSTEntry {
	return pst.EDiscoveryPSTEntry{
		Mailbox:      it.Mailbox,
		StorePath:    it.StorePath,
		StoreKind:    it.StoreKind,
		FolderPath:   it.FolderPath,
		State:        it.State,
		MessageID:    it.MessageID,
		SizeEstimate: it.Size,
	}
}

func (m *Manager) stageManifestFiles(
	exp directory.EDiscoveryExport,
	search directory.EDiscoverySearch,
	legalCase *directory.EDiscoveryCase,
	payload SearchResultsPayload,
	stageDir string,
	entries []ManifestFileEntry,
	relByKey map[itemKey]string,
	exportedBytes int64,
) ([]ManifestFileEntry, string, error) {
	csvEntry, err := writeResultsCSV(filepath.Join(stageDir, "Results.csv"), payload.Items, relByKey)
	if err != nil {
		return nil, "", err
	}
	entries = append(entries, csvEntry)
	if exp.IncludeUnindexed || len(payload.Unindexed) > 0 {
		uEntry, uErr := writeUnindexedCSV(filepath.Join(stageDir, "UnindexedItems.csv"), payload.Unindexed)
		if uErr != nil {
			return nil, "", uErr
		}
		entries = append(entries, uEntry)
	}
	totals := ManifestTotals{
		ItemsTotal:     int64(len(payload.Items)),
		ItemsExported:  int64(len(payload.Items)),
		BytesExported:  exportedBytes,
		UnindexedCount: int64(len(payload.Unindexed)),
		FileCount:      len(entries) + 3, // Results + manifest.json + Manifest.xml + SHA256SUMS
	}
	manifest := buildExportManifest(exp, search, legalCase, totals, entries, m.nodeID)
	jsonEntry, err := writeManifestJSON(filepath.Join(stageDir, "manifest.json"), manifest)
	if err != nil {
		return nil, "", err
	}
	xmlEntry, err := writeManifestXML(filepath.Join(stageDir, "Manifest.xml"), manifest)
	if err != nil {
		return nil, "", err
	}
	entries = append(entries, jsonEntry, xmlEntry)
	if _, err := writeSHA256SUMS(filepath.Join(stageDir, "SHA256SUMS"), entries); err != nil {
		return nil, "", err
	}
	rawJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, "", err
	}
	return entries, string(rawJSON), nil
}

func (m *Manager) packageStageIntoZip(
	exp directory.EDiscoveryExport,
	payload SearchResultsPayload,
	settings directory.EDiscoverySettings,
	outDir, stageDir string,
	entries []ManifestFileEntry,
	manifestRaw string,
	exportedBytes int64,
) directory.EDiscoveryExport {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	zipPath := filepath.Join(outDir, "package.zip")
	relFiles := make([]string, 0, len(entries)+1)
	for _, e := range entries {
		relFiles = append(relFiles, e.RelPath)
	}
	relFiles = append(relFiles, "SHA256SUMS")

	pkgSHA, pkgSize, err := writeZipBundle(zipPath, stageDir, relFiles)
	if err != nil {
		return failExportResult(exp, m.nodeID, err)
	}
	ttlHours := settings.ExportTTLHours
	if ttlHours <= 0 {
		ttlHours = directory.DefaultEDiscoveryTTLHours
	}
	exp.Status = directory.EDiscoveryJobDone
	exp.ItemsTotal = int64(len(payload.Items))
	exp.ItemsExported = int64(len(payload.Items))
	exp.BytesExported = exportedBytes
	exp.ArtifactPath = zipPath
	exp.PackageSHA256 = pkgSHA
	exp.PackageSize = pkgSize
	exp.ManifestJSON = manifestRaw
	exp.WorkerNodeID = m.nodeID
	exp.ExpiresAt = time.Now().Add(time.Duration(ttlHours) * time.Hour).Unix()
	exp.ErrorSummary = ""
	return exp
}

func writeZipBundle(zipPath, stageDir string, relFiles []string) (string, int64, error) {
	h := sha256.New()
	var written int64
	if err := atomicfile.WriteFunc(zipPath, 0o640, func(w io.Writer) error {
		cw := &countingWriter{w: io.MultiWriter(w, h)}
		zw := zip.NewWriter(cw)
		for _, rel := range relFiles {
			if err := addFileToZip(zw, stageDir, rel); err != nil {
				if cErr := zw.Close(); cErr != nil {
					return fmt.Errorf("%w (zip close: %v)", err, cErr)
				}
				return err
			}
		}
		if err := zw.Close(); err != nil {
			return err
		}
		written = cw.n
		return nil
	}); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), written, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func addFileToZip(zw *zip.Writer, stageDir, rel string) error {
	full := filepath.Join(stageDir, filepath.FromSlash(rel))
	// #nosec G304 -- rel comes solely from internally generated manifest file entries
	f, err := os.Open(full)
	if err != nil {
		return err
	}
	fw, wErr := zw.Create(rel)
	if wErr != nil {
		if cErr := f.Close(); cErr != nil {
			return fmt.Errorf("%w (close: %v)", wErr, cErr)
		}
		return wErr
	}
	copied, cErr := io.Copy(fw, f)
	if closeErr := f.Close(); closeErr != nil && cErr == nil {
		return fmt.Errorf("copy %s (%d bytes): %w", rel, copied, closeErr)
	}
	return cErr
}

func failExportResult(exp directory.EDiscoveryExport, nodeID int, err error) directory.EDiscoveryExport {
	exp.Status = directory.EDiscoveryJobFailed
	exp.WorkerNodeID = nodeID
	exp.ErrorSummary = err.Error()
	return exp
}

// StreamExportPackage writes a completed export's package.zip into dst locally or via podbridge.
func (m *Manager) StreamExportPackage(ctx context.Context, exp directory.EDiscoveryExport, dst io.Writer) error {
	if exp.Status != directory.EDiscoveryJobDone {
		return fmt.Errorf("ediscovery: export %s is not ready (status=%s)", exp.ExportGUID, exp.Status)
	}
	if m.bridge != nil && !m.bridge.IsLocalNode(exp.WorkerNodeID) {
		return m.bridge.StreamEDiscoveryArtifact(ctx, exp.WorkerNodeID, exp.ExportGUID, dst)
	}
	if m.paths == nil {
		return errors.New("ediscovery: export storage path unavailable")
	}
	zipPath := filepath.Join(m.paths.EDiscoveryDir(), filepath.Base(exp.ExportGUID), "package.zip")
	// #nosec G304 -- zipPath uses validated ExportGUID basename under configured EDiscoveryDir
	f, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	copied, cErr := io.Copy(dst, f)
	if closeErr := f.Close(); closeErr != nil && cErr == nil {
		return fmt.Errorf("ediscovery: close package after %d bytes: %w", copied, closeErr)
	}
	return cErr
}
