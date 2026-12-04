package webmailapi

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"hermex/internal/logging"
	"hermex/internal/mbox"
	"hermex/internal/objectstore"
	"hermex/internal/pst"
)

func (s *Server) openOwnArchiveMailbox(w http.ResponseWriter, r *http.Request) (*objectstore.Store, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	owner := strings.TrimSpace(r.URL.Query().Get("owner"))
	mboxParam := strings.TrimSpace(r.URL.Query().Get("mbox"))
	if (owner != "" && !strings.EqualFold(owner, c.Email)) || mboxParam != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "archive operations apply to your own mailbox only"})
		return nil, false
	}
	st, err := objectstore.OpenExisting(c.Mailbox)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return nil, false
	}
	return st, true
}

func (s *Server) handleExportArchive(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openOwnArchiveMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "mbox"
	}
	if format != "mbox" && format != "pst" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be mbox or pst"})
		return
	}

	var buf bytes.Buffer
	ct, filename, err := exportOwnArchive(st, format, r.URL.Query().Get("folder"), &buf)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	// #nosec G705 -- X-Content-Type-Options: nosniff and explicit attachment Content-Type/Disposition prevent document interpretation
	writeBody(w, buf.Bytes())
}

func exportOwnArchive(st *objectstore.Store, format, folder string, w io.Writer) (ct, filename string, err error) {
	if format == "pst" {
		if _, pErr := pst.ExportMailbox(st, w); pErr != nil {
			return "", "", pErr
		}
		return "application/vnd.ms-outlook", "mailbox.pst", nil
	}
	if strings.TrimSpace(folder) == "" {
		_, mErr := mbox.ExportMailbox(st, w)
		return "application/mbox; charset=utf-8", "mailbox.mbox", mErr
	}
	folders, fErr := st.ListFolders()
	if fErr != nil {
		return "", "", fErr
	}
	for _, f := range folders {
		if strings.EqualFold(f.DisplayName, strings.TrimSpace(folder)) {
			_, mErr := mbox.ExportFolder(st, f.ID, w)
			return "application/mbox; charset=utf-8", "mailbox.mbox", mErr
		}
	}
	return "", "", fmt.Errorf("folder %q not found", folder)
}

func (s *Server) handleImportArchive(w http.ResponseWriter, r *http.Request) {
	st, ok := s.openOwnArchiveMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(st)

	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid multipart archive upload"})
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing archive file"})
		return
	}
	defer closeMultipartArchive(f)

	format := detectArchiveFormat(r.FormValue("format"), hdr.Filename)
	if format == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be mbox or pst"})
		return
	}
	dryRun := parseBoolFlag(r, "dry_run")
	skipDedup := parseBoolFlag(r, "skip_dedup")
	if !dryRun && refuseOverQuota(w, st) {
		return
	}
	copied, skipped, failed, impErr := runOwnArchiveImport(st, f, format, dryRun, skipDedup)
	if impErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": impErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"format":  format,
		"dry_run": dryRun,
		"copied":  copied,
		"skipped": skipped,
		"failed":  failed,
	})
}

func closeMultipartArchive(f multipart.File) {
	if err := f.Close(); err != nil {
		logError("import-archive-close", err, logging.Fields{})
	}
}

func detectArchiveFormat(explicit, filename string) string {
	f := strings.ToLower(strings.TrimSpace(explicit))
	if f == "" {
		ext := strings.ToLower(filepath.Ext(filename))
		if ext == ".pst" {
			return "pst"
		}
		if ext == ".mbox" {
			return "mbox"
		}
	}
	if f == "mbox" || f == "pst" {
		return f
	}
	return ""
}

func parseBoolFlag(r *http.Request, name string) bool {
	v := strings.ToLower(strings.TrimSpace(r.FormValue(name)))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(r.URL.Query().Get(name)))
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func runOwnArchiveImport(st *objectstore.Store, f multipart.File, format string, dryRun, skipDedup bool) (copied, skipped, failed int64, err error) {
	if format == "pst" {
		ra, size, cleanup, rErr := archiveReaderAt(f)
		if rErr != nil {
			return 0, 0, 0, rErr
		}
		defer cleanup()
		stats, pErr := pst.ImportMailbox(st, ra, size, pst.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
		return int64(stats.Copied), int64(stats.Skipped), int64(stats.Failed), pErr
	}
	stats, mErr := mbox.Import(st, 0, f, mbox.ImportOptions{DryRun: dryRun, SkipDedup: skipDedup})
	return stats.Copied, stats.Skipped, stats.Failed, mErr
}

func archiveReaderAt(f multipart.File) (io.ReaderAt, int64, func(), error) {
	if ra, ok := f.(io.ReaderAt); ok {
		size, err := f.Seek(0, io.SeekEnd)
		if err == nil {
			if _, sErr := f.Seek(0, io.SeekStart); sErr == nil {
				return ra, size, func() {}, nil
			}
		}
	}
	tmp, err := os.CreateTemp("", "hermex-webmail-pst-*")
	if err != nil {
		return nil, 0, func() {}, err
	}
	size, cErr := io.Copy(tmp, f)
	if cErr != nil {
		removeTempArchive(tmp)
		return nil, 0, func() {}, cErr
	}
	return tmp, size, func() { removeTempArchive(tmp) }, nil
}

func removeTempArchive(f *os.File) {
	name := f.Name()
	if err := f.Close(); err != nil {
		logError("import-archive-temp-close", err, logging.Fields{})
	}
	if err := os.Remove(name); err != nil {
		logError("import-archive-temp-remove", err, logging.Fields{})
	}
}
