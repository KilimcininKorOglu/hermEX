package webmailapi

import (
	"io"
	"net/http"
	"strings"
	"time"

	"hermex/internal/contactio"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
)

func (s *Server) handleExportContacts(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsReadAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)

	q := r.URL.Query()
	res, err := contactio.Export(st, q.Get("format"), q.Get("version"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="contacts.`+res.Ext+`"`)
	w.Header().Set("Cache-Control", "no-store")
	// #nosec G705 -- daemon sets X-Content-Type-Options: nosniff and attachment headers prevent document interpretation
	writeBody(w, res.Data)
}

type contactsImportReq struct {
	raw      []byte
	filename string
	format   string
	policy   string
	dryRun   bool
}

func (s *Server) handleImportContacts(w http.ResponseWriter, r *http.Request) {
	need := uint32(mapi.FrightsCreate | mapi.FrightsEditAny)
	if parseBoolFlag(r, "dry_run") {
		need = mapi.FrightsReadAny
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, need)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)

	req, ok := readContactsImportRequest(w, r)
	if !ok {
		return
	}
	if !req.dryRun && refuseOverQuota(w, st) {
		return
	}
	if mta.ScanStored(s.accounts, mb.user, "contacts-import", req.raw, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the upload was rejected: a virus was detected"})
		return
	}
	sum, err := contactio.Import(st, req.raw, contactio.ImportOptions{
		Format:          req.format,
		Filename:        req.filename,
		DuplicatePolicy: req.policy,
		DryRun:          req.dryRun,
		ScanPhoto: func(photo []byte) bool {
			return mta.ScanStored(s.accounts, mb.user, "contact-photo-import", photo, time.Now())
		},
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func readContactsImportRequest(w http.ResponseWriter, r *http.Request) (contactsImportReq, bool) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/") {
		return readMultipartContactsImport(w, r)
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read upload"})
		return contactsImportReq{}, false
	}
	if len(raw) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty import payload"})
		return contactsImportReq{}, false
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = formatFromContentType(ct)
	}
	return contactsImportReq{
		raw:    raw,
		format: format,
		policy: q.Get("duplicate_policy"),
		dryRun: parseBoolFlag(r, "dry_run"),
	}, true
}

func readMultipartContactsImport(w http.ResponseWriter, r *http.Request) (contactsImportReq, bool) {
	// #nosec G120 -- boundBody caps request size at the router before multipart parsing begins
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected multipart file upload"})
		return contactsImportReq{}, false
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing file field"})
		return contactsImportReq{}, false
	}
	raw, err := io.ReadAll(file)
	if cerr := file.Close(); cerr != nil {
		logError("contacts-import-close", cerr, logging.Fields{})
	}
	if err != nil || len(raw) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty or unreadable file"})
		return contactsImportReq{}, false
	}
	return contactsImportReq{
		raw:      raw,
		filename: hdr.Filename,
		format:   firstNonEmptyParam(r.FormValue("format"), r.URL.Query().Get("format")),
		policy:   firstNonEmptyParam(r.FormValue("duplicate_policy"), r.URL.Query().Get("duplicate_policy")),
		dryRun:   parseBoolFlag(r, "dry_run"),
	}, true
}

func formatFromContentType(ct string) string {
	switch {
	case strings.Contains(ct, "text/csv"):
		return contactio.FormatCSV
	case strings.Contains(ct, "vcard"):
		return contactio.FormatVCF
	default:
		return ""
	}
}

func firstNonEmptyParam(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
