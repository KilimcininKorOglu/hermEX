package webmailapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

const maxICSImportBytes = 10 << 20

type icsImportRequest struct {
	ICS        string `json:"ics"`
	CalendarID string `json:"calendarId"`
	Mode       string `json:"mode"`
	DryRun     bool   `json:"dryRun"`
}

type icsImportItemResult struct {
	UID     string `json:"uid"`
	Summary string `json:"summary"`
	Start   string `json:"start,omitempty"`
	End     string `json:"end,omitempty"`
	Action  string `json:"action"`
	Reason  string `json:"reason,omitempty"`
}

type icsImportResponse struct {
	DryRun  bool                  `json:"dryRun"`
	Total   int                   `json:"total"`
	Created int                   `json:"created"`
	Updated int                   `json:"updated"`
	Skipped int                   `json:"skipped"`
	Items   []icsImportItemResult `json:"items"`
}

// handleImportCalendar parses a multi-VEVENT .ics stream and previews or stores
// items in the caller's chosen calendar respecting skip/update/duplicate modes.
func (s *Server) handleImportCalendar(w http.ResponseWriter, r *http.Request) {
	req, err := parseICSImportRequest(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	mode := normalizeImportMode(req.Mode)
	if mode == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid import mode"})
		return
	}
	normalizedICS := oxcical.NormalizeCalendarTimezones([]byte(req.ICS))
	stream, err := oxcical.ParseCalendarStream(normalizedICS)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid iCalendar data"})
		return
	}
	need := uint32(mapi.FrightsCreate | mapi.FrightsEditAny)
	if req.DryRun {
		need = mapi.FrightsReadAny
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDCalendar, need)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)

	calID := req.CalendarID
	if strings.TrimSpace(calID) == "" {
		calID = "calendar"
	}
	fid, ok := calendarOr404(w, st, calID)
	if !ok {
		return
	}
	resp, err := applyCalendarStreamImport(st, fid, stream, mode, req.DryRun)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "import failed"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseICSImportRequest(r *http.Request) (icsImportRequest, error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "multipart/form-data") {
		return parseMultipartICSImport(r)
	}
	var req icsImportRequest
	limited := io.LimitReader(r.Body, maxICSImportBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return icsImportRequest{}, fmt.Errorf("cannot read request body")
	}
	if len(raw) > maxICSImportBytes {
		return icsImportRequest{}, fmt.Errorf("iCalendar payload exceeds 10 MiB")
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return icsImportRequest{}, fmt.Errorf("invalid JSON payload")
	}
	if strings.TrimSpace(req.ICS) == "" {
		return icsImportRequest{}, fmt.Errorf("ics payload is required")
	}
	return req, nil
}

func parseMultipartICSImport(r *http.Request) (icsImportRequest, error) {
	// #nosec G120 -- boundBody middleware caps the request body via MaxBytesReader
	if err := r.ParseMultipartForm(maxICSImportBytes); err != nil {
		return icsImportRequest{}, fmt.Errorf("invalid multipart upload")
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		return icsImportRequest{}, fmt.Errorf("file is required")
	}
	defer func() {
		if cErr := file.Close(); cErr != nil {
			logError("ics-import-close", cErr, nil)
		}
	}()
	if header != nil && header.Size > maxICSImportBytes {
		return icsImportRequest{}, fmt.Errorf("iCalendar file exceeds 10 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxICSImportBytes+1))
	if err != nil {
		return icsImportRequest{}, fmt.Errorf("cannot read uploaded file")
	}
	if len(raw) > maxICSImportBytes {
		return icsImportRequest{}, fmt.Errorf("iCalendar file exceeds 10 MiB")
	}
	dryRun := strings.EqualFold(r.FormValue("dryRun"), "true") || r.FormValue("dryRun") == "1"
	return icsImportRequest{
		ICS:        string(raw),
		CalendarID: r.FormValue("calendarId"),
		Mode:       r.FormValue("mode"),
		DryRun:     dryRun,
	}, nil
}

func normalizeImportMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "skip":
		return "skip"
	case "update", "duplicate":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func applyCalendarStreamImport(st *objectstore.Store, fid int64, stream *oxcical.CalendarStream, mode string, dryRun bool) (icsImportResponse, error) {
	uidTag, err := resolveICalUIDTag(st)
	if err != nil {
		return icsImportResponse{}, err
	}
	out := icsImportResponse{
		DryRun: dryRun,
		Total:  len(stream.Series),
		Items:  make([]icsImportItemResult, 0, len(stream.Series)),
	}
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	for i := range stream.Series {
		itemRes := processImportedSeries(st, fid, uidTag, opt, stream.Series[i], mode, dryRun)
		out.Items = append(out.Items, itemRes)
		switch itemRes.Action {
		case "created", "create":
			out.Created++
		case "updated", "update":
			out.Updated++
		default:
			out.Skipped++
		}
	}
	return out, nil
}

func resolveICalUIDTag(st *objectstore.Store) (mapi.PropTag, error) {
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameICalUID})
	if err != nil || len(ids) == 0 || ids[0] == 0 {
		return 0, fmt.Errorf("cannot allocate iCal UID named prop")
	}
	return mapi.MakeTag(ids[0], mapi.PtUnicode), nil
}

func processImportedSeries(st *objectstore.Store, fid int64, uidTag mapi.PropTag, opt oxcical.Options, ser oxcical.ImportedSeries, mode string, dryRun bool) icsImportItemResult {
	res := baseImportItemResult(ser)
	existingID, found, err := st.FindObjectByProperty(fid, uidTag, ser.UID)
	if err != nil {
		res.Action = "skipped"
		res.Reason = "lookup_failed"
		return res
	}
	if !found || existingID == 0 {
		return createImportedSeries(st, fid, opt, ser, dryRun, res)
	}
	if mode == "skip" {
		res.Action = "skipped"
		res.Reason = "duplicate_uid"
		return res
	}
	if mode == "duplicate" {
		return duplicateImportedSeries(st, fid, opt, ser, dryRun, res)
	}
	return updateImportedSeries(st, existingID, opt, ser, dryRun, res)
}

func baseImportItemResult(ser oxcical.ImportedSeries) icsImportItemResult {
	res := icsImportItemResult{
		UID:     ser.UID,
		Summary: ser.Summary,
	}
	if !ser.Start.IsZero() {
		res.Start = ser.Start.UTC().Format(time.RFC3339)
	}
	if !ser.End.IsZero() {
		res.End = ser.End.UTC().Format(time.RFC3339)
	}
	return res
}

func createImportedSeries(st *objectstore.Store, fid int64, opt oxcical.Options, ser oxcical.ImportedSeries, dryRun bool, res icsImportItemResult) icsImportItemResult {
	if dryRun {
		res.Action = "create"
		return res
	}
	msg, err := oxcical.Import(ser.RawICS, opt)
	if err != nil {
		res.Action = "skipped"
		res.Reason = "parse_failed"
		return res
	}
	msgID, err := st.CreateMessage(fid, msg)
	if err != nil || msgID <= 0 {
		res.Action = "skipped"
		res.Reason = "store_failed"
		return res
	}
	res.Action = "created"
	return res
}

func duplicateImportedSeries(st *objectstore.Store, fid int64, opt oxcical.Options, ser oxcical.ImportedSeries, dryRun bool, res icsImportItemResult) icsImportItemResult {
	dupUID := ser.UID + "-" + randomHex()
	rewritten, err := oxcical.RewriteICSUID(ser.RawICS, dupUID)
	if err != nil {
		res.Action = "skipped"
		res.Reason = "rewrite_failed"
		return res
	}
	ser.UID = dupUID
	ser.RawICS = rewritten
	res.UID = dupUID
	out := createImportedSeries(st, fid, opt, ser, dryRun, res)
	if out.Action == "create" || out.Action == "created" {
		out.Reason = "duplicated"
	}
	return out
}

func updateImportedSeries(st *objectstore.Store, existingID int64, opt oxcical.Options, ser oxcical.ImportedSeries, dryRun bool, res icsImportItemResult) icsImportItemResult {
	newer, reason := incomingSeriesIsNewer(st, existingID, opt, ser)
	if !newer {
		res.Action = "skipped"
		res.Reason = reason
		return res
	}
	if dryRun {
		res.Action = "update"
		return res
	}
	if err := rewriteEvent(st, existingID, ser.RawICS, opt); err != nil {
		res.Action = "skipped"
		res.Reason = "update_failed"
		return res
	}
	res.Action = "updated"
	return res
}

func incomingSeriesIsNewer(st *objectstore.Store, existingID int64, opt oxcical.Options, ser oxcical.ImportedSeries) (bool, string) {
	msg, err := st.OpenMessage(existingID)
	if err != nil {
		return false, "open_failed"
	}
	// #nosec G115 -- iCalendar SEQUENCE is bounded well within int32
	existingSeq := int32(storedSequence(st, msg.Props))
	if ser.Sequence > existingSeq {
		return true, ""
	}
	if ser.Sequence < existingSeq {
		return false, "older_sequence"
	}
	existingRaw, err := oxcical.Export(msg, opt)
	if err != nil {
		return true, ""
	}
	existingStream, err := oxcical.ParseCalendarStream(existingRaw)
	if err != nil || len(existingStream.Series) == 0 {
		return true, ""
	}
	exStamp := existingStream.Series[0].DTStamp
	if !exStamp.IsZero() && !ser.DTStamp.IsZero() && ser.DTStamp.Before(exStamp) {
		return false, "older_dtstamp"
	}
	return true, ""
}

// handleExportCalendarICS exports an entire calendar folder as one RFC 5545 .ics file.
func (s *Server) handleExportCalendarICS(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDCalendar, mapi.FrightsReadAny)
	if !ok {
		return
	}
	st := mb.st
	defer closeStore(st)

	id := r.PathValue("id")
	fid, ok := calendarOr404(w, st, id)
	if !ok {
		return
	}
	calName := "Calendar"
	if props, err := st.GetFolderProperties(fid, mapi.PrDisplayName); err == nil {
		if dn := strings.TrimSpace(propStr(props, mapi.PrDisplayName)); dn != "" {
			calName = dn
		}
	}
	objs, err := st.ListFolderObjects(fid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot read calendar"})
		return
	}
	blobs := collectFolderEventICS(st, objs)
	merged, err := oxcical.ExportCalendar(calName, blobs)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "export failed"})
		return
	}
	filename := safeICSFilename(calName, id)
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- iCalendar attachment download with nosniff
	if n, err := w.Write(merged); err != nil && n == 0 {
		logError("export-calendar-ics-write", err, nil)
	}
}

func collectFolderEventICS(st *objectstore.Store, objs []objectstore.FolderObject) [][]byte {
	opt := oxcical.Options{Resolver: st.GetNamedPropIDs}
	blobs := make([][]byte, 0, len(objs))
	for i := range objs {
		msg, err := st.OpenMessage(objs[i].ID)
		if err != nil {
			continue
		}
		if ics, err := oxcical.Export(msg, opt); err == nil && len(bytes.TrimSpace(ics)) > 0 {
			blobs = append(blobs, ics)
		}
	}
	return blobs
}

func safeICSFilename(name, fallbackID string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if isSafeFilenameChar(c) {
			if err := b.WriteByte(c); err != nil {
				logError("safe-ics-filename", err, nil)
			}
		} else if c == ' ' && b.Len() > 0 {
			if err := b.WriteByte('_'); err != nil {
				logError("safe-ics-filename", err, nil)
			}
		}
	}
	if b.Len() == 0 {
		if _, err := strconv.ParseInt(fallbackID, 10, 64); err == nil {
			return "calendar-" + fallbackID + ".ics"
		}
		return "calendar.ics"
	}
	return b.String() + ".ics"
}

func isSafeFilenameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}
