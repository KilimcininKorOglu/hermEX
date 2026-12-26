package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
)

type safetyNetReplayReq struct {
	ID           int64   `json:"id"`
	IDs          []int64 `json:"ids"`
	Kind         string  `json:"kind"`
	NodeID       *int    `json:"node_id"`
	Sender       string  `json:"sender"`
	Recipient    string  `json:"recipient"`
	Domain       string  `json:"domain"`
	MessageID    string  `json:"message_id"`
	SinceUnix    int64   `json:"since"`
	UntilUnix    int64   `json:"until"`
	Limit        int     `json:"limit"`
	Mode         string  `json:"mode"`
	SkipExisting *bool   `json:"skip_existing"`
	DryRun       bool    `json:"dry_run"`
}

type safetyNetReplayResult struct {
	Mode       string `json:"mode"`
	DryRun     bool   `json:"dry_run"`
	Matched    int    `json:"matched"`
	Replayed   int    `json:"replayed"`
	Skipped    int    `json:"skipped"`
	Unresolved int    `json:"unresolved"`
	Corrupt    int    `json:"corrupt"`
	Failed     int    `json:"failed"`
}

func normalizeReplayMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "", "auto":
		return "auto", nil
	case relay.SafetyNetKindLocal, relay.SafetyNetKindRelay:
		return m, nil
	default:
		return "", errors.New("mode must be auto, local, or relay")
	}
}

func (s *Server) collectSafetyNetReplayIDs(req safetyNetReplayReq) ([]int64, error) {
	if req.ID > 0 {
		return []int64{req.ID}, nil
	}
	if len(req.IDs) > 0 {
		out := make([]int64, 0, len(req.IDs))
		for _, id := range req.IDs {
			if id > 0 {
				out = append(out, id)
			}
		}
		return out, nil
	}
	kind, err := relay.NormalizeSafetyNetKind(req.Kind)
	if err != nil {
		return nil, err
	}
	items, err := s.safetyNet.List(relay.SafetyNetFilter{
		Kind:            kind,
		NodeID:          req.NodeID,
		EnvelopeFrom:    req.Sender,
		Recipient:       req.Recipient,
		RecipientDomain: req.Domain,
		MessageID:       req.MessageID,
		SinceUnix:       req.SinceUnix,
		UntilUnix:       req.UntilUnix,
		Limit:           req.Limit,
	})
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(items))
	for i := range items {
		ids = append(ids, items[i].ID)
	}
	return ids, nil
}

func (s *Server) replayOneSafetyNet(id int64, mode string, skipExisting, dryRun bool, now time.Time) string {
	entry, found, err := s.safetyNet.Get(id, true)
	if errors.Is(err, relay.ErrSafetyNetCorrupt) {
		return "corrupt"
	}
	if err != nil {
		return "failed"
	}
	if !found {
		return "skipped"
	}
	if dryRun {
		return "dry_run"
	}
	return s.dispatchSafetyNetReplay(entry, mode, skipExisting, now)
}

func (s *Server) dispatchSafetyNetReplay(entry relay.SafetyNetEntry, mode string, skipExisting bool, now time.Time) string {
	targetMode := mode
	if targetMode == "auto" {
		targetMode = entry.Kind
	}
	if targetMode == relay.SafetyNetKindLocal {
		skipped, unresolved, err := s.snReplayer.ReplayLocal(entry.EnvelopeFrom, entry.Recipient, entry.Body, now, skipExisting)
		if err != nil {
			return "failed"
		}
		if unresolved {
			return "unresolved"
		}
		if skipped {
			return "skipped"
		}
	} else if err := s.snReplayer.ReplayRelay(entry.EnvelopeFrom, entry.Recipient, entry.Body, now); err != nil {
		return "failed"
	}
	if err := s.safetyNet.MarkReplayed(entry.ID, now); err != nil {
		s.logErr("safety_net.mark_replayed", err)
	}
	return "replayed"
}

func applyReplayOutcome(res *safetyNetReplayResult, outcome string) {
	switch outcome {
	case "replayed":
		res.Replayed++
	case "skipped":
		res.Skipped++
	case "unresolved":
		res.Unresolved++
	case "corrupt":
		res.Corrupt++
	case "failed":
		res.Failed++
	}
}

func (s *Server) handleReplaySafetyNet(w http.ResponseWriter, r *http.Request) {
	var req safetyNetReplayReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	res, status, msg := s.executeSafetyNetReplay(r, claimsOf(r).Login, req)
	if status != 0 {
		http.Error(w, msg, status)
		return
	}
	writeJSON(w, res)
}

func (s *Server) executeSafetyNetReplay(r *http.Request, actor string, req safetyNetReplayReq) (safetyNetReplayResult, int, string) {
	mode, err := normalizeReplayMode(req.Mode)
	if err != nil {
		return safetyNetReplayResult{}, http.StatusBadRequest, err.Error()
	}
	if !req.DryRun && s.snReplayer == nil {
		return safetyNetReplayResult{}, http.StatusServiceUnavailable, "safety net replayer is not configured"
	}
	ids, err := s.collectSafetyNetReplayIDs(req)
	if err != nil {
		return safetyNetReplayResult{}, http.StatusBadRequest, err.Error()
	}
	skipExisting := req.SkipExisting == nil || *req.SkipExisting
	now := time.Now()
	res := safetyNetReplayResult{Mode: mode, DryRun: req.DryRun, Matched: len(ids)}
	for _, id := range ids {
		applyReplayOutcome(&res, s.replayOneSafetyNet(id, mode, skipExisting, req.DryRun, now))
	}
	s.auditSettingChangeReq(r, actor, "safety_net.replay", logging.Fields{
		"mode": mode, "dry_run": req.DryRun, "matched": res.Matched,
		"replayed": res.Replayed, "skipped": res.Skipped, "corrupt": res.Corrupt, "failed": res.Failed,
	})
	return res, 0, ""
}

func (s *Server) safetyNetLagWarning() bool {
	rs, found, err := s.dir.GetRelaySettings()
	if err != nil {
		return false
	}
	retHours := directory.DefaultSafetyNetRetentionHours
	if found && rs.SafetyNetRetentionHours > 0 {
		retHours = rs.SafetyNetRetentionHours
	}
	copies, err := s.dir.ListDAGCopies(directory.DAGCopyFilter{Role: directory.DAGRolePassive})
	if err != nil {
		return false
	}
	for i := range copies {
		if copies[i].LagSeconds > retHours*3600 {
			return true
		}
	}
	return false
}

func (s *Server) safetyNetPanelData(r *http.Request, canOperate, canPurge bool, errMsg string, notice any) map[string]any {
	f, ferr := parseSafetyNetFilterQuery(r)
	if ferr != nil {
		f = relay.SafetyNetFilter{}
		if errMsg == "" {
			errMsg = "safetyNet.invalidFilter"
		}
	}
	items, lerr := s.safetyNet.List(f)
	if lerr != nil && errMsg == "" {
		errMsg = s.notice("safetyNet.unread", lerr)
	}
	st, serr := s.safetyNet.Stats(time.Now())
	if serr != nil && errMsg == "" {
		errMsg = s.notice("safetyNet.unread", serr)
	}
	return map[string]any{
		"CSRF":       csrfCookieValue(r),
		"Items":      items,
		"Stats":      st,
		"Kind":       f.Kind,
		"Recipient":  f.Recipient,
		"Domain":     f.RecipientDomain,
		"CanOperate": canOperate,
		"CanPurge":   canPurge,
		"LagWarning": s.safetyNetLagWarning(),
		"Error":      errMsg,
		"Notice":     notice,
	}
}

func (s *Server) handleUISafetyNet(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	data := s.safetyNetPanelData(r, s.canOperateQueue(cl.UserID), s.isSystemAdmin(cl.UserID), "", nil)
	data["Nav"] = "safetynet"
	s.render(w, r, "safety_net.html", data)
}

func (s *Server) handleUISafetyNetPanel(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadQueue, w, r)
	if !ok {
		return
	}
	s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, s.canOperateQueue(cl.UserID), s.isSystemAdmin(cl.UserID), "", nil))
}

func (s *Server) handleUISafetyNetReplay(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQueue, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, s.isSystemAdmin(cl.UserID), "safetyNet.invalidId", nil))
		return
	}
	skipExisting := r.PostFormValue("skip_existing") != "0"
	res, status, msg := s.executeSafetyNetReplay(r, cl.Login, safetyNetReplayReq{
		ID: id, Mode: r.PostFormValue("mode"), SkipExisting: &skipExisting,
	})
	if status != 0 {
		s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, s.isSystemAdmin(cl.UserID), msg, nil))
		return
	}
	n := okNotice("safetyNet.replayed")
	if res.Failed > 0 || res.Corrupt > 0 {
		n = errorNotice("safetyNet.replayFailed")
	}
	s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, s.isSystemAdmin(cl.UserID), "", n))
}

func (s *Server) handleUISafetyNetPurge(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.isSystemAdmin, w, r)
	if !ok {
		return
	}
	deleted, err := s.safetyNet.PurgeExpired(time.Now())
	if err != nil {
		s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, true, s.notice("safetyNet.purgeFailed", err), nil))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "safety_net.purge", logging.Fields{"all": false, "deleted": deleted})
	s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, true, "", okNotice("safetyNet.purged")))
}

func (s *Server) handleUISafetyNetDelete(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.isSystemAdmin, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, true, "safetyNet.invalidId", nil))
		return
	}
	if _, derr := s.safetyNet.Delete(id); derr != nil {
		s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, true, s.notice("safetyNet.deleteFailed", derr), nil))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "safety_net.delete", logging.Fields{"id": id})
	s.render(w, r, "safety-net-panel", s.safetyNetPanelData(r, true, true, "", okNotice("safetyNet.deleted")))
}
