package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/relay"
)

// SafetyNetStore exposes the shared post-delivery Safety Net recovery store.
type SafetyNetStore interface {
	List(f relay.SafetyNetFilter) ([]relay.SafetyNetEntry, error)
	Get(id int64, includeBody bool) (relay.SafetyNetEntry, bool, error)
	Stats(now time.Time) (relay.SafetyNetStats, error)
	MarkReplayed(id int64, now time.Time) error
	Delete(id int64) (bool, error)
	PurgeExpired(now time.Time) (int64, error)
	PurgeAll() (int64, error)
}

// SafetyNetReplayer executes a recovered message replay either locally or via outbound relay.
type SafetyNetReplayer interface {
	ReplayLocal(from, recipient string, body []byte, now time.Time, skipExisting bool) (skipped bool, unresolved bool, err error)
	ReplayRelay(from, recipient string, body []byte, now time.Time) error
}

// SetSafetyNetReplayer installs the local/relay replay executor used by Safety Net endpoints.
func (s *Server) SetSafetyNetReplayer(r SafetyNetReplayer) {
	s.snReplayer = r
}

type relaySafetyNetStore struct{ target string }

func (rs relaySafetyNetStore) List(f relay.SafetyNetFilter) (out []relay.SafetyNetEntry, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var lerr error
		out, lerr = sp.ListSafetyNet(f)
		return lerr
	})
	return out, err
}

func (rs relaySafetyNetStore) Get(id int64, includeBody bool) (e relay.SafetyNetEntry, found bool, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var gerr error
		e, found, gerr = sp.GetSafetyNet(id, includeBody)
		return gerr
	})
	return e, found, err
}

func (rs relaySafetyNetStore) Stats(now time.Time) (st relay.SafetyNetStats, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var serr error
		st, serr = sp.SafetyNetStats(now)
		return serr
	})
	return st, err
}

func (rs relaySafetyNetStore) MarkReplayed(id int64, now time.Time) error {
	return withRelaySpool(rs.target, func(sp *relay.Spool) error {
		return sp.MarkSafetyNetReplayed(id, now)
	})
}

func (rs relaySafetyNetStore) Delete(id int64) (deleted bool, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var derr error
		deleted, derr = sp.DeleteSafetyNet(id)
		return derr
	})
	return deleted, err
}

func (rs relaySafetyNetStore) PurgeExpired(now time.Time) (deleted int64, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var perr error
		deleted, perr = sp.PurgeExpiredSafetyNet(now)
		return perr
	})
	return deleted, err
}

func (rs relaySafetyNetStore) PurgeAll() (deleted int64, err error) {
	err = withRelaySpool(rs.target, func(sp *relay.Spool) error {
		var perr error
		deleted, perr = sp.PurgeAllSafetyNet()
		return perr
	})
	return deleted, err
}

func parseSafetyNetFilterQuery(r *http.Request) (relay.SafetyNetFilter, error) {
	q := r.URL.Query()
	kind, err := relay.NormalizeSafetyNetKind(q.Get("kind"))
	if err != nil {
		return relay.SafetyNetFilter{}, err
	}
	since, err := parseNonNegQueryInt64(q.Get("since"), "since")
	if err != nil {
		return relay.SafetyNetFilter{}, err
	}
	until, err := parseNonNegQueryInt64(q.Get("until"), "until")
	if err != nil {
		return relay.SafetyNetFilter{}, err
	}
	limit, err := parseNonNegQueryInt64(q.Get("limit"), "limit")
	if err != nil {
		return relay.SafetyNetFilter{}, err
	}
	f := relay.SafetyNetFilter{
		Kind:            kind,
		EnvelopeFrom:    q.Get("sender"),
		Recipient:       q.Get("recipient"),
		RecipientDomain: q.Get("domain"),
		MessageID:       q.Get("message_id"),
		SinceUnix:       since,
		UntilUnix:       until,
		Limit:           int(limit),
	}
	if rawNode := strings.TrimSpace(q.Get("node_id")); rawNode != "" {
		n, nErr := strconv.Atoi(rawNode)
		if nErr != nil || n < 0 {
			return relay.SafetyNetFilter{}, errors.New("invalid node_id")
		}
		f.NodeID = &n
	}
	return f, nil
}

func parseNonNegQueryInt64(raw, field string) (int64, error) {
	v, err := parseOptionalInt64(raw)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid %s", field)
	}
	return v, nil
}

func (s *Server) handleListSafetyNet(w http.ResponseWriter, r *http.Request) {
	f, err := parseSafetyNetFilterQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	items, err := s.safetyNet.List(f)
	if err != nil {
		s.fail(w, "could not read safety net", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []relay.SafetyNetEntry{}
	}
	st, serr := s.safetyNet.Stats(time.Now())
	if serr != nil {
		s.fail(w, "could not read safety net stats", serr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"items": items, "stats": st})
}

func (s *Server) handleSafetyNetStats(w http.ResponseWriter, _ *http.Request) {
	st, err := s.safetyNet.Stats(time.Now())
	if err != nil {
		s.fail(w, "could not read safety net stats", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleShowSafetyNet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	entry, found, gErr := s.safetyNet.Get(id, true)
	if errors.Is(gErr, relay.ErrSafetyNetCorrupt) {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": "payload integrity check failed", "item": entry})
		return
	}
	if gErr != nil {
		s.fail(w, "could not load safety net entry", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "safety net entry not found", http.StatusNotFound)
		return
	}
	writeJSON(w, entry)
}

func (s *Server) handleDownloadSafetyNet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	entry, found, gErr := s.safetyNet.Get(id, true)
	if errors.Is(gErr, relay.ErrSafetyNetCorrupt) {
		http.Error(w, "payload integrity check failed", http.StatusConflict)
		return
	}
	if gErr != nil {
		s.fail(w, "could not load safety net entry", gErr, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "safety net entry not found", http.StatusNotFound)
		return
	}
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": "safety-net-" + strconv.FormatInt(id, 10) + ".eml"})
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, wErr := w.Write(entry.Body); wErr != nil {
		s.logErr("safety_net.download", wErr)
	}
}

func (s *Server) handleDeleteSafetyNet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	deleted, dErr := s.safetyNet.Delete(id)
	if dErr != nil {
		s.fail(w, "could not delete safety net entry", dErr, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "safety net entry not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "safety_net.delete", logging.Fields{"id": id})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handlePurgeSafetyNet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		All bool `json:"all"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
	}
	var deleted int64
	var err error
	if req.All {
		deleted, err = s.safetyNet.PurgeAll()
	} else {
		deleted, err = s.safetyNet.PurgeExpired(time.Now())
	}
	if err != nil {
		s.fail(w, "could not purge safety net", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "safety_net.purge", logging.Fields{"all": req.All, "deleted": deleted})
	writeJSON(w, map[string]any{"deleted": deleted, "all": req.All})
}
