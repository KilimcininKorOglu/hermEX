package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

type itemVersionSettingsPatch struct {
	Enabled             *bool `json:"enabled"`
	IncludePersonal     *bool `json:"include_personal"`
	RequireLock         *bool `json:"require_lock"`
	MaxRevisionsPerItem *int  `json:"max_revisions_per_item"`
	RetentionDays       *int  `json:"retention_days"`
}

func mergeItemVersionSettingsPatch(base directory.ItemVersionSettings, req itemVersionSettingsPatch) directory.ItemVersionSettings {
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.IncludePersonal != nil {
		base.IncludePersonal = *req.IncludePersonal
	}
	if req.RequireLock != nil {
		base.RequireLock = *req.RequireLock
	}
	if req.MaxRevisionsPerItem != nil {
		base.MaxRevisionsPerItem = *req.MaxRevisionsPerItem
	}
	if req.RetentionDays != nil {
		base.RetentionDays = *req.RetentionDays
	}
	return base
}

func (s *Server) handleGetItemVersionSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetItemVersionSettings()
	if err != nil {
		s.fail(w, "could not read item version settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetItemVersionSettings(w http.ResponseWriter, r *http.Request) {
	var req itemVersionSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetItemVersionSettings()
	if err != nil {
		s.fail(w, "could not read item version settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultItemVersionSettings()
	}
	cfg := mergeItemVersionSettingsPatch(cur, req)
	if err := s.dir.SetItemVersionSettings(cfg); err != nil {
		http.Error(w, "invalid item version settings", http.StatusBadRequest)
		return
	}
	if saved, ok, gerr := s.dir.GetItemVersionSettings(); gerr == nil && ok {
		cfg = saved
	}
	s.auditVersioningAction(r, "item_version_settings.update", "item_versioning", "global", map[string]any{
		"enabled":                cfg.Enabled,
		"include_personal":       cfg.IncludePersonal,
		"require_lock":           cfg.RequireLock,
		"max_revisions_per_item": cfg.MaxRevisionsPerItem,
		"retention_days":         cfg.RetentionDays,
	})
	writeJSON(w, cfg)
}

type pruneItemRevisionsReq struct {
	MaxRevisionsPerItem int `json:"max_revisions_per_item"`
	RetentionDays       int `json:"retention_days"`
}

func (s *Server) handlePruneItemRevisions(w http.ResponseWriter, r *http.Request) {
	var req pruneItemRevisionsReq
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}
	cfg, found, err := s.dir.GetItemVersionSettings()
	if err != nil {
		s.fail(w, "could not read item version settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	maxKeep := cfg.MaxRevisionsPerItem
	if req.MaxRevisionsPerItem > 0 {
		maxKeep = req.MaxRevisionsPerItem
	}
	retDays := cfg.RetentionDays
	if req.RetentionDays > 0 {
		retDays = req.RetentionDays
	}
	pruned, scanned := s.pruneAllLocalItemRevisions(maxKeep, retDays, time.Now())
	s.auditVersioningAction(r, "item_revisions.prune", "item_versioning", "global", map[string]any{
		"pruned":                 pruned,
		"stores_scanned":         scanned,
		"max_revisions_per_item": maxKeep,
		"retention_days":         retDays,
	})
	writeJSON(w, map[string]any{
		"pruned":                 pruned,
		"stores_scanned":         scanned,
		"max_revisions_per_item": maxKeep,
		"retention_days":         retDays,
	})
}

func (s *Server) pruneAllLocalItemRevisions(maxKeep, retDays int, now time.Time) (int64, int) {
	uPruned, uScanned := s.pruneUserItemRevisions(maxKeep, retDays, now)
	dPruned, dScanned := s.pruneDomainItemRevisions(maxKeep, retDays, now)
	return uPruned + dPruned, uScanned + dScanned
}

func (s *Server) pruneUserItemRevisions(maxKeep, retDays int, now time.Time) (int64, int) {
	users, err := s.dir.ListUsers()
	if err != nil {
		return 0, 0
	}
	var pruned int64
	var scanned int
	for _, u := range users {
		detail, found, dErr := s.dir.GetUser(u.Username)
		if dErr != nil || !found || detail.Maildir == "" {
			continue
		}
		if n, ok := s.pruneOneStoreRevisions(detail.Maildir, maxKeep, retDays, now); ok {
			pruned += n
			scanned++
		}
	}
	return pruned, scanned
}

func (s *Server) pruneDomainItemRevisions(maxKeep, retDays int, now time.Time) (int64, int) {
	if s.pub == nil {
		return 0, 0
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return 0, 0
	}
	var pruned int64
	var scanned int
	for _, d := range domains {
		st, oErr := s.pub.OpenForDomain(d.Name)
		if oErr != nil {
			continue
		}
		n, pErr := st.PruneItemRevisions(maxKeep, retDays, now)
		if cErr := st.Close(); cErr != nil {
			s.logErr("versioning.prune_pub_close", cErr)
		}
		if pErr == nil {
			pruned += n
			scanned++
		}
	}
	return pruned, scanned
}

func (s *Server) pruneOneStoreRevisions(maildir string, maxKeep, retDays int, now time.Time) (int64, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return 0, false
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logErr("versioning.prune_close", cErr)
		}
	}()
	n, err := st.PruneItemRevisions(maxKeep, retDays, now)
	if err != nil {
		return 0, false
	}
	return n, true
}

type adminRevQuery struct {
	mailbox string
	domain  string
	msgID   int64
	limit   int
}

func parseAdminRevQuery(r *http.Request) (adminRevQuery, string) {
	q := adminRevQuery{
		mailbox: strings.TrimSpace(r.URL.Query().Get("mailbox")),
		domain:  strings.TrimSpace(r.URL.Query().Get("domain")),
		limit:   50,
	}
	if q.mailbox == "" && q.domain == "" {
		return adminRevQuery{}, "mailbox or domain is required"
	}
	msgID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("message_id")), 10, 64)
	if err != nil || msgID <= 0 {
		return adminRevQuery{}, "valid message_id is required"
	}
	q.msgID = msgID
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, pErr := strconv.Atoi(raw); pErr == nil && n > 0 && n <= 200 {
			q.limit = n
		}
	}
	return q, ""
}

func (s *Server) handleListAdminItemRevisions(w http.ResponseWriter, r *http.Request) {
	q, errMsg := parseAdminRevQuery(r)
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	st, status, openErr := s.openAdminVersionStore(q.mailbox, q.domain)
	if st == nil {
		http.Error(w, openErr, status)
		return
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logErr("versioning.list_close", cErr)
		}
	}()
	revs, err := st.ListItemRevisions(q.msgID, q.limit)
	if err != nil {
		s.fail(w, "could not list item revisions", err, http.StatusInternalServerError)
		return
	}
	if revs == nil {
		revs = []objectstore.ItemRevisionMeta{}
	}
	stats, sErr := st.ItemVersionStats()
	if sErr != nil {
		stats = objectstore.ItemVersionStats{}
	}
	writeJSON(w, map[string]any{"revisions": revs, "stats": stats})
}

func (s *Server) openAdminVersionStore(mailbox, domain string) (*objectstore.Store, int, string) {
	if mailbox != "" {
		u, found, err := s.dir.GetUser(mailbox)
		if err != nil {
			return nil, http.StatusInternalServerError, "could not look up mailbox"
		}
		if !found || u.Maildir == "" {
			return nil, http.StatusNotFound, "mailbox not found"
		}
		st, err := objectstore.OpenExisting(u.Maildir)
		if err != nil {
			return nil, http.StatusNotFound, "mailbox store unavailable"
		}
		return st, http.StatusOK, ""
	}
	if s.pub == nil {
		return nil, http.StatusNotFound, "public folder store unavailable"
	}
	st, err := s.pub.OpenForDomain(domain)
	if err != nil {
		return nil, http.StatusNotFound, "public folder store unavailable"
	}
	return st, http.StatusOK, ""
}

func (s *Server) fillItemVersionSettings(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetItemVersionSettings()
	if !s.noteRead(failed, "itemVersioning", "what.itemVersionSettings", err) {
		return
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	data["ItemVerEnabled"] = cfg.Enabled
	data["ItemVerIncludePersonal"] = cfg.IncludePersonal
	data["ItemVerRequireLock"] = cfg.RequireLock
	data["ItemVerMaxRevisions"] = cfg.MaxRevisionsPerItem
	data["ItemVerRetentionDays"] = cfg.RetentionDays
}

func (s *Server) handleUISaveItemVersionSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg := directory.ItemVersionSettings{
		Enabled:             formCheck(r, "item_ver_enabled"),
		IncludePersonal:     formCheck(r, "item_ver_include_personal"),
		RequireLock:         formCheck(r, "item_ver_require_lock"),
		MaxRevisionsPerItem: formInt(r, "max_revisions_per_item"),
		RetentionDays:       formInt(r, "retention_days"),
	}
	if err := s.dir.SetItemVersionSettings(cfg); err != nil {
		s.render(w, r, "versioning-panel", s.settingsPageData(r, s.failNotice("itemVersioning.saveFailed", err)))
		return
	}
	s.auditVersioningAction(r, "item_version_settings.update", "item_versioning", "global", map[string]any{
		"enabled":                cfg.Enabled,
		"include_personal":       cfg.IncludePersonal,
		"require_lock":           cfg.RequireLock,
		"max_revisions_per_item": cfg.MaxRevisionsPerItem,
		"retention_days":         cfg.RetentionDays,
	})
	s.render(w, r, "versioning-panel", s.settingsPageData(r, okNotice("itemVersioning.saved")))
}

func (s *Server) handleUIPruneItemRevisions(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg, found, err := s.dir.GetItemVersionSettings()
	if err != nil {
		s.render(w, r, "versioning-panel", s.settingsPageData(r, s.failNotice("itemVersioning.pruneFailed", err)))
		return
	}
	if !found {
		cfg = directory.DefaultItemVersionSettings()
	}
	pruned, scanned := s.pruneAllLocalItemRevisions(cfg.MaxRevisionsPerItem, cfg.RetentionDays, time.Now())
	s.auditVersioningAction(r, "item_revisions.prune", "item_versioning", "global", map[string]any{
		"pruned":                 pruned,
		"stores_scanned":         scanned,
		"max_revisions_per_item": cfg.MaxRevisionsPerItem,
		"retention_days":         cfg.RetentionDays,
	})
	s.render(w, r, "versioning-panel", s.settingsPageData(r, okNotice("itemVersioning.pruned")))
}

func (s *Server) auditVersioningAction(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func (s *Server) logErr(name string, err error) {
	if s.logger != nil && err != nil {
		s.logger.Error(logging.Admin, name, logging.Fields{"err": err.Error()})
	}
}
