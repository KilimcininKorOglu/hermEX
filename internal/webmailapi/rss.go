package webmailapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/rss"
	"hermex/internal/ssrfguard"
)

const rssSyncPollInterval = 5 * time.Minute

type rssSettingsProvider interface {
	GetRSSSettings() (directory.RSSSettings, bool, error)
}

type rssDomainLister interface {
	ListDomains() ([]directory.DomainInfo, error)
	ListUsersInDomain(domainID int64) ([]directory.UserInfo, error)
}

type rssSettingsJSON struct {
	Enabled           bool `json:"enabled"`
	MinRefreshSec     int  `json:"minRefreshSec"`
	DefaultRefreshSec int  `json:"defaultRefreshSec"`
	MaxFeedsPerUser   int  `json:"maxFeedsPerUser"`
	MaxItemsPerFeed   int  `json:"maxItemsPerFeed"`
	MaxFeedBytes      int  `json:"maxFeedBytes"`
}

type rssFeedJSON struct {
	ID                 int64  `json:"id"`
	FolderID           string `json:"folderId"`
	Name               string `json:"name"`
	URL                string `json:"url"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
	LastSyncAt         int64  `json:"lastSyncAt"`
	NextSyncAt         int64  `json:"nextSyncAt"`
	LastStatus         string `json:"lastStatus"`
	LastError          string `json:"lastError,omitempty"`
	ItemCount          int    `json:"itemCount"`
	UnreadCount        int    `json:"unreadCount"`
	Added              int    `json:"added,omitempty"`
}

type createRSSFeedRequest struct {
	Name               string `json:"name"`
	URL                string `json:"url"`
	RefreshIntervalSec int    `json:"refreshIntervalSec,omitempty"`
}

type updateRSSFeedRequest struct {
	Name               string `json:"name"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
}

func (s *Server) effectiveRSSSettings() directory.RSSSettings {
	providers := []any{s.auth, s.accounts}
	for i := range providers {
		p, ok := providers[i].(rssSettingsProvider)
		if !ok {
			continue
		}
		st, found, err := p.GetRSSSettings()
		if err != nil {
			logError("rss-settings-read", err, logging.Fields{})
			return directory.DefaultRSSSettings()
		}
		if found {
			return st
		}
		return directory.DefaultRSSSettings()
	}
	return directory.DefaultRSSSettings()
}

func (s *Server) rssAllowInternal(policy directory.RSSSettings) bool {
	return policy.AllowInternalHTTP || s.unsubAllowInternal
}

func toRSSSettingsJSON(st directory.RSSSettings) rssSettingsJSON {
	return rssSettingsJSON{
		Enabled:           st.Enabled,
		MinRefreshSec:     st.MinRefreshSec,
		DefaultRefreshSec: st.DefaultRefreshSec,
		MaxFeedsPerUser:   st.MaxFeedsPerUser,
		MaxItemsPerFeed:   st.MaxItemsPerFeed,
		MaxFeedBytes:      st.MaxFeedBytes,
	}
}

func toRSSFeedJSON(st *objectstore.Store, f objectstore.RSSFeed) rssFeedJSON {
	unread := 0
	if msgs, err := st.ListMessages(f.FolderID); err == nil {
		for i := range msgs {
			if msgs[i].Flags&objectstore.FlagSeen == 0 {
				unread++
			}
		}
	}
	return rssFeedJSON{
		ID:                 f.ID,
		FolderID:           customSlug(f.FolderID),
		Name:               f.Name,
		URL:                f.URL,
		RefreshIntervalSec: f.RefreshIntervalSec,
		LastSyncAt:         f.LastSyncAt,
		NextSyncAt:         f.NextSyncAt,
		LastStatus:         f.LastStatus,
		LastError:          f.LastError,
		ItemCount:          f.ItemCount,
		UnreadCount:        unread,
	}
}

func clampRSSRefresh(raw int, policy directory.RSSSettings) int {
	if raw <= 0 {
		return policy.DefaultRefreshSec
	}
	if raw < policy.MinRefreshSec {
		return policy.MinRefreshSec
	}
	if raw > directory.MaxRSSDefaultRefreshSec {
		return directory.MaxRSSDefaultRefreshSec
	}
	return raw
}

func (s *Server) handleGetRSSSettingsWebmail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, toRSSSettingsJSON(s.effectiveRSSSettings()))
}

func (s *Server) handleListRSSFeeds(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	feeds, err := st.ListRSSFeeds()
	if err != nil {
		logError("rss-list", err, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list feeds"})
		return
	}
	out := make([]rssFeedJSON, 0, len(feeds))
	for i := range feeds {
		out = append(out, toRSSFeedJSON(st, feeds[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"feeds":    out,
		"settings": toRSSSettingsJSON(s.effectiveRSSSettings()),
	})
}

func (s *Server) handleCreateRSSFeed(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	policy := s.effectiveRSSSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "RSS feeds are disabled by policy"})
		return
	}
	req, err := s.parseCreateRSSFeedRequest(r, policy)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := checkRSSFeedQuota(st, policy); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "RSS Feed"
	}
	feed, err := st.CreateRSSFeed(name, strings.TrimSpace(req.URL), clampRSSRefresh(req.RefreshIntervalSec, policy), time.Now().Unix())
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "feed URL already exists or folder unavailable"})
		return
	}
	synced, added := s.syncRSSFeed(r.Context(), st, feed, policy)
	out := toRSSFeedJSON(st, synced)
	out.Added = added
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) parseCreateRSSFeedRequest(r *http.Request, policy directory.RSSSettings) (createRSSFeedRequest, error) {
	var req createRSSFeedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return req, fmt.Errorf("invalid JSON")
	}
	u := strings.TrimSpace(req.URL)
	if len(u) > 2048 || ssrfguard.ValidateURL(u, s.rssAllowInternal(policy)) != nil {
		return req, fmt.Errorf("invalid or blocked feed URL")
	}
	return req, nil
}

func checkRSSFeedQuota(st *objectstore.Store, policy directory.RSSSettings) error {
	cur, err := st.ListRSSFeeds()
	if err != nil {
		return fmt.Errorf("could not check feed limit")
	}
	if len(cur) >= policy.MaxFeedsPerUser {
		return fmt.Errorf("maximum feed limit (%d) reached", policy.MaxFeedsPerUser)
	}
	return nil
}

func (s *Server) handleUpdateRSSFeed(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid feed id"})
		return
	}
	var req updateRSSFeedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	policy := s.effectiveRSSSettings()
	updated, found, err := st.UpdateRSSFeed(id, req.Name, clampRSSRefresh(req.RefreshIntervalSec, policy))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update feed"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "feed not found"})
		return
	}
	writeJSON(w, http.StatusOK, toRSSFeedJSON(st, updated))
}

func (s *Server) handleDeleteRSSFeed(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid feed id"})
		return
	}
	deleted, err := st.DeleteRSSFeed(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete feed"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "feed not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRefreshRSSFeed(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	policy := s.effectiveRSSSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "RSS feeds are disabled by policy"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid feed id"})
		return
	}
	feed, found, err := st.GetRSSFeed(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load feed"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "feed not found"})
		return
	}
	synced, added := s.syncRSSFeed(r.Context(), st, feed, policy)
	writeJSON(w, http.StatusOK, map[string]any{"feed": toRSSFeedJSON(st, synced), "added": added})
}

func (s *Server) handleRefreshAllRSSFeeds(w http.ResponseWriter, r *http.Request) {
	st, _, ok := s.openOwnMailStore(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	policy := s.effectiveRSSSettings()
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "RSS feeds are disabled by policy"})
		return
	}
	feeds, err := st.ListRSSFeeds()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list feeds"})
		return
	}
	totalAdded := 0
	out := make([]rssFeedJSON, 0, len(feeds))
	for i := range feeds {
		synced, added := s.syncRSSFeed(r.Context(), st, feeds[i], policy)
		totalAdded += added
		out = append(out, toRSSFeedJSON(st, synced))
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": out, "added": totalAdded})
}

func (s *Server) syncRSSFeed(ctx context.Context, st *objectstore.Store, feed objectstore.RSSFeed, policy directory.RSSSettings) (objectstore.RSSFeed, int) {
	now := time.Now().Unix()
	interval := clampRSSRefresh(feed.RefreshIntervalSec, policy)
	opt := rss.FetchOptions{
		AllowInternal: s.rssAllowInternal(policy),
		Timeout:       time.Duration(policy.HTTPTimeoutSec) * time.Second,
		MaxBytes:      int64(policy.MaxFeedBytes),
		ETag:          feed.ETag,
		LastModified:  feed.LastModified,
		Client:        s.unsubHTTP,
	}
	res, err := rss.Fetch(ctx, feed.URL, opt)
	if err != nil {
		return saveRSSError(st, feed, now, interval, err.Error()), 0
	}
	if res.NotModified {
		return saveRSSNotModified(st, feed, now, interval, res), 0
	}
	added := ingestRSSEntries(st, feed, res.Feed.Items, policy.MaxItemsPerFeed)
	count, cErr := st.CountRSSFeedItems(feed.ID)
	if cErr != nil {
		count = feed.ItemCount
	}
	upd := objectstore.RSSFeedSyncUpdate{
		ETag:         nonEmptyVal(res.ETag, feed.ETag),
		LastModified: nonEmptyVal(res.LastModified, feed.LastModified),
		LastSyncAt:   now,
		NextSyncAt:   now + int64(interval),
		LastStatus:   "ok",
		ItemCount:    count,
	}
	if uErr := st.UpdateRSSFeedSync(feed.ID, upd); uErr != nil {
		st.LogSwallowedError("rss.sync_update", uErr)
	}
	applyRSSSyncFields(&feed, upd)
	return feed, added
}

func saveRSSError(st *objectstore.Store, feed objectstore.RSSFeed, now int64, interval int, msg string) objectstore.RSSFeed {
	upd := objectstore.RSSFeedSyncUpdate{
		ETag:         feed.ETag,
		LastModified: feed.LastModified,
		LastSyncAt:   now,
		NextSyncAt:   now + int64(interval),
		LastStatus:   "error",
		LastError:    msg,
		ItemCount:    feed.ItemCount,
	}
	if err := st.UpdateRSSFeedSync(feed.ID, upd); err != nil {
		st.LogSwallowedError("rss.sync_err_update", err)
	}
	applyRSSSyncFields(&feed, upd)
	return feed
}

func saveRSSNotModified(st *objectstore.Store, feed objectstore.RSSFeed, now int64, interval int, res rss.FetchResult) objectstore.RSSFeed {
	upd := objectstore.RSSFeedSyncUpdate{
		ETag:         nonEmptyVal(res.ETag, feed.ETag),
		LastModified: nonEmptyVal(res.LastModified, feed.LastModified),
		LastSyncAt:   now,
		NextSyncAt:   now + int64(interval),
		LastStatus:   "not_modified",
		ItemCount:    feed.ItemCount,
	}
	if err := st.UpdateRSSFeedSync(feed.ID, upd); err != nil {
		st.LogSwallowedError("rss.sync_304_update", err)
	}
	applyRSSSyncFields(&feed, upd)
	return feed
}

func applyRSSSyncFields(feed *objectstore.RSSFeed, upd objectstore.RSSFeedSyncUpdate) {
	feed.ETag = upd.ETag
	feed.LastModified = upd.LastModified
	feed.LastSyncAt = upd.LastSyncAt
	feed.NextSyncAt = upd.NextSyncAt
	feed.LastStatus = upd.LastStatus
	feed.LastError = upd.LastError
	feed.ItemCount = upd.ItemCount
}

func ingestRSSEntries(st *objectstore.Store, feed objectstore.RSSFeed, items []rss.Entry, maxItems int) int {
	added := 0
	for i := range items {
		if i >= maxItems {
			break
		}
		entry := items[i]
		seen, err := st.HasRSSFeedItem(feed.ID, entry.Key)
		if err != nil || seen {
			continue
		}
		raw := rss.BuildMIME(feed.Name, feed.URL, entry)
		info, aErr := st.AppendRSSMessage(feed.FolderID, raw, entry.Published)
		if aErr != nil {
			st.LogSwallowedError("rss.append", aErr)
			continue
		}
		if rErr := st.RecordRSSFeedItem(feed.ID, entry.Key, info.ID, entry.Published.Unix()); rErr != nil {
			st.LogSwallowedError("rss.record", rErr)
			continue
		}
		added++
	}
	if pErr := st.PruneRSSFeedItems(feed.ID, feed.FolderID, maxItems); pErr != nil {
		st.LogSwallowedError("rss.prune", pErr)
	}
	return added
}

// RunRSSSync periodically refreshes due RSS/Atom feeds for local mailboxes.
func (s *Server) RunRSSSync(ctx context.Context) {
	tick := time.NewTicker(rssSyncPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.pollDueRSSFeeds(ctx)
		}
	}
}

func (s *Server) pollDueRSSFeeds(ctx context.Context) {
	policy := s.effectiveRSSSettings()
	if !policy.Enabled {
		return
	}
	dl, ok := s.auth.(rssDomainLister)
	if !ok {
		return
	}
	domains, err := dl.ListDomains()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for i := range domains {
		users, uErr := dl.ListUsersInDomain(domains[i].ID)
		if uErr != nil {
			continue
		}
		for j := range users {
			if ctx.Err() != nil {
				return
			}
			if s.accounts == nil {
				continue
			}
			mbPath, ok := s.accounts.Resolve(users[j].Username)
			if !ok {
				continue
			}
			s.syncUserDueRSSFeeds(ctx, mbPath, policy, now)
		}
	}
}

func (s *Server) syncUserDueRSSFeeds(ctx context.Context, mailboxPath string, policy directory.RSSSettings, now int64) {
	if strings.TrimSpace(mailboxPath) == "" {
		return
	}
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return
	}
	defer closeStore(st)
	feeds, err := st.ListRSSFeeds()
	if err != nil {
		return
	}
	for i := range feeds {
		if ctx.Err() != nil {
			return
		}
		if feeds[i].NextSyncAt <= now {
			s.syncRSSFeed(ctx, st, feeds[i], policy)
		}
	}
}
