package webmailapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/roomkiosk"
	"hermex/internal/serve"
)

const (
	kioskCookieName = "hermex_kiosk"
	kioskCookieTTL  = 30 * 24 * time.Hour
	kioskSweepEvery = 30 * time.Second
)

type roomKioskStore interface {
	GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error)
	GetRoomKioskConfig(roomEmail string) (directory.RoomKioskConfig, bool, error)
	GetRoomKioskConfigBySlug(slug string) (directory.RoomKioskConfig, bool, error)
	ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error)
	UpsertRoomMeetingCheckin(rec directory.RoomMeetingCheckin) (directory.RoomMeetingCheckin, error)
	GetRoomMeetingCheckin(roomEmail, icalUID string, occStart int64) (directory.RoomMeetingCheckin, bool, error)
	ListRoomMeetingCheckins(roomEmail string, limit int) ([]directory.RoomMeetingCheckin, error)
	TryClaimRoomAutoRelease(rec directory.RoomMeetingCheckin) (bool, error)
	ListCateringCatalogItems(domainID int64, activeOnly bool) ([]directory.CateringCatalogItem, error)
	GetCateringCatalogItem(id int64) (directory.CateringCatalogItem, bool, error)
	CreateRoomServiceRequest(req directory.RoomServiceRequest) (int64, error)
	GetRoomServiceRequest(id int64) (directory.RoomServiceRequest, bool, error)
	ListRoomServiceRequests(roomEmail, requesterEmail, status string, limit int) ([]directory.RoomServiceRequest, error)
	UpdateRoomServiceRequestStatus(id int64, status string) (bool, error)
	AutoCancelRoomServiceRequestsForOccurrence(roomEmail, icalUID string, occStart int64) ([]directory.RoomServiceRequest, error)
}

type routeLookup interface {
	ResolveRoute(address string) (maildir string, homeserver int, ok bool)
}

type kioskCookieClaims struct {
	Slug        string `json:"slug"`
	TokenDigest string `json:"dig"`
	Exp         int64  `json:"exp"`
}

func (s *Server) kioskDB() (roomKioskStore, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if ks, ok := cands[i].(roomKioskStore); ok && ks != nil {
			return ks, true
		}
	}
	return nil, false
}

func (s *Server) kioskMailer() roomkiosk.MailSender {
	if s.accounts == nil {
		return nil
	}
	return func(from string, recipients []string, raw []byte, at time.Time) error {
		_, _, err := mta.SendAndRelay(s.accounts, s.spool, from, recipients, raw, at)
		return err
	}
}

func kioskTokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

func mintKioskCookie(secret []byte, slug, token string, exp time.Time) (string, error) {
	raw, err := json.Marshal(kioskCookieClaims{
		Slug:        strings.ToLower(strings.TrimSpace(slug)),
		TokenDigest: kioskTokenDigest(token),
		Exp:         exp.Unix(),
	})
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("kiosk:" + payload)); err != nil {
		return "", err
	}
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func verifyKioskCookie(secret []byte, rawCookie, slug, expectedToken string, now time.Time) bool {
	payload, sigStr, ok := strings.Cut(rawCookie, ".")
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("kiosk:" + payload)); err != nil {
		return false
	}
	wantSig := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || subtle.ConstantTimeCompare(gotSig, wantSig) != 1 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var claims kioskCookieClaims
	if err := json.Unmarshal(decoded, &claims); err != nil {
		return false
	}
	if claims.Exp < now.Unix() {
		return false
	}
	if !strings.EqualFold(claims.Slug, strings.TrimSpace(slug)) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(claims.TokenDigest), []byte(kioskTokenDigest(expectedToken))) == 1
}

func effectiveKioskPolicy(store roomKioskStore) (directory.RoomKioskSettings, error) {
	st, found, err := store.GetRoomKioskSettings()
	if err != nil {
		return directory.RoomKioskSettings{}, err
	}
	if !found {
		return directory.DefaultRoomKioskSettings(), nil
	}
	return st, nil
}

func (s *Server) lookupEnabledKiosk(w http.ResponseWriter, r *http.Request) (roomKioskStore, directory.RoomKioskSettings, directory.RoomKioskConfig, bool) {
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "room kiosk unavailable"})
		return nil, directory.RoomKioskSettings{}, directory.RoomKioskConfig{}, false
	}
	policy, err := effectiveKioskPolicy(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy unavailable"})
		return nil, directory.RoomKioskSettings{}, directory.RoomKioskConfig{}, false
	}
	if !policy.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "room kiosks disabled"})
		return nil, directory.RoomKioskSettings{}, directory.RoomKioskConfig{}, false
	}
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	cfg, found, err := store.GetRoomKioskConfigBySlug(slug)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "room lookup failed"})
		return nil, directory.RoomKioskSettings{}, directory.RoomKioskConfig{}, false
	}
	if !found || !cfg.KioskEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "room kiosk not found"})
		return nil, directory.RoomKioskSettings{}, directory.RoomKioskConfig{}, false
	}
	return store, policy, cfg, true
}

func (s *Server) authorizeKioskRequest(w http.ResponseWriter, r *http.Request, cfg directory.RoomKioskConfig) bool {
	if tok := strings.TrimSpace(r.Header.Get("X-Kiosk-Token")); tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(cfg.KioskToken)) == 1 {
			return true
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid kiosk token"})
		return false
	}
	if ck, err := r.Cookie(kioskCookieName); err == nil {
		if verifyKioskCookie(s.secret, ck.Value, cfg.Slug, cfg.KioskToken, time.Now()) {
			return true
		}
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "kiosk session required"})
	return false
}

func (s *Server) verifyKioskActionPIN(w http.ResponseWriter, r *http.Request, cfg directory.RoomKioskConfig, pin string) bool {
	if !cfg.HasPIN {
		return true
	}
	key := "kiosk-pin:" + cfg.Slug
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, key) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many invalid PIN attempts"})
		return false
	}
	if !directory.VerifyRoomKioskPIN(cfg.PINHash, pin) {
		s.limiter.Fail(addr, key)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid PIN"})
		return false
	}
	s.limiter.Succeed(addr, key)
	return true
}

func (s *Server) handlePublicRoomSession(w http.ResponseWriter, r *http.Request) {
	_, _, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok {
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(cfg.KioskToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid kiosk token"})
		return
	}
	exp := time.Now().Add(kioskCookieTTL)
	val, err := mintKioskCookie(s.secret, cfg.Slug, cfg.KioskToken, exp)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session mint failed"})
		return
	}
	// #nosec G124 -- Secure tracks TLS termination config matching handleLogin.
	http.SetCookie(w, &http.Cookie{
		Name:     kioskCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
		Expires:  exp,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"slug":        cfg.Slug,
		"roomEmail":   cfg.RoomEmail,
		"pinRequired": cfg.HasPIN,
	})
}

func (s *Server) roomDisplayMeta(roomEmail string) (name string, capacity int, tz string) {
	name = roomEmail
	type galReader interface {
		ListAllRooms() ([]directory.GALEntry, error)
	}
	if gr, ok := s.auth.(galReader); ok {
		if rooms, err := gr.ListAllRooms(); err == nil {
			for i := range rooms {
				if strings.EqualFold(rooms[i].Address, roomEmail) {
					name = rooms[i].DisplayName
					capacity = rooms[i].Capacity
					break
				}
			}
		}
	}
	if loc := directory.UserZone(s.accounts, roomEmail); loc != nil {
		tz = loc.String()
	}
	return name, capacity, tz
}

func (s *Server) roomDomainID(roomEmail string) int64 {
	type domReader interface {
		ListDomains() ([]directory.DomainInfo, error)
	}
	dom := directory.AddressDomain(roomEmail)
	if dr, ok := s.auth.(domReader); ok {
		if doms, err := dr.ListDomains(); err == nil {
			for i := range doms {
				if strings.EqualFold(doms[i].Name, dom) {
					return doms[i].ID
				}
			}
		}
	}
	return 0
}

func (s *Server) handlePublicRoomDisplay(w http.ResponseWriter, r *http.Request) {
	store, policy, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok || !s.authorizeKioskRequest(w, r, cfg) {
		return
	}
	checkins, err := store.ListRoomMeetingCheckins(cfg.RoomEmail, 200)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "checkins unavailable"})
		return
	}
	name, capSeats, tz := s.roomDisplayMeta(cfg.RoomEmail)
	ds, err := s.fetchRoomDisplayState(r.Context(), cfg, policy, name, capSeats, checkins, tz)
	if err != nil {
		logError("room-kiosk-display", err, logging.Fields{"room": cfg.RoomEmail})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "display unavailable"})
		return
	}
	catalog := []directory.CateringCatalogItem{}
	if policy.AllowServiceRequests {
		if items, cErr := store.ListCateringCatalogItems(s.roomDomainID(cfg.RoomEmail), true); cErr == nil {
			catalog = items
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"display":       ds,
		"cateringItems": catalog,
	})
}

func (s *Server) fetchRoomDisplayState(
	ctx context.Context,
	cfg directory.RoomKioskConfig,
	policy directory.RoomKioskSettings,
	name string,
	capacity int,
	checkins []directory.RoomMeetingCheckin,
	fallbackTZ string,
) (roomkiosk.DisplayState, error) {
	if nodeID, remote := s.remoteUserNode(cfg.RoomEmail); remote {
		resp, err := s.Bridge.RoomKiosk(ctx, nodeID, podbridge.RoomKioskReq{
			Action:     "state",
			RoomEmail:  cfg.RoomEmail,
			RoomName:   name,
			Capacity:   capacity,
			Config:     cfg,
			Policy:     policy,
			Checkins:   checkins,
			FallbackTZ: fallbackTZ,
		})
		if err != nil {
			return roomkiosk.DisplayState{}, err
		}
		if resp.State == nil {
			return roomkiosk.DisplayState{}, errors.New("empty remote display state")
		}
		return *resp.State, nil
	}
	maildir, ok := s.accounts.Resolve(cfg.RoomEmail)
	if !ok {
		return roomkiosk.DisplayState{}, errors.New("room mailbox not found")
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return roomkiosk.DisplayState{}, err
	}
	defer closeStore(st)
	return roomkiosk.BuildDisplayState(st, cfg, policy, name, capacity, checkins, time.Now().UTC(), fallbackTZ)
}

func (s *Server) handlePublicRoomBookNow(w http.ResponseWriter, r *http.Request) {
	store, policy, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok || !s.authorizeKioskRequest(w, r, cfg) {
		return
	}
	var req struct {
		PIN             string `json:"pin"`
		DurationMinutes int    `json:"durationMinutes"`
		Subject         string `json:"subject"`
		OrganizerName   string `json:"organizerName"`
		OrganizerEmail  string `json:"organizerEmail"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.verifyKioskActionPIN(w, r, cfg, req.PIN) {
		return
	}
	maxMin := directory.EffectiveBookNowMaxMinutes(cfg, policy)
	bookReq := roomkiosk.BookNowRequest{
		DurationMinutes: req.DurationMinutes,
		Subject:         req.Subject,
		OrganizerName:   req.OrganizerName,
		OrganizerEmail:  req.OrganizerEmail,
	}
	res, status, err := s.runRoomBookNow(r.Context(), cfg.RoomEmail, bookReq, maxMin)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if _, ckErr := store.UpsertRoomMeetingCheckin(directory.RoomMeetingCheckin{
		RoomEmail:       cfg.RoomEmail,
		ICalUID:         res.ICalUID,
		OccurrenceStart: res.Start.Unix(),
		OccurrenceEnd:   res.End.Unix(),
		OrganizerEmail:  res.OrganizerEmail,
		Subject:         res.Subject,
		Status:          directory.RoomCheckinStatusBookedNow,
		Actor:           "kiosk",
	}); ckErr != nil {
		logError("room-kiosk-booknow-checkin", ckErr, logging.Fields{"room": cfg.RoomEmail})
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) runRoomBookNow(ctx context.Context, roomEmail string, req roomkiosk.BookNowRequest, maxMin int) (roomkiosk.BookNowResult, int, error) {
	if nodeID, remote := s.remoteUserNode(roomEmail); remote {
		resp, err := s.Bridge.RoomKiosk(ctx, nodeID, podbridge.RoomKioskReq{
			Action:     "book_now",
			RoomEmail:  roomEmail,
			BookNow:    req,
			MaxMinutes: maxMin,
		})
		if err != nil {
			if strings.Contains(err.Error(), "already booked") {
				return roomkiosk.BookNowResult{}, http.StatusConflict, err
			}
			return roomkiosk.BookNowResult{}, http.StatusBadRequest, err
		}
		if resp.BookNow == nil {
			return roomkiosk.BookNowResult{}, http.StatusInternalServerError, errors.New("empty booking response")
		}
		return *resp.BookNow, http.StatusCreated, nil
	}
	maildir, ok := s.accounts.Resolve(roomEmail)
	if !ok {
		return roomkiosk.BookNowResult{}, http.StatusNotFound, errors.New("room mailbox not found")
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return roomkiosk.BookNowResult{}, http.StatusInternalServerError, errors.New("room store unavailable")
	}
	defer closeStore(st)
	res, err := roomkiosk.BookNow(st, roomEmail, req, maxMin, time.Now().UTC())
	if errors.Is(err, roomkiosk.ErrSlotConflict) {
		return roomkiosk.BookNowResult{}, http.StatusConflict, err
	}
	if err != nil {
		return roomkiosk.BookNowResult{}, http.StatusBadRequest, err
	}
	return res, http.StatusCreated, nil
}

func (s *Server) handlePublicRoomCheckIn(w http.ResponseWriter, r *http.Request) {
	store, _, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok || !s.authorizeKioskRequest(w, r, cfg) {
		return
	}
	var req struct {
		PIN             string `json:"pin"`
		ICalUID         string `json:"icalUid"`
		OccurrenceStart string `json:"occurrenceStart"`
		OccurrenceEnd   string `json:"occurrenceEnd"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.verifyKioskActionPIN(w, r, cfg, req.PIN) {
		return
	}
	start, err := time.Parse(time.RFC3339, strings.TrimSpace(req.OccurrenceStart))
	if err != nil || strings.TrimSpace(req.ICalUID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "icalUid and RFC3339 occurrenceStart required"})
		return
	}
	var endUnix int64
	if end, eErr := time.Parse(time.RFC3339, strings.TrimSpace(req.OccurrenceEnd)); eErr == nil {
		endUnix = end.Unix()
	}
	rec, err := store.UpsertRoomMeetingCheckin(directory.RoomMeetingCheckin{
		RoomEmail:       cfg.RoomEmail,
		ICalUID:         req.ICalUID,
		OccurrenceStart: start.Unix(),
		OccurrenceEnd:   endUnix,
		Status:          directory.RoomCheckinStatusCheckedIn,
		Actor:           "kiosk",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "check-in failed"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handlePublicRoomEndEarly(w http.ResponseWriter, r *http.Request) {
	store, policy, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok || !s.authorizeKioskRequest(w, r, cfg) {
		return
	}
	var req struct {
		PIN             string `json:"pin"`
		ICalUID         string `json:"icalUid"`
		OccurrenceStart string `json:"occurrenceStart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.verifyKioskActionPIN(w, r, cfg, req.PIN) {
		return
	}
	start, err := time.Parse(time.RFC3339, strings.TrimSpace(req.OccurrenceStart))
	if err != nil || strings.TrimSpace(req.ICalUID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "icalUid and RFC3339 occurrenceStart required"})
		return
	}
	res, status, err := s.runRoomEndEarly(r.Context(), cfg.RoomEmail, req.ICalUID, start)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if _, ckErr := store.UpsertRoomMeetingCheckin(directory.RoomMeetingCheckin{
		RoomEmail:       cfg.RoomEmail,
		ICalUID:         req.ICalUID,
		OccurrenceStart: start.Unix(),
		Status:          directory.RoomCheckinStatusEnded,
		Actor:           "kiosk",
	}); ckErr != nil {
		logError("room-kiosk-endearly-checkin", ckErr, logging.Fields{"room": cfg.RoomEmail})
	}
	s.autoCancelServiceNotifications(store, policy, cfg, req.ICalUID, start, time.Now().UTC())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) runRoomEndEarly(ctx context.Context, roomEmail, icalUID string, start time.Time) (roomkiosk.ReleaseResult, int, error) {
	if nodeID, remote := s.remoteUserNode(roomEmail); remote {
		resp, err := s.Bridge.RoomKiosk(ctx, nodeID, podbridge.RoomKioskReq{
			Action:          "end_early",
			RoomEmail:       roomEmail,
			ICalUID:         icalUID,
			OccurrenceStart: start,
		})
		if err != nil {
			if strings.Contains(err.Error(), "not found") {
				return roomkiosk.ReleaseResult{}, http.StatusNotFound, err
			}
			return roomkiosk.ReleaseResult{}, http.StatusInternalServerError, err
		}
		if resp.Release == nil {
			return roomkiosk.ReleaseResult{}, http.StatusInternalServerError, errors.New("empty release response")
		}
		return *resp.Release, http.StatusOK, nil
	}
	maildir, ok := s.accounts.Resolve(roomEmail)
	if !ok {
		return roomkiosk.ReleaseResult{}, http.StatusNotFound, errors.New("room mailbox not found")
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return roomkiosk.ReleaseResult{}, http.StatusInternalServerError, errors.New("room store unavailable")
	}
	defer closeStore(st)
	res, err := roomkiosk.EndEarly(st, icalUID, start, time.Now().UTC())
	if errors.Is(err, roomkiosk.ErrMeetingNotFound) {
		return roomkiosk.ReleaseResult{}, http.StatusNotFound, err
	}
	if err != nil {
		return roomkiosk.ReleaseResult{}, http.StatusInternalServerError, err
	}
	return res, http.StatusOK, nil
}

func (s *Server) autoCancelServiceNotifications(store roomKioskStore, policy directory.RoomKioskSettings, cfg directory.RoomKioskConfig, icalUID string, start, now time.Time) {
	cancelled, err := store.AutoCancelRoomServiceRequestsForOccurrence(cfg.RoomEmail, icalUID, start.Unix())
	if err != nil {
		logError("room-kiosk-service-cancel", err, logging.Fields{"room": cfg.RoomEmail})
		return
	}
	send := s.kioskMailer()
	for i := range cancelled {
		req := cancelled[i]
		notifyAddr := firstNonEmptyStr(req.NotifyEmail, cfg.CateringNotifyEmail, policy.CateringNotifyEmail)
		if nErr := roomkiosk.NotifyCatering(send, cfg.RoomEmail, notifyAddr, req, "ended_early", now); nErr != nil {
			logError("room-kiosk-service-notify", nErr, logging.Fields{"room": cfg.RoomEmail})
		}
	}
}

type createServiceRequestPayload struct {
	PIN             string `json:"pin"`
	RoomEmail       string `json:"roomEmail"`
	EventUID        string `json:"eventUid"`
	ICalUID         string `json:"icalUid"`
	OccurrenceStart string `json:"occurrenceStart"`
	OccurrenceEnd   string `json:"occurrenceEnd"`
	RequestType     string `json:"requestType"`
	CateringItemID  int64  `json:"cateringItemId"`
	ItemName        string `json:"itemName"`
	EquipmentEmail  string `json:"equipmentEmail"`
	Quantity        int    `json:"quantity"`
	Notes           string `json:"notes"`
}

func (s *Server) handlePublicRoomServiceRequest(w http.ResponseWriter, r *http.Request) {
	store, policy, cfg, ok := s.lookupEnabledKiosk(w, r)
	if !ok || !s.authorizeKioskRequest(w, r, cfg) {
		return
	}
	if !policy.AllowServiceRequests {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "service requests disabled"})
		return
	}
	var in createServiceRequestPayload
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.verifyKioskActionPIN(w, r, cfg, in.PIN) {
		return
	}
	in.RoomEmail = cfg.RoomEmail
	s.createServiceRequestCore(w, store, policy, cfg, "kiosk@"+directory.AddressDomain(cfg.RoomEmail), in)
}

func (s *Server) handleListCateringCatalog(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"items": []directory.CateringCatalogItem{}, "enabled": false})
		return
	}
	policy, err := effectiveKioskPolicy(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy unavailable"})
		return
	}
	items, err := store.ListCateringCatalogItems(s.roomDomainID(c.Email), true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "catalog unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "enabled": policy.AllowServiceRequests})
}

func (s *Server) handleListMyRoomServiceRequests(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"requests": []directory.RoomServiceRequest{}})
		return
	}
	reqs, err := store.ListRoomServiceRequests(strings.TrimSpace(r.URL.Query().Get("room")), c.Email, "", 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "list failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs})
}

func (s *Server) handleCreateRoomServiceRequest(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "room service unavailable"})
		return
	}
	policy, err := effectiveKioskPolicy(store)
	if err != nil || !policy.AllowServiceRequests {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "service requests disabled"})
		return
	}
	var in createServiceRequestPayload
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	cfg, _, err := store.GetRoomKioskConfig(in.RoomEmail)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "room lookup failed"})
		return
	}
	if cfg.RoomEmail == "" {
		cfg.RoomEmail = strings.ToLower(strings.TrimSpace(in.RoomEmail))
	}
	s.createServiceRequestCore(w, store, policy, cfg, c.Email, in)
}

func (s *Server) createServiceRequestCore(
	w http.ResponseWriter,
	store roomKioskStore,
	policy directory.RoomKioskSettings,
	cfg directory.RoomKioskConfig,
	requester string,
	in createServiceRequestPayload,
) {
	reqType := strings.ToLower(strings.TrimSpace(in.RequestType))
	if reqType == "" {
		reqType = directory.RoomServiceTypeCatering
	}
	itemName := strings.TrimSpace(in.ItemName)
	notifyAddr := firstNonEmptyStr(cfg.CateringNotifyEmail, policy.CateringNotifyEmail)
	if reqType == directory.RoomServiceTypeCatering && in.CateringItemID > 0 {
		item, found, err := store.GetCateringCatalogItem(in.CateringItemID)
		if err != nil || !found || !item.Active {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "catering item not available"})
			return
		}
		itemName = item.Name
		notifyAddr = firstNonEmptyStr(item.DefaultNotifyEmail, notifyAddr)
	}
	if in.Quantity <= 0 {
		in.Quantity = 1
	}
	startUnix, endUnix := parseOptionalSpan(in.OccurrenceStart, in.OccurrenceEnd)
	rec := directory.RoomServiceRequest{
		RoomEmail:       cfg.RoomEmail,
		EventUID:        in.EventUID,
		ICalUID:         in.ICalUID,
		OccurrenceStart: startUnix,
		OccurrenceEnd:   endUnix,
		RequesterEmail:  requester,
		RequestType:     reqType,
		CateringItemID:  in.CateringItemID,
		ItemName:        itemName,
		EquipmentEmail:  strings.ToLower(strings.TrimSpace(in.EquipmentEmail)),
		Quantity:        in.Quantity,
		Notes:           in.Notes,
		Status:          directory.RoomServiceStatusRequested,
		NotifyEmail:     notifyAddr,
	}
	id, err := store.CreateRoomServiceRequest(rec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rec.ID = id
	s.notifyCreatedServiceRequest(cfg.RoomEmail, requester, rec, startUnix, endUnix)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) notifyCreatedServiceRequest(roomEmail, requester string, rec directory.RoomServiceRequest, startUnix, endUnix int64) {
	now := time.Now().UTC()
	send := s.kioskMailer()
	if rec.RequestType == directory.RoomServiceTypeEquipment && rec.EquipmentEmail != "" {
		start := time.Unix(startUnix, 0).UTC()
		end := time.Unix(endUnix, 0).UTC()
		if startUnix <= 0 {
			start = now
			end = now.Add(30 * time.Minute)
		}
		if err := roomkiosk.SendEquipmentInvite(send, requester, rec.EquipmentEmail, roomEmail, rec.ICalUID, rec.ItemName, start, end, now); err != nil {
			logError("room-equipment-invite", err, logging.Fields{"room": roomEmail, "equipment": rec.EquipmentEmail})
		}
		return
	}
	if err := roomkiosk.NotifyCatering(send, roomEmail, rec.NotifyEmail, rec, "requested", now); err != nil {
		logError("room-catering-notify", err, logging.Fields{"room": roomEmail})
	}
}

func (s *Server) handleCancelRoomServiceRequest(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "room service unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	rec, found, err := store.GetRoomServiceRequest(id)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "request not found"})
		return
	}
	if !strings.EqualFold(rec.RequesterEmail, c.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if _, err := store.UpdateRoomServiceRequestStatus(id, directory.RoomServiceStatusCancelled); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cancel failed"})
		return
	}
	rec.Status = directory.RoomServiceStatusCancelled
	s.notifyCancelledServiceRequest(c.Email, rec)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) notifyCancelledServiceRequest(actor string, rec directory.RoomServiceRequest) {
	now := time.Now().UTC()
	if rec.RequestType == directory.RoomServiceTypeEquipment && rec.EquipmentEmail != "" {
		if cErr := roomkiosk.CancelEquipmentInvite(s.kioskMailer(), actor, rec.EquipmentEmail, rec.RoomEmail, rec.ICalUID, rec.ItemName, time.Unix(rec.OccurrenceStart, 0), time.Unix(rec.OccurrenceEnd, 0), now); cErr != nil {
			logError("room-equipment-cancel", cErr, logging.Fields{"id": rec.ID})
		}
		return
	}
	if nErr := roomkiosk.NotifyCatering(s.kioskMailer(), rec.RoomEmail, rec.NotifyEmail, rec, "cancelled", now); nErr != nil {
		logError("room-catering-cancel", nErr, logging.Fields{"id": rec.ID})
	}
}

func (s *Server) handleUserRoomCheckIn(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.kioskDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "room kiosk unavailable"})
		return
	}
	var req struct {
		RoomEmail       string `json:"roomEmail"`
		ICalUID         string `json:"icalUid"`
		OccurrenceStart string `json:"occurrenceStart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	start, err := time.Parse(time.RFC3339, strings.TrimSpace(req.OccurrenceStart))
	if err != nil || strings.TrimSpace(req.RoomEmail) == "" || strings.TrimSpace(req.ICalUID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "roomEmail, icalUid, and RFC3339 occurrenceStart required"})
		return
	}
	rec, err := store.UpsertRoomMeetingCheckin(directory.RoomMeetingCheckin{
		RoomEmail:       req.RoomEmail,
		ICalUID:         req.ICalUID,
		OccurrenceStart: start.Unix(),
		OrganizerEmail:  c.Email,
		Status:          directory.RoomCheckinStatusCheckedIn,
		Actor:           c.Email,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "check-in failed"})
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// StartRoomKioskWorker periodically sweeps locally hosted rooms and auto-releases no-shows.
func (s *Server) StartRoomKioskWorker(ctx context.Context) {
	store, ok := s.kioskDB()
	if !ok {
		return
	}
	resolver, ok := s.accounts.(routeLookup)
	if !ok {
		return
	}
	ticker := time.NewTicker(kioskSweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if _, err := roomkiosk.SweepLocalRooms(ctx, store, resolver, s.kioskMailer(), s.nodeID, now.UTC(), defaultLogger.Load()); err != nil {
				logError("room-kiosk-sweep", err, logging.Fields{"node": s.nodeID})
			}
		}
	}
}

func parseOptionalSpan(startRaw, endRaw string) (int64, int64) {
	var sUnix, eUnix int64
	if st, err := time.Parse(time.RFC3339, strings.TrimSpace(startRaw)); err == nil {
		sUnix = st.Unix()
	}
	if en, err := time.Parse(time.RFC3339, strings.TrimSpace(endRaw)); err == nil {
		eUnix = en.Unix()
	}
	return sUnix, eUnix
}

func firstNonEmptyStr(vals ...string) string {
	for i := range vals {
		if t := strings.TrimSpace(vals[i]); t != "" {
			return t
		}
	}
	return ""
}
