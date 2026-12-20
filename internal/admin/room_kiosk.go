package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type roomKioskSettingsPatch struct {
	Enabled                  *bool   `json:"enabled"`
	DefaultCheckinOpenMin    *int    `json:"default_checkin_open_min"`
	DefaultAutoReleaseMin    *int    `json:"default_auto_release_min"`
	DefaultHidePrivate       *bool   `json:"default_hide_private"`
	DefaultBookNowMaxMin     *int    `json:"default_book_now_max_min"`
	AllowServiceRequests     *bool   `json:"allow_service_requests"`
	NotifyOrganizerOnRelease *bool   `json:"notify_organizer_on_release"`
	CateringNotifyEmail      *string `json:"catering_notify_email"`
}

func (s *Server) effectiveRoomKioskSettings() (directory.RoomKioskSettings, error) {
	st, found, err := s.dir.GetRoomKioskSettings()
	if err != nil {
		return directory.RoomKioskSettings{}, err
	}
	if !found {
		return directory.DefaultRoomKioskSettings(), nil
	}
	return st, nil
}

func mergeRoomKioskPatch(cur directory.RoomKioskSettings, p roomKioskSettingsPatch) directory.RoomKioskSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.DefaultCheckinOpenMin = orKeep(p.DefaultCheckinOpenMin, cur.DefaultCheckinOpenMin)
	next.DefaultAutoReleaseMin = orKeep(p.DefaultAutoReleaseMin, cur.DefaultAutoReleaseMin)
	next.DefaultHidePrivate = orKeep(p.DefaultHidePrivate, cur.DefaultHidePrivate)
	next.DefaultBookNowMaxMin = orKeep(p.DefaultBookNowMaxMin, cur.DefaultBookNowMaxMin)
	next.AllowServiceRequests = orKeep(p.AllowServiceRequests, cur.AllowServiceRequests)
	next.NotifyOrganizerOnRelease = orKeep(p.NotifyOrganizerOnRelease, cur.NotifyOrganizerOnRelease)
	if p.CateringNotifyEmail != nil {
		next.CateringNotifyEmail = strings.TrimSpace(*p.CateringNotifyEmail)
	}
	return next
}

func (s *Server) handleGetRoomKioskSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveRoomKioskSettings()
	if err != nil {
		s.fail(w, "could not read room kiosk settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetRoomKioskSettings(w http.ResponseWriter, r *http.Request) {
	var in roomKioskSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveRoomKioskSettings()
	if err != nil {
		s.fail(w, "could not read room kiosk settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeRoomKioskPatch(cur, in)
	if err := directory.ValidateRoomKioskSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetRoomKioskSettings(next); err != nil {
		s.fail(w, "could not save room kiosk settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveRoomKioskSettings()
	if err != nil {
		s.fail(w, "could not read room kiosk settings", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "room_kiosk_settings", logging.Fields{"enabled": saved.Enabled})
	writeJSON(w, saved)
}

func (s *Server) fillRoomKioskSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetRoomKioskSettings()
	if !s.noteRead(failed, "roomKioskSettings", "what.roomKioskSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultRoomKioskSettings()
	}
	data["RoomKioskSettings"] = st
}

func roomKioskSettingsFromForm(r *http.Request) (directory.RoomKioskSettings, bool) {
	st := directory.RoomKioskSettings{
		Enabled:                  r.PostFormValue("enabled") == "1",
		DefaultCheckinOpenMin:    parseIntOrDefault(r.PostFormValue("default_checkin_open_min"), 10),
		DefaultAutoReleaseMin:    parseIntOrDefault(r.PostFormValue("default_auto_release_min"), 15),
		DefaultHidePrivate:       r.PostFormValue("default_hide_private") == "1",
		DefaultBookNowMaxMin:     parseIntOrDefault(r.PostFormValue("default_book_now_max_min"), 60),
		AllowServiceRequests:     r.PostFormValue("allow_service_requests") == "1",
		NotifyOrganizerOnRelease: r.PostFormValue("notify_organizer_on_release") == "1",
		CateringNotifyEmail:      strings.TrimSpace(r.PostFormValue("catering_notify_email")),
	}
	if err := directory.ValidateRoomKioskSettings(st); err != nil {
		return directory.RoomKioskSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveRoomKioskSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := roomKioskSettingsFromForm(r)
	if !valid {
		s.renderRoomKioskSettingsPanel(w, r, errorNotice("limits.roomKioskInvalid"))
		return
	}
	if err := s.dir.SetRoomKioskSettings(st); err != nil {
		s.renderRoomKioskSettingsPanel(w, r, s.failNotice("limits.roomKioskFailed", err))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "room_kiosk_settings", logging.Fields{"enabled": st.Enabled})
	s.renderRoomKioskSettingsPanel(w, r, okNotice("limits.roomKioskSaved"))
}

func (s *Server) renderRoomKioskSettingsPanel(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	failed := readFailures{}
	data := map[string]any{"CSRF": csrfCookieValue(r), "Notice": notice, "ReadFailed": failed}
	s.fillRoomKioskSettings(data, failed)
	s.render(w, r, "room-kiosk-settings-panel", data)
}

func (s *Server) ensureRoomKioskConfig(email string) (directory.RoomKioskConfig, error) {
	addr := strings.ToLower(strings.TrimSpace(email))
	cfg, found, err := s.dir.GetRoomKioskConfig(addr)
	if err != nil {
		return directory.RoomKioskConfig{}, err
	}
	if found {
		return cfg, nil
	}
	return directory.RoomKioskConfig{
		RoomEmail:                addr,
		Slug:                     directory.DefaultRoomSlug(addr),
		KioskEnabled:             false,
		BuiltInAmenities:         []string{},
		LinkedEquipment:          []string{},
		CheckinRequired:          true,
		HidePrivateSubjects:      true,
		NotifyOrganizerOnRelease: true,
	}, nil
}

func (s *Server) handleListRoomKiosks(w http.ResponseWriter, _ *http.Request) {
	cfgs, err := s.dir.ListRoomKioskConfigs()
	if err != nil {
		s.fail(w, "could not list room kiosks", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfgs)
}

func (s *Server) handleGetRoomKiosk(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.ensureRoomKioskConfig(r.PathValue("email"))
	if err != nil {
		s.fail(w, "could not load room kiosk", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type roomKioskPutReq struct {
	Slug                     string   `json:"slug"`
	KioskEnabled             *bool    `json:"kiosk_enabled"`
	PIN                      *string  `json:"pin"`
	ClearPIN                 bool     `json:"clear_pin"`
	LocationLabel            *string  `json:"location_label"`
	Floor                    *string  `json:"floor"`
	Building                 *string  `json:"building"`
	BuiltInAmenities         []string `json:"built_in_amenities"`
	LinkedEquipment          []string `json:"linked_equipment"`
	CheckinRequired          *bool    `json:"checkin_required"`
	CheckinOpenMinutes       *int     `json:"checkin_open_minutes"`
	AutoReleaseMinutes       *int     `json:"auto_release_minutes"`
	HidePrivateSubjects      *bool    `json:"hide_private_subjects"`
	BookNowMaxMinutes        *int     `json:"book_now_max_minutes"`
	NotifyOrganizerOnRelease *bool    `json:"notify_organizer_on_release"`
	CateringNotifyEmail      *string  `json:"catering_notify_email"`
}

func (s *Server) handlePutRoomKiosk(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	var in roomKioskPutReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.ensureRoomKioskConfig(email)
	if err != nil {
		s.fail(w, "could not load room kiosk", err, http.StatusInternalServerError)
		return
	}
	next, err := applyRoomKioskPut(cur, in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	saved, err := s.dir.UpsertRoomKioskConfig(next)
	if err != nil {
		s.fail(w, "could not save room kiosk", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "room_kiosk_config", logging.Fields{"room": email, "slug": saved.Slug, "enabled": saved.KioskEnabled})
	writeJSON(w, saved)
}

func applyRoomKioskPut(cur directory.RoomKioskConfig, in roomKioskPutReq) (directory.RoomKioskConfig, error) {
	next := cur
	if strings.TrimSpace(in.Slug) != "" {
		next.Slug = strings.ToLower(strings.TrimSpace(in.Slug))
	}
	next.KioskEnabled = orKeep(in.KioskEnabled, cur.KioskEnabled)
	next.CheckinRequired = orKeep(in.CheckinRequired, cur.CheckinRequired)
	next.CheckinOpenMinutes = orKeep(in.CheckinOpenMinutes, cur.CheckinOpenMinutes)
	next.AutoReleaseMinutes = orKeep(in.AutoReleaseMinutes, cur.AutoReleaseMinutes)
	next.HidePrivateSubjects = orKeep(in.HidePrivateSubjects, cur.HidePrivateSubjects)
	next.BookNowMaxMinutes = orKeep(in.BookNowMaxMinutes, cur.BookNowMaxMinutes)
	next.NotifyOrganizerOnRelease = orKeep(in.NotifyOrganizerOnRelease, cur.NotifyOrganizerOnRelease)
	if in.LocationLabel != nil {
		next.LocationLabel = *in.LocationLabel
	}
	if in.Floor != nil {
		next.Floor = *in.Floor
	}
	if in.Building != nil {
		next.Building = *in.Building
	}
	if in.CateringNotifyEmail != nil {
		next.CateringNotifyEmail = *in.CateringNotifyEmail
	}
	if in.BuiltInAmenities != nil {
		next.BuiltInAmenities = in.BuiltInAmenities
	}
	if in.LinkedEquipment != nil {
		next.LinkedEquipment = in.LinkedEquipment
	}
	return applyRoomPINPatch(next, in.PIN, in.ClearPIN)
}

func applyRoomPINPatch(next directory.RoomKioskConfig, pin *string, clear bool) (directory.RoomKioskConfig, error) {
	if clear {
		next.PINHash = ""
		next.HasPIN = false
		return next, nil
	}
	if pin != nil && strings.TrimSpace(*pin) != "" {
		h, err := directory.HashRoomKioskPIN(*pin)
		if err != nil {
			return directory.RoomKioskConfig{}, err
		}
		next.PINHash = h
		next.HasPIN = true
	}
	return next, nil
}

func (s *Server) handleRotateRoomKioskToken(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	tok, ok, err := s.dir.RotateRoomKioskToken(email)
	if err != nil {
		s.fail(w, "could not rotate kiosk token", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "room kiosk config not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "room_kiosk_rotate_token", logging.Fields{"room": email})
	writeJSON(w, map[string]string{"room_email": email, "kiosk_token": tok})
}

func (s *Server) handleListCateringItemsAdmin(w http.ResponseWriter, _ *http.Request) {
	items, err := s.dir.ListCateringCatalogItems(0, false)
	if err != nil {
		s.fail(w, "could not list catering items", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) handleCreateCateringItemAdmin(w http.ResponseWriter, r *http.Request) {
	var in directory.CateringCatalogItem
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateCateringCatalogItem(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in.ID = id
	writeJSON(w, in)
}

func (s *Server) handleUpdateCateringItemAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	var in directory.CateringCatalogItem
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	ok, err := s.dir.UpdateCateringCatalogItem(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "catering item not found", http.StatusNotFound)
		return
	}
	writeJSON(w, in)
}

func (s *Server) handleDeleteCateringItemAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteCateringCatalogItem(id)
	if err != nil {
		s.fail(w, "could not delete catering item", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "catering item not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleListRoomServiceRequestsAdmin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	reqs, err := s.dir.ListRoomServiceRequests(q.Get("room"), q.Get("requester"), q.Get("status"), parseIntOrDefault(q.Get("limit"), 100))
	if err != nil {
		s.fail(w, "could not list room service requests", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, reqs)
}

func (s *Server) handleSetRoomServiceRequestStatusAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.UpdateRoomServiceRequestStatus(id, in.Status)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "service request not found", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"id": id, "status": in.Status})
}

func (s *Server) handleListRoomCheckinsAdmin(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.dir.ListRoomMeetingCheckins(q.Get("room"), parseIntOrDefault(q.Get("limit"), 100))
	if err != nil {
		s.fail(w, "could not list room check-ins", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, items)
}

func (s *Server) handleUIRoomKioskDetail(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	cfg, err := s.ensureRoomKioskConfig(email)
	if err != nil {
		s.fail(w, "could not load room kiosk", err, http.StatusInternalServerError)
		return
	}
	checkins, ckErr := s.dir.ListRoomMeetingCheckins(email, 30)
	if ckErr != nil {
		checkins = nil
	}
	rooms, rErr := s.dir.ListAllRooms()
	if rErr != nil {
		rooms = nil
	}
	equipOpts := []directory.GALEntry{}
	for i := range rooms {
		if rooms[i].DisplayType == displayTypeEquipment {
			equipOpts = append(equipOpts, rooms[i])
		}
	}
	s.render(w, r, "room_kiosk_detail.html", map[string]any{
		"Nav": "rooms", "CSRF": csrfCookieValue(r),
		"Config": cfg, "AmenitiesCSV": strings.Join(cfg.BuiltInAmenities, ", "),
		"EquipmentCSV": strings.Join(cfg.LinkedEquipment, ", "),
		"Checkins":     checkins, "EquipmentOptions": equipOpts,
		"DisplayURL": "/rooms/" + cfg.Slug + "/display?token=" + cfg.KioskToken,
	})
}

func (s *Server) handleUISaveRoomKioskDetail(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	cur, err := s.ensureRoomKioskConfig(email)
	if err != nil {
		s.fail(w, "could not load room kiosk", err, http.StatusInternalServerError)
		return
	}
	next, err := roomKioskConfigFromForm(r, cur)
	var errMsg string
	if err != nil {
		errMsg = err.Error()
	} else if _, err := s.dir.UpsertRoomKioskConfig(next); err != nil {
		errMsg = err.Error()
	}
	if errMsg != "" {
		http.Error(w, errMsg, http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/ui/rooms/"+email+"/kiosk", http.StatusSeeOther)
}

func roomKioskConfigFromForm(r *http.Request, cur directory.RoomKioskConfig) (directory.RoomKioskConfig, error) {
	next := cur
	next.Slug = strings.ToLower(strings.TrimSpace(r.PostFormValue("slug")))
	next.KioskEnabled = r.PostFormValue("kiosk_enabled") == "1"
	next.LocationLabel = strings.TrimSpace(r.PostFormValue("location_label"))
	next.Floor = strings.TrimSpace(r.PostFormValue("floor"))
	next.Building = strings.TrimSpace(r.PostFormValue("building"))
	next.BuiltInAmenities = splitCSVList(r.PostFormValue("amenities"))
	next.LinkedEquipment = splitCSVList(r.PostFormValue("linked_equipment"))
	next.CheckinRequired = r.PostFormValue("checkin_required") == "1"
	next.CheckinOpenMinutes = parseIntOrDefault(r.PostFormValue("checkin_open_minutes"), 0)
	next.AutoReleaseMinutes = parseIntOrDefault(r.PostFormValue("auto_release_minutes"), 0)
	next.HidePrivateSubjects = r.PostFormValue("hide_private_subjects") == "1"
	next.BookNowMaxMinutes = parseIntOrDefault(r.PostFormValue("book_now_max_minutes"), 0)
	next.NotifyOrganizerOnRelease = r.PostFormValue("notify_organizer_on_release") == "1"
	next.CateringNotifyEmail = strings.TrimSpace(r.PostFormValue("catering_notify_email"))
	pin := strings.TrimSpace(r.PostFormValue("pin"))
	if r.PostFormValue("clear_pin") == "1" {
		next.PINHash = ""
		return next, nil
	}
	if pin != "" {
		h, err := directory.HashRoomKioskPIN(pin)
		if err != nil {
			return directory.RoomKioskConfig{}, err
		}
		next.PINHash = h
	}
	return next, nil
}

func splitCSVList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if t := strings.TrimSpace(parts[i]); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) handleUIRotateRoomKioskToken(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	if _, ok, err := s.dir.RotateRoomKioskToken(email); err != nil || !ok {
		http.Error(w, "could not rotate token", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/ui/rooms/"+email+"/kiosk", http.StatusSeeOther)
}

func (s *Server) handleUICreateCateringItem(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	_, err := s.dir.CreateCateringCatalogItem(directory.CateringCatalogItem{
		Name:               strings.TrimSpace(r.PostFormValue("name")),
		Category:           strings.TrimSpace(r.PostFormValue("category")),
		Unit:               strings.TrimSpace(r.PostFormValue("unit")),
		Description:        strings.TrimSpace(r.PostFormValue("description")),
		DefaultNotifyEmail: strings.TrimSpace(r.PostFormValue("default_notify_email")),
		Active:             true,
		SortOrder:          parseIntOrDefault(r.PostFormValue("sort_order"), 0),
	})
	if err != nil {
		s.renderRoomsPanel(w, r, err.Error())
		return
	}
	http.Redirect(w, r, "/admin/ui/rooms", http.StatusSeeOther)
}

func (s *Server) handleUIDeleteCateringItem(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if _, dErr := s.dir.DeleteCateringCatalogItem(id); dErr != nil {
		s.fail(w, "could not delete catering item", dErr, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin/ui/rooms", http.StatusSeeOther)
}

func (s *Server) handleUIUpdateRoomRequestStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if _, uErr := s.dir.UpdateRoomServiceRequestStatus(id, r.PostFormValue("status")); uErr != nil {
		http.Error(w, uErr.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/ui/rooms", http.StatusSeeOther)
}
