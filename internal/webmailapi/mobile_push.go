package webmailapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mobilepush"
)

type mobilePushStore interface {
	ResolveEffectiveMobilePushConfig(domainID int64) (directory.MobilePushConfig, error)
	UpsertMobilePushDevice(dev directory.MobilePushDevice) (directory.MobilePushDevice, error)
	GetMobilePushDevice(id int64) (directory.MobilePushDevice, bool, error)
	ListMobilePushDevices(f directory.MobilePushDeviceFilter) ([]directory.MobilePushDevice, error)
	DeleteUserMobilePushDevice(username string, id int64) (bool, error)
	RecordMobilePushTestDelivery(dev directory.MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error
	TryLock(ctx context.Context, name string) (release func(), ok bool, err error)
	ListDueMobilePushDeliveries(now int64, limit int) ([]directory.MobilePushDelivery, error)
	MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error
	MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error
	MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error
	PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error)
	GetMobilePushSummary(domainID int64, since int64) (directory.MobilePushSummary, error)
}

type mobilePushDomainLookup interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
}

func (s *Server) mobilePushCaller(r *http.Request) (string, int64, bool) {
	if c, ok := s.session(r); ok {
		return strings.ToLower(strings.TrimSpace(c.Email)), s.resolveUserDomainID(c.Email), true
	}
	if s.oauthVerifier == nil {
		return "", 0, false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return "", 0, false
	}
	tok := strings.TrimSpace(authz[7:])
	if tok == "" {
		return "", 0, false
	}
	principal, err := s.oauthVerifier.VerifyBearer(r.Context(), "", "", tok)
	if err != nil || strings.TrimSpace(principal.Email) == "" {
		return "", 0, false
	}
	user := strings.ToLower(strings.TrimSpace(principal.Email))
	return user, s.resolveUserDomainID(user), true
}

func (s *Server) resolveUserDomainID(email string) int64 {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(email)), "@", 2)
	if len(parts) != 2 || parts[1] == "" {
		return 0
	}
	sc, ok := s.auth.(mobilePushDomainLookup)
	if !ok {
		return 0
	}
	domID, orgID, found, err := sc.DomainScope(parts[1])
	if err != nil || !found || orgID < 0 {
		return 0
	}
	return domID
}

func (s *Server) handleMobilePushStatus(w http.ResponseWriter, r *http.Request) {
	user, domID, ok := s.mobilePushCaller(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.auth.(mobilePushStore)
	if !hasStore {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "apns_enabled": false, "fcm_enabled": false, "unifiedpush_enabled": false})
		return
	}
	cfg, err := store.ResolveEffectiveMobilePushConfig(domID)
	if err != nil {
		logError("mobile-push-status", err, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load mobile push status"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":                           user,
		"enabled":                        cfg.Enabled,
		"payload_mode":                   cfg.PayloadMode,
		"max_devices_per_user":           cfg.MaxDevicesPerUser,
		"apns_enabled":                   cfg.Enabled && cfg.APNSEnabled,
		"fcm_enabled":                    cfg.Enabled && cfg.FCMEnabled,
		"unifiedpush_enabled":            cfg.Enabled && cfg.UnifiedPushEnabled,
		"unifiedpush_require_encryption": cfg.UnifiedPushRequireEncryption,
	})
}

func (s *Server) handleListMobilePushDevices(w http.ResponseWriter, r *http.Request) {
	user, domID, ok := s.mobilePushCaller(r)
	if !ok || domID < 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.auth.(mobilePushStore)
	if !hasStore {
		writeJSON(w, http.StatusOK, map[string]any{"devices": []directory.MobilePushDevice{}})
		return
	}
	devs, err := store.ListMobilePushDevices(directory.MobilePushDeviceFilter{Username: user, Limit: 100})
	if err != nil {
		logError("mobile-push-list", err, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list devices"})
		return
	}
	out := make([]directory.MobilePushDevice, 0, len(devs))
	for i := range devs {
		out = append(out, devs[i].Redacted())
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleRegisterMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	user, domID, ok := s.mobilePushCaller(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.auth.(mobilePushStore)
	if !hasStore {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mobile push unavailable"})
		return
	}
	var body struct {
		Provider            string   `json:"provider"`
		Protocol            string   `json:"protocol"`
		DeviceName          string   `json:"device_name"`
		DeviceToken         string   `json:"device_token"`
		Endpoint            string   `json:"endpoint"`
		AccountID           string   `json:"account_id"`
		Topic               string   `json:"topic"`
		Mailboxes           []string `json:"mailboxes"`
		P256dh              string   `json:"p256dh"`
		AuthSecret          string   `json:"auth_secret"`
		PayloadModeOverride string   `json:"payload_mode_override"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	tok := strings.TrimSpace(body.DeviceToken)
	if tok == "" {
		tok = strings.TrimSpace(body.Endpoint)
	}
	provider := strings.ToLower(strings.TrimSpace(body.Provider))
	if err := s.validateWebmailMobilePushReq(store, domID, provider, tok, body.P256dh, body.AuthSecret); err != nil {
		writeJSON(w, mobilePushHTTPStatus(err), map[string]string{"error": err.Error()})
		return
	}
	proto := strings.TrimSpace(body.Protocol)
	if proto == "" {
		proto = directory.MobilePushProtocolWebmail
	}
	saved, err := store.UpsertMobilePushDevice(directory.MobilePushDevice{
		DomainID:            domID,
		Username:            user,
		Provider:            provider,
		Protocol:            proto,
		DeviceName:          body.DeviceName,
		DeviceToken:         tok,
		AccountID:           body.AccountID,
		Topic:               body.Topic,
		Mailboxes:           body.Mailboxes,
		P256dh:              body.P256dh,
		AuthSecret:          body.AuthSecret,
		PayloadModeOverride: body.PayloadModeOverride,
	})
	if err != nil {
		writeJSON(w, mobilePushHTTPStatus(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device": saved.Redacted()})
}

func (s *Server) validateWebmailMobilePushReq(store mobilePushStore, domID int64, provider, token, p256dh, authSecret string) error {
	cfg, err := store.ResolveEffectiveMobilePushConfig(domID)
	if err != nil {
		return err
	}
	if provider == directory.MobilePushProviderUnifiedPush {
		if !cfg.Enabled || !cfg.UnifiedPushEnabled {
			return directory.ErrMobilePushDisabled
		}
		if s.pushAllowInternal {
			cfg.UnifiedPushAllowInternal = true
		}
		if verr := mobilepush.ValidateUnifiedPushEndpoint(token, cfg); verr != nil {
			return verr
		}
		if cfg.UnifiedPushRequireEncryption && (strings.TrimSpace(p256dh) == "" || strings.TrimSpace(authSecret) == "") {
			return errors.New("p256dh and auth_secret are required")
		}
	}
	return nil
}

func mobilePushHTTPStatus(err error) int {
	switch {
	case errors.Is(err, directory.ErrMobilePushDisabled):
		return http.StatusForbidden
	case errors.Is(err, directory.ErrMobilePushDeviceLimit):
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func (s *Server) handleDeleteMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	user, domID, ok := s.mobilePushCaller(r)
	if !ok || domID < 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.auth.(mobilePushStore)
	if !hasStore {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
		return
	}
	deleted, derr := store.DeleteUserMobilePushDevice(user, id)
	if derr != nil {
		logError("mobile-push-delete", derr, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete device"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestMobilePushDevice(w http.ResponseWriter, r *http.Request) {
	user, domID, ok := s.mobilePushCaller(r)
	if !ok || domID < 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.auth.(mobilePushStore)
	if !hasStore {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mobile push unavailable"})
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
		return
	}
	dev, found, gerr := store.GetMobilePushDevice(id)
	if gerr != nil || !found || !strings.EqualFold(dev.Username, user) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
		return
	}
	disp := mobilepush.NewDispatcher(store, s.hostname, s.secret, nil)
	res, serr := disp.SendTest(r.Context(), dev, time.Now().Unix())
	if serr != nil {
		logError("mobile-push-test", serr, nil)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not send test push"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          res.Outcome == mobilepush.OutcomeDelivered,
		"outcome":     res.Outcome,
		"http_status": res.HTTPStatus,
		"error":       res.ErrMsg,
	})
}
