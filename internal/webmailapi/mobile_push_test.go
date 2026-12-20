package webmailapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
)

type fakeMobilePushAuth struct {
	Authenticator
	cfg    directory.MobilePushConfig
	devs   map[int64]directory.MobilePushDevice
	nextID int64
}

func (f *fakeMobilePushAuth) Authenticate(user, pass string) (string, bool) {
	return "", false
}

func (f *fakeMobilePushAuth) DomainScope(domain string) (int64, int64, bool, error) {
	return 1, 1, true, nil
}

func (f *fakeMobilePushAuth) ResolveEffectiveMobilePushConfig(domainID int64) (directory.MobilePushConfig, error) {
	return f.cfg, nil
}

func (f *fakeMobilePushAuth) UpsertMobilePushDevice(dev directory.MobilePushDevice) (directory.MobilePushDevice, error) {
	if !f.cfg.Enabled {
		return directory.MobilePushDevice{}, directory.ErrMobilePushDisabled
	}
	f.nextID++
	dev.ID = f.nextID
	dev.Active = true
	dev.Status = directory.MobilePushDeviceActive
	f.devs[dev.ID] = dev
	return dev, nil
}

func (f *fakeMobilePushAuth) GetMobilePushDevice(id int64) (directory.MobilePushDevice, bool, error) {
	d, ok := f.devs[id]
	return d, ok, nil
}

func (f *fakeMobilePushAuth) ListMobilePushDevices(fl directory.MobilePushDeviceFilter) ([]directory.MobilePushDevice, error) {
	var out []directory.MobilePushDevice
	for _, d := range f.devs {
		if fl.Username == "" || d.Username == fl.Username {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeMobilePushAuth) DeleteUserMobilePushDevice(username string, id int64) (bool, error) {
	d, ok := f.devs[id]
	if !ok || d.Username != username {
		return false, nil
	}
	delete(f.devs, id)
	return true, nil
}

func (f *fakeMobilePushAuth) RecordMobilePushTestDelivery(dev directory.MobilePushDevice, status string, httpStatus int, preview, errMsg string, now int64) error {
	return nil
}

func (f *fakeMobilePushAuth) TryLock(ctx context.Context, name string) (func(), bool, error) {
	return func() {}, true, nil
}

func (f *fakeMobilePushAuth) ListDueMobilePushDeliveries(now int64, limit int) ([]directory.MobilePushDelivery, error) {
	return nil, nil
}

func (f *fakeMobilePushAuth) MarkMobilePushDelivered(deliveryID, deviceID int64, httpStatus int, preview string, now int64) error {
	return nil
}

func (f *fakeMobilePushAuth) MarkMobilePushRetry(deliveryID, deviceID int64, attempts, httpStatus int, nextAttempt int64, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeMobilePushAuth) MarkMobilePushFailed(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeMobilePushAuth) MarkMobilePushDeadToken(deliveryID, deviceID int64, attempts, httpStatus int, errMsg, preview string, now int64) error {
	return nil
}

func (f *fakeMobilePushAuth) PruneMobilePushDeliveries(beforeCreatedAt int64) (int64, error) {
	return 0, nil
}

func (f *fakeMobilePushAuth) GetMobilePushSummary(domainID int64, since int64) (directory.MobilePushSummary, error) {
	return directory.MobilePushSummary{}, nil
}

func mobilePushCookieReq(t *testing.T, srv *Server, method, path, email string, body any) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if email != "" {
		tok, err := mintToken(srv.secret, sessionClaims{
			Email: email,
			Exp:   time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	}
	return req
}

func TestMobilePushWebmailLifecycleSSRFAndIDOR(t *testing.T) {
	cfg := directory.DefaultMobilePushConfig(directory.MobilePushScopeGlobal, 0)
	cfg.Enabled = true
	cfg.UnifiedPushEnabled = true
	cfg.FCMEnabled = true
	auth := &fakeMobilePushAuth{cfg: cfg, devs: map[int64]directory.MobilePushDevice{}}
	srv := NewServer(auth, nil, nil, "mail.hermex.test", []byte("0123456789abcdef0123456789abcdef"), "", false)
	h := srv.Handler()

	// Unauthenticated request rejected.
	rwUnauth := httptest.NewRecorder()
	h.ServeHTTP(rwUnauth, mobilePushCookieReq(t, srv, http.MethodGet, "/api/v1/mobile-push/devices", "", nil))
	if rwUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rwUnauth.Code)
	}

	// SSRF loopback URL rejected.
	rwSSRF := httptest.NewRecorder()
	h.ServeHTTP(rwSSRF, mobilePushCookieReq(t, srv, http.MethodPost, "/api/v1/mobile-push/devices", "alice@test", map[string]any{
		"provider": "unifiedpush",
		"endpoint": "http://127.0.0.1:9999/hook",
	}))
	if rwSSRF.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF URL, got %d body=%s", rwSSRF.Code, rwSSRF.Body.String())
	}

	// Register a valid FCM device for alice.
	rwReg := httptest.NewRecorder()
	h.ServeHTTP(rwReg, mobilePushCookieReq(t, srv, http.MethodPost, "/api/v1/mobile-push/devices", "alice@test", map[string]any{
		"provider":     "fcm",
		"device_name":  "Pixel",
		"device_token": "fcm-token-1234567890",
	}))
	if rwReg.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d body=%s", rwReg.Code, rwReg.Body.String())
	}
	var regOut struct {
		Device directory.MobilePushDevice `json:"device"`
	}
	if err := json.Unmarshal(rwReg.Body.Bytes(), &regOut); err != nil {
		t.Fatal(err)
	}
	if regOut.Device.DeviceToken != "" {
		t.Fatalf("expected redacted device_token in response, got %q", regOut.Device.DeviceToken)
	}

	// IDOR: bob cannot delete alice's device.
	rwIDOR := httptest.NewRecorder()
	h.ServeHTTP(rwIDOR, mobilePushCookieReq(t, srv, http.MethodDelete, "/api/v1/mobile-push/devices/"+strconv.FormatInt(regOut.Device.ID, 10), "bob@test", nil))
	if rwIDOR.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-user delete, got %d", rwIDOR.Code)
	}

	// Alice deletes her own device.
	rwDel := httptest.NewRecorder()
	h.ServeHTTP(rwDel, mobilePushCookieReq(t, srv, http.MethodDelete, "/api/v1/mobile-push/devices/"+strconv.FormatInt(regOut.Device.ID, 10), "alice@test", nil))
	if rwDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on owner delete, got %d", rwDel.Code)
	}
}
