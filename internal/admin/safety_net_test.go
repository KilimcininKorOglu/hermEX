package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

type fakeSafetyNetStore struct {
	items   map[int64]relay.SafetyNetEntry
	corrupt map[int64]bool
	purged  int64
}

func (f *fakeSafetyNetStore) List(relay.SafetyNetFilter) ([]relay.SafetyNetEntry, error) {
	out := make([]relay.SafetyNetEntry, 0, len(f.items))
	for _, it := range f.items {
		it.Body = nil
		out = append(out, it)
	}
	return out, nil
}

func (f *fakeSafetyNetStore) Get(id int64, includeBody bool) (relay.SafetyNetEntry, bool, error) {
	it, ok := f.items[id]
	if !ok {
		return relay.SafetyNetEntry{}, false, nil
	}
	if includeBody && f.corrupt[id] {
		bad := false
		it.IntegrityOK = &bad
		return it, true, relay.ErrSafetyNetCorrupt
	}
	if includeBody {
		good := true
		it.IntegrityOK = &good
	} else {
		it.Body = nil
	}
	return it, true, nil
}

func (f *fakeSafetyNetStore) Stats(time.Time) (relay.SafetyNetStats, error) {
	return relay.SafetyNetStats{TotalCount: int64(len(f.items))}, nil
}

func (f *fakeSafetyNetStore) MarkReplayed(id int64, now time.Time) error {
	it := f.items[id]
	it.ReplayCount++
	it.LastReplayedAt = now.Unix()
	f.items[id] = it
	return nil
}

func (f *fakeSafetyNetStore) Delete(id int64) (bool, error) {
	if _, ok := f.items[id]; !ok {
		return false, nil
	}
	delete(f.items, id)
	return true, nil
}

func (f *fakeSafetyNetStore) PurgeExpired(time.Time) (int64, error) {
	f.purged++
	return 1, nil
}

func (f *fakeSafetyNetStore) PurgeAll() (int64, error) {
	n := int64(len(f.items))
	f.items = map[int64]relay.SafetyNetEntry{}
	return n, nil
}

type fakeSafetyNetReplayer struct {
	localCalls int
	relayCalls int
}

func (r *fakeSafetyNetReplayer) ReplayLocal(string, string, []byte, time.Time, bool) (bool, bool, error) {
	r.localCalls++
	return false, false, nil
}

func (r *fakeSafetyNetReplayer) ReplayRelay(string, string, []byte, time.Time) error {
	r.relayCalls++
	return nil
}

func newSafetyNetTestServer(t *testing.T, perms []directory.Permission, roles []directory.AdminRole) (*httptest.Server, *fakeSafetyNetStore, *fakeSafetyNetReplayer) {
	t.Helper()
	d := &fakeDir{authOK: true, uid: 1, roles: roles, perms: perms}
	srv := NewServer(d, fakePaths{root: t.TempDir()}, []byte("sn-test-secret"))
	st := &fakeSafetyNetStore{
		items: map[int64]relay.SafetyNetEntry{
			1: {ID: 1, Kind: relay.SafetyNetKindLocal, Recipient: "a@one.test", Body: []byte("raw1"), SizeBytes: 4},
			2: {ID: 2, Kind: relay.SafetyNetKindRelay, Recipient: "b@ext.test", Body: []byte("raw2"), SizeBytes: 4},
		},
		corrupt: map[int64]bool{2: true},
	}
	rep := &fakeSafetyNetReplayer{}
	srv.safetyNet = st
	srv.snReplayer = rep
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, rep
}

func assertSafetyNetSystemAdminActions(t *testing.T) {
	t.Helper()
	sysTS, sysSt, sysRep := newSafetyNetTestServer(t, nil, []directory.AdminRole{{Role: directory.AdminSystem}})
	sSess, sCSRF := loginCookies(t, sysTS)
	dl := apiReqWithSession(t, sysTS, http.MethodGet, "/admin/safety-net/1/download", sSess, sCSRF, "")
	if dl.StatusCode != http.StatusOK || dl.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download status=%d headers=%v", dl.StatusCode, dl.Header)
	}
	if err := dl.Body.Close(); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, apiReqWithSession(t, sysTS, http.MethodPost, "/admin/safety-net/purge", sSess, sCSRF, `{"all":false}`), http.StatusOK, "sys purge")
	wantStatus(t, apiReqWithSession(t, sysTS, http.MethodDelete, "/admin/safety-net/1", sSess, sCSRF, ""), http.StatusOK, "sys delete")
	if len(sysSt.items) != 1 || sysRep.localCalls != 0 || sysRep.relayCalls != 0 {
		t.Fatalf("unexpected state after delete: items=%d local=%d relay=%d", len(sysSt.items), sysRep.localCalls, sysRep.relayCalls)
	}
}

func TestAdminSafetyNetRBACReplayAndIntegrity(t *testing.T) {
	ts, st, rep := newSafetyNetTestServer(t, []directory.Permission{{Name: directory.PermQueueOperator}}, nil)
	qSess, qCSRF := loginCookies(t, ts)

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/safety-net", "", "", ""), http.StatusUnauthorized, "unauth")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/safety-net", qSess, qCSRF, ""), http.StatusOK, "queue op list")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/safety-net/1/download", qSess, qCSRF, ""), http.StatusForbidden, "queue op download forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodDelete, "/admin/safety-net/1", qSess, qCSRF, ""), http.StatusForbidden, "queue op delete forbidden")
	wantStatus(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/safety-net/purge", qSess, qCSRF, `{}`), http.StatusForbidden, "queue op purge forbidden")

	wantStatus(t, apiReqWithSession(t, ts, http.MethodGet, "/admin/safety-net/2", qSess, qCSRF, ""), http.StatusConflict, "corrupt show")
	badBody := wantBody(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/safety-net/replay", qSess, qCSRF, `{"id":2,"mode":"relay"}`), http.StatusOK, "corrupt replay")
	var badRes safetyNetReplayResult
	if err := json.Unmarshal([]byte(badBody), &badRes); err != nil || badRes.Corrupt != 1 || rep.relayCalls != 0 {
		t.Fatalf("corrupt replay = %+v calls=%d err=%v", badRes, rep.relayCalls, err)
	}

	okBody := wantBody(t, apiReqWithSession(t, ts, http.MethodPost, "/admin/safety-net/replay", qSess, qCSRF, `{"id":1,"mode":"auto"}`), http.StatusOK, "local replay")
	var okRes safetyNetReplayResult
	if err := json.Unmarshal([]byte(okBody), &okRes); err != nil || okRes.Replayed != 1 || rep.localCalls != 1 || st.items[1].ReplayCount != 1 {
		t.Fatalf("ok replay = %+v calls=%d item=%+v err=%v", okRes, rep.localCalls, st.items[1], err)
	}
	assertSafetyNetSystemAdminActions(t)
}
