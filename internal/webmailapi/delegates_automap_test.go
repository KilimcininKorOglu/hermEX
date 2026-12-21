package webmailapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestDelegationsAutoMapDefaultAndOptOut(t *testing.T) {
	do, dir := delegationHarness(t)
	created := do(http.MethodPost, "/api/v1/delegations",
		`{"grantee":"carol@hermex.test","rights":["read"],"canSendOnBehalf":true}`)
	if created.Code != http.StatusCreated && created.Code != http.StatusOK {
		t.Fatalf("POST delegation = %d: %s", created.Code, created.Body.String())
	}
	listed := listAutoMapDelegations(t, do)
	if !listed["carol@hermex.test"] {
		t.Fatalf("default autoMap = %v, want true", listed["carol@hermex.test"])
	}

	upd := do(http.MethodPut, "/api/v1/delegations/settings",
		`{"grantee":"carol@hermex.test","autoMap":false}`)
	if upd.Code != http.StatusOK {
		t.Fatalf("PUT delegations/settings autoMap=false = %d: %s", upd.Code, upd.Body.String())
	}
	st := openMailbox(t, dir)
	ds, err := st.GetDelegateSettings()
	mustClose(t, st)
	if err != nil {
		t.Fatal(err)
	}
	if ds.Flags["carol@hermex.test"].AutoMapEnabled() {
		t.Fatalf("expected persisted auto_map=false, got %+v", ds.Flags)
	}
	listedAfter := listAutoMapDelegations(t, do)
	if listedAfter["carol@hermex.test"] {
		t.Fatalf("listed autoMap after opt-out = %v, want false", listedAfter["carol@hermex.test"])
	}
}

func listAutoMapDelegations(t *testing.T, do requestFunc) map[string]bool {
	t.Helper()
	rec := do(http.MethodGet, "/api/v1/delegations", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET delegations = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Delegations []struct {
			Grantee string `json:"grantee"`
			AutoMap bool   `json:"autoMap"`
		} `json:"delegations"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]bool, len(body.Delegations))
	for i := range body.Delegations {
		out[body.Delegations[i].Grantee] = body.Delegations[i].AutoMap
	}
	return out
}
