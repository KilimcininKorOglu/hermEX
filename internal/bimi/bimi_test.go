package bimi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeResolver struct {
	txts map[string][]string
}

func (f fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return f.txts[name], nil
}

func TestParseRecord(t *testing.T) {
	rec, ok := ParseRecord("v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem")
	if !ok {
		t.Fatal("expected valid BIMI record")
	}
	if rec.Location != "https://example.com/logo.svg" || rec.Authority != "https://example.com/vmc.pem" {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if _, ok := ParseRecord("v=BIMI1; l=http://example.com/logo.svg"); ok {
		t.Fatal("expected http:// location to be rejected")
	}
}

func TestEvaluate(t *testing.T) {
	r := fakeResolver{
		txts: map[string][]string{
			"default._bimi.example.com": {"v=BIMI1; l=https://example.com/logo.svg"},
			"default._bimi.optout.test": {"v=BIMI1; l=; a="},
		},
	}
	cases := []struct {
		name    string
		domain  string
		dmarcOK bool
		policy  string
		wantSt  string
		wantLoc string
		wantVMC bool
	}{
		{"dmarc fail", "example.com", false, "reject", "none", "", false},
		{"self asserted", "example.com", true, "quarantine", "pass", "https://example.com/logo.svg", false},
		{"p=none", "example.com", true, "none", "none", "", false},
		{"declined", "optout.test", true, "reject", "declined", "", false},
	}
	for idx := range cases {
		tc := cases[idx]
		res := Evaluate(context.Background(), r, tc.domain, tc.dmarcOK, tc.policy)
		if res.Status != tc.wantSt || res.Location != tc.wantLoc || res.Verified != tc.wantVMC {
			t.Fatalf("%s: got %+v, want status=%q loc=%q verified=%t", tc.name, res, tc.wantSt, tc.wantLoc, tc.wantVMC)
		}
	}
}

func TestFetchSVG(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		if n, err := w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)); err != nil || n == 0 {
			t.Errorf("write svg response: (%d, %v)", n, err)
		}
	}))
	defer ts.Close()

	data, err := FetchSVG(context.Background(), ts.Client(), ts.URL+"/logo.svg")
	if err != nil {
		t.Fatalf("FetchSVG failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("expected non-empty SVG")
	}
	if err := ValidateSVGTinyPS(data); err != nil {
		t.Fatalf("ValidateSVGTinyPS on clean SVG: %v", err)
	}
}
