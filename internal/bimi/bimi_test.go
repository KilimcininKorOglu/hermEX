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
		},
	}
	if res := Evaluate(context.Background(), r, "example.com", false, "reject"); res.Location != "" {
		t.Fatalf("expected empty result when DMARC fails, got %+v", res)
	}
	res := Evaluate(context.Background(), r, "example.com", true, "quarantine")
	if res.Location != "https://example.com/logo.svg" || !res.Verified {
		t.Fatalf("expected verified BIMI result, got %+v", res)
	}
	resNone := Evaluate(context.Background(), r, "example.com", true, "none")
	if resNone.Location != "https://example.com/logo.svg" || resNone.Verified {
		t.Fatalf("expected unverified BIMI result for p=none without VMC, got %+v", resNone)
	}
}

func TestFetchSVG(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
	}))
	defer ts.Close()

	data, err := FetchSVG(context.Background(), ts.Client(), ts.URL+"/logo.svg")
	if err != nil {
		t.Fatalf("FetchSVG failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("expected non-empty SVG")
	}
}
