package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBenchCLIFlagValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"--save"}, &out, &errBuf); code != 2 {
		t.Fatalf("--save without -config exit=%d, want 2 (stderr=%s)", code, errBuf.String())
	}
	errBuf.Reset()
	if code := runCLI([]string{"--format=yaml"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid format exit=%d, want 2", code)
	}
	errBuf.Reset()
	if code := runCLI([]string{"--protocols=jmap", "--http-url=https://mail.example.com", "--user=a", "--password-env=MISSING"}, &out, &errBuf); code != 1 {
		t.Fatalf("non-loopback without confirm exit=%d, want 1 (stderr=%s)", code, errBuf.String())
	}
}

func TestBenchCLIJSONOutput(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jmap/session":
			if _, err := w.Write([]byte(`{"primaryAccounts":{"urn:ietf:params:jmap:mail":"a1"}}`)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case "/jmap/api":
			if _, err := w.Write([]byte(`{"methodResponses":[]}`)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	t.Setenv("HERMEX_BENCH_TEST_PW", "cli-secret")
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"--profile=custom", "--protocols=jmap", "--workers=1", "--duration=1s",
		"--http-url=" + ts.URL, "--user=alice@example.test", "--password-env=HERMEX_BENCH_TEST_PW",
		"--format=json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("runCLI json exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "cli-secret") {
		t.Fatalf("CLI JSON output leaked password")
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode JSON output: %v\n%s", err, out.String())
	}
	if parsed["profile"] != "custom" {
		t.Fatalf("profile = %v, want custom", parsed["profile"])
	}
}
