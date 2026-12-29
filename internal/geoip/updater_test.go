package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func buildMMDBTarGz(t *testing.T, mmdbData []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{Name: "GeoLite2-City_20261229/GeoLite2-City.mmdb", Mode: 0o644, Size: int64(len(mmdbData))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(mmdbData); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestUpdateMaxMindRedirectStripsAuthAndReloads(t *testing.T) {
	mmdbData, err := os.ReadFile(buildTestMMDB(t))
	if err != nil {
		t.Fatal(err)
	}
	tgz := buildMMDBTarGz(t, mmdbData)
	sum := sha256.Sum256(tgz)
	sumHex := hex.EncodeToString(sum[:])
	originURL, cdnSawAuth := startMockMaxMindServers(t, tgz, sumHex)

	target := filepath.Join(t.TempDir(), "geoip", "GeoLite2-City.mmdb")
	res, err := Update(context.Background(), UpdateConfig{
		SourceMode:       SourceMaxMind,
		EditionID:        "GeoLite2-City",
		AccountID:        "12345",
		LicenseKey:       "secret-license",
		AllowInternalURL: true,
		TargetPath:       target,
		MaxMindBaseURL:   originURL,
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if cdnSawAuth.Load() || res.SHA256 != sumHex || res.SizeBytes != int64(len(mmdbData)) {
		t.Fatalf("unexpected Update result: authLeaked=%v res=%+v", cdnSawAuth.Load(), res)
	}
	loc, err := Lookup(target, "1.2.3.4")
	if err != nil || loc.Label != "Istanbul, Turkey" || loc.CountryCode != "TR" {
		t.Fatalf("Lookup after Update = (%+v, %v), want Istanbul, Turkey / TR", loc, err)
	}
}

func startMockMaxMindServers(t *testing.T, tgz []byte, sumHex string) (string, *atomic.Bool) {
	t.Helper()
	var cdnSawAuth atomic.Bool
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			cdnSawAuth.Store(true)
		}
		w.Header().Set("Content-Type", "application/gzip")
		if _, wErr := w.Write(tgz); wErr != nil {
			t.Errorf("cdn write: %v", wErr)
		}
	}))
	t.Cleanup(cdn.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "12345" || pass != "secret-license" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("suffix") == "tar.gz.sha256" {
			if _, wErr := w.Write([]byte(sumHex + "  GeoLite2-City.tar.gz\n")); wErr != nil {
				t.Errorf("sum write: %v", wErr)
			}
			return
		}
		http.Redirect(w, r, cdn.URL+"/signed.tar.gz", http.StatusFound)
	}))
	t.Cleanup(origin.Close)
	return origin.URL, &cdnSawAuth
}

func TestUpdateRejectsMissingChecksumBadSHAAndCorruptMMDB(t *testing.T) {
	badBody := []byte("not-a-valid-mmdb-payload")
	badSum := sha256.Sum256(badBody)
	badSumHex := hex.EncodeToString(badSum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(badBody); err != nil {
			t.Errorf("write: %v", err)
		}
	}))
	defer srv.Close()

	target := filepath.Join(t.TempDir(), "keep.mmdb")
	if err := os.WriteFile(target, []byte("original-sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertUpdateRejected(t, UpdateConfig{SourceMode: SourceCustomURL, CustomURL: srv.URL, AllowInternalURL: true, TargetPath: target}, "checksum_url")
	assertUpdateRejected(t, UpdateConfig{SourceMode: SourceCustomURL, CustomURL: srv.URL, ExpectedSHA256: strings.Repeat("a", 64), AllowInternalURL: true, TargetPath: target}, "sha256 mismatch")
	assertUpdateRejected(t, UpdateConfig{SourceMode: SourceCustomURL, CustomURL: srv.URL, ExpectedSHA256: badSumHex, AllowInternalURL: true, TargetPath: target}, "validation failed")
	assertUpdateRejected(t, UpdateConfig{SourceMode: SourceCustomURL, CustomURL: "http://127.0.0.1/x.mmdb", ExpectedSHA256: badSumHex, AllowInternalURL: false, TargetPath: target}, "https")

	got, err := os.ReadFile(target)
	if err != nil || string(got) != "original-sentinel" {
		t.Fatalf("target overwritten on rejected update: %q err=%v", string(got), err)
	}
}

func assertUpdateRejected(t *testing.T, cfg UpdateConfig, wantSubstr string) {
	t.Helper()
	if _, err := Update(context.Background(), cfg); err == nil || !strings.Contains(strings.ToLower(err.Error()), wantSubstr) {
		t.Fatalf("Update err=%v, want substring %q", err, wantSubstr)
	}
}
