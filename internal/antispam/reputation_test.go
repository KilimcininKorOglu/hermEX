package antispam

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestApplyDQSKeyAndScorerRedaction(t *testing.T) {
	const key = "secretDQS42"
	q, disp := ApplyDQSKey("zen.dq.spamhaus.net.", key)
	if q != key+".zen.dq.spamhaus.net" || disp != "zen.dq.spamhaus.net" {
		t.Fatalf("got q=%q disp=%q", q, disp)
	}
	q2, disp2 := ApplyDQSKey("{key}.bl.vendor.test", key)
	if q2 != key+".bl.vendor.test" || disp2 != "bl.vendor.test" {
		t.Fatalf("placeholder got q=%q disp=%q", q2, disp2)
	}
	q3, disp3 := ApplyDQSKey(key+".dbl.dq.spamhaus.net", "")
	if q3 != strings.ToLower(key)+".dbl.dq.spamhaus.net" || disp3 != "dbl.dq.spamhaus.net" {
		t.Fatalf("prefixed strip got q=%q disp=%q", q3, disp3)
	}
	if got := RedactKey("lookup "+strings.ToLower(key)+".dbl.dq.spamhaus.net", key); strings.Contains(got, strings.ToLower(key)) {
		t.Fatalf("RedactKey missed lowercased key: %q", got)
	}
	q4, disp4 := ApplyDQSKey("_v6.zen.dq.spamhaus.net", "")
	if q4 != "_v6.zen.dq.spamhaus.net" || disp4 != "_v6.zen.dq.spamhaus.net" {
		t.Fatalf("_v6 shape changed: q=%q disp=%q", q4, disp4)
	}
	assertScorerRedactsDQSKey(t, key)
}

func assertScorerRedactsDQSKey(t *testing.T, key string) {
	t.Helper()
	var sawDNSBL, sawURIBL string
	sc := NewWithChecks(DefaultWeights, DefaultThreshold, CheckFuncs{
		CheckDNSBL: func(ip net.IP, zone string) bool {
			sawDNSBL = zone
			return ip.String() == "198.51.100.7"
		},
		CheckURIBLKey: func(raw []byte, zones []string, dqsKey string) []string {
			q, disp := ApplyDQSKey(zones[0], dqsKey)
			sawURIBL = q
			return []string{"evil.example@" + disp}
		},
	})
	sc.SetConfig(&Config{
		Weights:        Weights{DNSBLHit: 6, URIBLHit: 5},
		Threshold:      8,
		Zones:          []string{"zen.dq.spamhaus.net"},
		URIBLZones:     []string{"dbl.dq.spamhaus.net"},
		SpamhausDQSKey: key,
	})
	v := sc.Score(Input{Raw: []byte("Subject: hi\r\n\r\nhttp://evil.example"), ClientIP: net.ParseIP("198.51.100.7")})
	if sawDNSBL != key+".zen.dq.spamhaus.net" || sawURIBL != key+".dbl.dq.spamhaus.net" {
		t.Fatalf("unexpected queried zones: dnsbl=%q uribl=%q", sawDNSBL, sawURIBL)
	}
	if !v.Spam || v.Score != 11 {
		t.Fatalf("unexpected verdict: %+v", v)
	}
	joined := strings.Join(append(append([]string{}, v.DNSBL...), append(v.URIBLMatches, v.Reasons...)...), "|")
	if strings.Contains(joined, key) {
		t.Fatalf("DQS key leaked in verdict: %s", joined)
	}
}

func TestAbuseIPDBClientAuthCacheAndFailOpen(t *testing.T) {
	const apiKey = "abuseSecretKey99"
	var hits, forceStatus atomic.Int32
	forceStatus.Store(http.StatusOK)
	ts := newAbuseIPDBStub(t, apiKey, &hits, &forceStatus)
	defer ts.Close()

	cli := NewAbuseIPDBClient(ts.URL, ts.Client())
	assertAbuseSkipAndCache(t, cli, apiKey, &hits)
	forceStatus.Store(http.StatusTooManyRequests)
	if _, _, err := cli.CheckIP(context.Background(), net.ParseIP("8.8.8.8"), apiKey, 75, time.Second); err == nil || strings.Contains(err.Error(), apiKey) {
		t.Fatalf("expected redacted error on 429, got %v", err)
	}
}

func newAbuseIPDBStub(t *testing.T, apiKey string, hits, forceStatus *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Key") != apiKey {
			http.Error(w, "missing key", http.StatusUnauthorized)
			return
		}
		if st := int(forceStatus.Load()); st != http.StatusOK {
			http.Error(w, "err "+apiKey, st)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"abuseConfidenceScore": 91, "isWhitelisted": false},
		}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
}

func assertAbuseSkipAndCache(t *testing.T, cli *AbuseIPDBClient, apiKey string, hits *atomic.Int32) {
	t.Helper()
	assertAbuseCheckResult(t, cli, "127.0.0.1", apiKey, 0, false)
	if hits.Load() != 0 {
		t.Fatalf("loopback hit upstream API %d times", hits.Load())
	}
	assertAbuseCheckResult(t, cli, "1.1.1.1", apiKey, 91, true)
	assertAbuseCheckResult(t, cli, "1.1.1.1", apiKey, 91, true)
	if hits.Load() != 1 {
		t.Fatalf("expected 1 cached upstream hit, got %d", hits.Load())
	}
}

func assertAbuseCheckResult(t *testing.T, cli *AbuseIPDBClient, ipStr, apiKey string, wantScore int, wantListed bool) {
	t.Helper()
	score, listed, err := cli.CheckIP(context.Background(), net.ParseIP(ipStr), apiKey, 75, time.Second)
	if err != nil || listed != wantListed || score != wantScore {
		t.Fatalf("CheckIP(%s) = (score=%d listed=%t err=%v), want (%d %t nil)", ipStr, score, listed, err, wantScore, wantListed)
	}
}

func TestVirusTotalClientReadOnlyURLAndFileHash(t *testing.T) {
	const apiKey = "vtSecretKey88"
	const targetURL = "https://bad.example/phish?token=private123"
	attachBytes := []byte("malware-sample-bytes")
	sum := sha256.Sum256(attachBytes)
	attachHash := hex.EncodeToString(sum[:])
	urlID := base64.RawURLEncoding.EncodeToString([]byte(targetURL))

	ts := newVTStub(t, apiKey, urlID, attachHash)
	defer ts.Close()

	cli := NewVirusTotalClient(ts.URL, ts.Client())
	hits := cli.CheckMessage(context.Background(), buildVTTestMIME(targetURL, attachBytes), apiKey, 2, time.Second)
	assertVTHitsSanitized(t, hits, apiKey, attachHash)
}

func newVTStub(t *testing.T, apiKey, urlID, attachHash string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("x-apikey") != apiKey {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/api/v3/urls/"+urlID || r.URL.Path == "/api/v3/files/"+attachHash {
			if err := json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"attributes": map[string]any{"last_analysis_stats": map[string]any{"malicious": 3}}},
			}); err != nil {
				t.Errorf("encode vt: %v", err)
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func assertVTHitsSanitized(t *testing.T, hits []string, apiKey, attachHash string) {
	t.Helper()
	if len(hits) != 2 {
		t.Fatalf("expected 2 VT hits (url+file), got %v", hits)
	}
	joined := strings.Join(hits, ",")
	if strings.Contains(joined, "private123") || strings.Contains(joined, apiKey) {
		t.Fatalf("VT hit summary leaked query string or key: %s", joined)
	}
	if !strings.Contains(joined, "url:bad.example") || !strings.Contains(joined, "file:"+attachHash[:12]) {
		t.Fatalf("unexpected VT hit labels: %s", joined)
	}
}

func buildVTTestMIME(targetURL string, attachBytes []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(attachBytes)
	return []byte("From: a@example.test\r\n" +
		"Subject: Test\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n" +
		"--bnd\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Click " + targetURL + "\r\n" +
		"--bnd\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"doc.bin\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		enc + "\r\n" +
		"--bnd--\r\n")
}

func TestScorerCommercialAPIWeights(t *testing.T) {
	sc := NewWithChecks(DefaultWeights, 8, CheckFuncs{
		CheckAbuseIPDB: func(ip net.IP, key string, minScore int) (int, bool) {
			return 92, ip.String() == "1.1.1.1" && key == "ak" && minScore == 75
		},
		CheckVT: func(raw []byte, key string, minMal int) []string {
			if key == "vk" && minMal == 2 {
				return []string{"url:evil.example"}
			}
			return nil
		},
	})
	sc.SetConfig(&Config{
		Weights:                Weights{AbuseIPDBHit: 4, VirusTotalHit: 5},
		Threshold:              8,
		AbuseIPDBAPIKey:        "ak",
		AbuseIPDBMinScore:      75,
		VirusTotalAPIKey:       "vk",
		VirusTotalMinMalicious: 2,
	})
	v := sc.Score(Input{Raw: []byte("Subject: hi\r\n\r\nhello"), ClientIP: net.ParseIP("1.1.1.1")})
	if !v.Spam || v.Score != 9 || !v.AbuseIPDBListed || v.AbuseIPDBScore != 92 || len(v.VTHits) != 1 {
		t.Fatalf("unexpected commercial verdict: %+v", v)
	}
}
