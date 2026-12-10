package antispam

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"testing"
)

func TestExtractURIDomainsDeduplicatesAndCaps(t *testing.T) {
	raw := []byte("Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<a href=\"https://sub.evil.example/a\">x</a> " +
		"http://another.evil.example/b " +
		"www.shop.co.uk/deal " +
		"http://192.0.2.1/ip " +
		"mailto:test@skip.example\r\n")
	got := ExtractURIDomains(raw)
	want := []string{"evil.example", "shop.co.uk"}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractURIDomains = %v, want %v", got, want)
	}

	var many string
	for i := range 20 {
		many += fmt.Sprintf("https://host%d.example/x ", i)
	}
	capped := ExtractURIDomains([]byte("Content-Type: text/plain\r\n\r\n" + many))
	if len(capped) != MaxURIBLDomains {
		t.Fatalf("ExtractURIDomains cap = %d, want %d", len(capped), MaxURIBLDomains)
	}
}

func TestCheckURIBLZonesAndScorer(t *testing.T) {
	lookup := func(ctx context.Context, fqdn string) ([]net.IP, error) {
		switch fqdn {
		case "bad.example.multi.surbl.org":
			return []net.IP{net.ParseIP("127.0.0.2")}, nil
		case "blocked.example.dbl.spamhaus.org":
			return []net.IP{net.ParseIP("127.255.255.254")}, nil // sentinel error code, ignored
		case "loop.example.multi.surbl.org":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil // loopback ignored
		default:
			return nil, errors.New("nxdomain")
		}
	}
	raw := []byte("Content-Type: text/plain\r\n\r\nVisit https://bad.example/p and https://blocked.example/q and https://loop.example/r\r\n")
	hits := checkURIBLZones(raw, []string{"multi.surbl.org", "dbl.spamhaus.org"}, lookup)
	want := []string{"bad.example@multi.surbl.org"}
	if !slices.Equal(hits, want) {
		t.Fatalf("checkURIBLZones = %v, want %v", hits, want)
	}

	sc := New(Weights{URIBLHit: 5}, 5)
	sc.checkURIBL = func(b []byte, zones []string) []string {
		return checkURIBLZones(b, zones, lookup)
	}
	sc.SetConfig(&Config{
		Weights:    Weights{URIBLHit: 5},
		Threshold:  5,
		URIBLZones: []string{"multi.surbl.org"},
	})
	v := sc.Score(Input{Raw: raw})
	if !v.Spam || v.Score != 5 || !slices.Equal(v.URIBLMatches, want) {
		t.Fatalf("URIBL Verdict = %+v", v)
	}
}

func TestSARulesURIDNSBLAndURIRHSSub(t *testing.T) {
	cf := `
uridnsbl  URIBL_DBL   dbl.spamhaus.org.   A
tflags    URIBL_DBL   net
score     URIBL_DBL   3.0

urirhssub URIBL_SURBL_PH multi.surbl.org. A 8
tflags    URIBL_SURBL_PH net
score     URIBL_SURBL_PH 2.5
`
	rs := ParseSARules(cf)
	rulesCount, metasCount := rs.RuleCount()
	if rulesCount != 2 || metasCount != 0 || rs.SkippedRules != 0 {
		t.Fatalf("RuleCount=(%d,%d) skipped=%d, want (2,0) skipped=0", rulesCount, metasCount, rs.SkippedRules)
	}
	lookup := func(ctx context.Context, fqdn string) ([]net.IP, error) {
		switch fqdn {
		case "phish.example.dbl.spamhaus.org":
			return []net.IP{net.ParseIP("127.0.1.2")}, nil
		case "phish.example.multi.surbl.org":
			return []net.IP{net.ParseIP("127.0.0.10")}, nil // bit 8 set (8 | 2)
		default:
			return nil, errors.New("nxdomain")
		}
	}
	raw := []byte("Content-Type: text/plain\r\n\r\nClick https://login.phish.example/reset\r\n")
	score, fired := rs.EvaluateWithResolver(raw, lookup)
	if score != 5.5 || !slices.Equal(fired, []string{"URIBL_DBL", "URIBL_SURBL_PH"}) {
		t.Fatalf("EvaluateWithResolver = (%v, %v), want (5.5, [URIBL_DBL URIBL_SURBL_PH])", score, fired)
	}
}
