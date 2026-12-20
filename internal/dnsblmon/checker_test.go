package dnsblmon

import (
	"context"
	"net"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubResolver struct {
	hosts map[string][]string
	txts  map[string][]string
	errs  map[string]error
}

func (s stubResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if err, ok := s.errs[host]; ok {
		return nil, err
	}
	if vals, ok := s.hosts[host]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: host, Err: "no such host", IsNotFound: true}
}

func (s stubResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	if vals, ok := s.txts[name]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Name: name, Err: "no such host", IsNotFound: true}
}

func TestReverseIPQueryAndQueryBlockedCodes(t *testing.T) {
	q4, isV6, err := ReverseIPQuery("192.0.2.99", "zen.spamhaus.org.")
	if err != nil {
		t.Fatalf("unexpected ipv4 error: %v", err)
	}
	if isV6 || q4 != "99.2.0.192.zen.spamhaus.org" {
		t.Fatalf("got q4=%q isV6=%t", q4, isV6)
	}
	q6, isV6, err := ReverseIPQuery("2001:db8:1:2:3:4:567:89ab", "dnsbl.example.test")
	if err != nil {
		t.Fatalf("unexpected ipv6 error: %v", err)
	}
	want6 := "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2.dnsbl.example.test"
	if !isV6 || q6 != want6 {
		t.Fatalf("got q6=%q want=%q isV6=%t", q6, want6, isV6)
	}
	if !IsQueryBlockedCode(net.ParseIP("127.255.255.254")) {
		t.Fatal("expected 127.255.255.254 to be detected as query-blocked")
	}
	if IsQueryBlockedCode(net.ParseIP("127.0.0.2")) {
		t.Fatal("expected 127.0.0.2 to be treated as a real listing code")
	}
}

func TestCheckProviderHealthRFC5782(t *testing.T) {
	p := directory.DNSBLProvider{Zone: "bl.example.test", Name: "Test BL", Enabled: true}
	healthyRes := stubResolver{hosts: map[string][]string{"2.0.0.127.bl.example.test": {"127.0.0.2"}}}
	if h := CheckProviderHealth(context.Background(), healthyRes, p, time.Second); h.Health != directory.DNSBLHealthHealthy {
		t.Fatalf("healthy check got %+v", h)
	}
	wildcardRes := stubResolver{hosts: map[string][]string{
		"1.0.0.127.bl.example.test": {"127.0.0.2"},
		"2.0.0.127.bl.example.test": {"127.0.0.2"},
	}}
	if h := CheckProviderHealth(context.Background(), wildcardRes, p, time.Second); h.Health != directory.DNSBLHealthUnhealthy {
		t.Fatalf("wildcard 127.0.0.1 must be unhealthy, got %+v", h)
	}
	blockedRes := stubResolver{hosts: map[string][]string{"2.0.0.127.bl.example.test": {"127.255.255.254"}}}
	if h := CheckProviderHealth(context.Background(), blockedRes, p, time.Second); h.Health != directory.DNSBLHealthQueryBlocked {
		t.Fatalf("127.255.255.254 must report query_blocked, got %+v", h)
	}
	deadRes := stubResolver{}
	if h := CheckProviderHealth(context.Background(), deadRes, p, time.Second); h.Health != directory.DNSBLHealthUnhealthy {
		t.Fatalf("missing 127.0.0.2 test record must be unhealthy, got %+v", h)
	}
}

func TestCheckIPFiltersCodesTXTAndUnhealthyProviders(t *testing.T) {
	res := stubResolver{
		hosts: map[string][]string{
			"10.100.51.198.zen.example.test":   {"127.0.0.2", "127.0.0.9"},
			"10.100.51.198.block.example.test": {"127.255.255.254"},
			"10.100.51.198.wild.example.test":  {"127.0.0.2"},
			"10.100.51.198.pub.example.test":   {"203.0.113.5"},
		},
		txts: map[string][]string{
			"10.100.51.198.zen.example.test": {"Listed for spam; see https://zen.example.test/delist"},
		},
	}
	providers := []directory.DNSBLProvider{
		{Zone: "zen.example.test", Name: "Zen", Enabled: true, Weight: 100, ExpectedCodes: []string{"127.0.0.2"}},
		{Zone: "block.example.test", Name: "Blocked", Enabled: true, Weight: 80},
		{Zone: "wild.example.test", Name: "Wild", Enabled: true, Weight: 50},
		{Zone: "pub.example.test", Name: "Hijacked", Enabled: true, Weight: 40},
	}
	health := map[string]ProviderHealth{
		"wild.example.test": {Zone: "wild.example.test", Health: directory.DNSBLHealthUnhealthy},
	}
	out := CheckIPAgainstProviders(context.Background(), res, Target{IP: "198.51.100.10"}, providers, health, time.Second)
	if out.Status != directory.DNSBLIPStatusListed || len(out.Hits) != 1 {
		t.Fatalf("expected exactly 1 real hit, got %+v", out)
	}
	if out.Hits[0].Zone != "zen.example.test" || len(out.Hits[0].Codes) != 1 || out.Hits[0].Codes[0] != "127.0.0.2" {
		t.Fatalf("unexpected hit payload: %+v", out.Hits[0])
	}
	if len(out.Hits[0].TXTReasons) != 1 {
		t.Fatalf("expected TXT reason to be captured, got %+v", out.Hits[0])
	}
}

func TestDiscoverTargetsDeduplicatesAndFiltersPrivateServerIPs(t *testing.T) {
	res := stubResolver{hosts: map[string][]string{
		"mail.example.test": {"198.51.100.10", "10.0.0.5", "127.0.0.1"},
		"pod1.example.test": {"203.0.113.20", "192.168.1.5"},
	}}
	egress := []directory.EgressIP{
		{ID: 1, PoolID: 10, IP: "198.51.100.10", Enabled: true},
		{ID: 2, PoolID: 10, IP: "198.51.100.11", Enabled: false},
	}
	servers := []directory.Server{
		{ID: 0, Name: "pod0", Hostname: "mail.example.test", Enabled: true},
		{ID: 1, Name: "pod1", Hostname: "pod1.example.test", Enabled: true},
	}
	targets := DiscoverTargets(context.Background(), res, egress, servers, "mail.example.test", true, []string{"203.0.113.20", "198.51.100.99"})
	if len(targets) != 3 {
		t.Fatalf("expected 3 deduplicated public targets, got %+v", targets)
	}
	foundShared := false
	for _, tgt := range targets {
		if tgt.IP == "198.51.100.10" && len(tgt.EgressIPIDs) == 1 && len(tgt.Sources) >= 2 {
			foundShared = true
		}
	}
	if !foundShared {
		t.Fatalf("expected 198.51.100.10 to merge egress and server sources: %+v", targets)
	}
}
