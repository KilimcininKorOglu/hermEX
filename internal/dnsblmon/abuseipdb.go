package dnsblmon

import (
	"context"
	"fmt"
	"net"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
)

// CheckIPAbuseIPDB checks one monitored IP via AbuseIPDB v2, returning a
// synthetic DNSBLZoneHit when the confidence score meets minScore. Errors
// degrade fail-open without exposing the API key.
func CheckIPAbuseIPDB(ctx context.Context, cli *antispam.AbuseIPDBClient, ipStr, apiKey string, minScore int, timeout time.Duration) (*directory.DNSBLZoneHit, string) {
	if apiKey == "" {
		return nil, ""
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, ""
	}
	if cli == nil {
		cli = antispam.DefaultAbuseIPDBClient
	}
	score, listed, err := cli.CheckIP(ctx, ip, apiKey, minScore, timeout)
	if err != nil {
		return nil, "api.abuseipdb.com: " + antispam.RedactKey(err.Error(), apiKey)
	}
	if !listed {
		return nil, ""
	}
	return &directory.DNSBLZoneHit{
		Zone:       "api.abuseipdb.com",
		Name:       "AbuseIPDB",
		InfoURL:    "https://www.abuseipdb.com/check/" + ip.String(),
		Codes:      []string{fmt.Sprintf("score=%d", score)},
		TXTReasons: []string{fmt.Sprintf("abuseConfidenceScore=%d", score)},
		Weight:     100,
	}, ""
}
