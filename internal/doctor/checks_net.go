package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/directory"
	"hermex/internal/podbridge"
)

const (
	tlsWarnDays     = 30
	tlsFailDays     = 7
	ntpEpochDelta   = 2208988800 // seconds from 1900-01-01 to 1970-01-01
	ntpWarnOffset   = 1 * time.Second
	ntpFailOffset   = 5 * time.Second
	podWarnLatency  = 500
	sntpPacketBytes = 48
)

func checkTLSCerts(deps Deps, nowFn func() time.Time) []Check {
	checks := make([]Check, 0, 2)
	if deps.Cfg != nil && strings.TrimSpace(deps.Cfg.TLSCert) != "" {
		checks = append(checks, checkTLSFilePair(deps.Cfg.TLSCert, deps.Cfg.TLSKey, nowFn()))
	}
	if deps.Dir != nil {
		checks = append(checks, checkStoredTLSCerts(deps.Dir, nowFn())...)
	}
	if len(checks) == 0 {
		return []Check{{Name: "tls.certs", Category: "tls", Status: StatusSkip, Detail: "no TLS certificate configured"}}
	}
	return checks
}

func checkTLSFilePair(certPath, keyPath string, now time.Time) Check {
	// #nosec G304 -- operator-configured TLS certificate path from config.json
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return Check{Name: "tls.file", Category: "tls", Status: StatusFail, Detail: fmt.Sprintf("read cert: %v", err)}
	}
	if strings.TrimSpace(keyPath) != "" {
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return Check{Name: "tls.file", Category: "tls", Status: StatusFail, Detail: fmt.Sprintf("cert/key pair mismatch: %v", err)}
		}
	}
	block := firstPEMBlock(raw)
	if block == nil {
		return Check{Name: "tls.file", Category: "tls", Status: StatusFail, Detail: "no PEM certificate block found"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Check{Name: "tls.file", Category: "tls", Status: StatusFail, Detail: fmt.Sprintf("parse x509 cert: %v", err)}
	}
	return tlsExpiryCheck("tls.file", cert.NotBefore, cert.NotAfter, now)
}

func firstPEMBlock(raw []byte) *pem.Block {
	block, rest := pem.Decode(raw)
	if block == nil && len(rest) == 0 {
		return nil
	}
	return block
}

func checkStoredTLSCerts(dir Directory, now time.Time) []Check {
	certs, err := dir.ListTLSCerts()
	if err != nil {
		return []Check{{Name: "tls.store", Category: "tls", Status: StatusWarn, Detail: fmt.Sprintf("list stored certs: %v", err)}}
	}
	out := make([]Check, 0, len(certs))
	for i := range certs {
		c := certs[i]
		name := c.Name
		if name == "" {
			name = "default"
		}
		out = append(out, tlsExpiryCheck("tls.store:"+name, time.Time{}, time.UnixMilli(c.NotAfter), now))
	}
	return out
}

func tlsExpiryCheck(name string, notBefore, notAfter, now time.Time) Check {
	if !notBefore.IsZero() && now.Before(notBefore) {
		return Check{Name: name, Category: "tls", Status: StatusFail, Detail: fmt.Sprintf("certificate not valid until %s", notBefore.UTC().Format(time.RFC3339))}
	}
	days := notAfter.Sub(now).Hours() / 24
	detail := fmt.Sprintf("expires %s (%.1f days)", notAfter.UTC().Format("2006-01-02"), days)
	if days < tlsFailDays {
		return Check{Name: name, Category: "tls", Status: StatusFail, Detail: detail}
	}
	if days < tlsWarnDays {
		return Check{Name: name, Category: "tls", Status: StatusWarn, Detail: detail}
	}
	return Check{Name: name, Category: "tls", Status: StatusPass, Detail: detail}
}

func checkClamAV(deps Deps, timeout time.Duration) Check {
	if deps.Cfg == nil || strings.TrimSpace(deps.Cfg.ClamdAddr) == "" {
		return Check{Name: "clamav.ping", Category: "clamav", Status: StatusSkip, Detail: "clamd_addr not configured"}
	}
	sc, err := antivirus.New(deps.Cfg.ClamdAddr)
	if err != nil {
		return Check{Name: "clamav.ping", Category: "clamav", Status: StatusFail, Detail: err.Error()}
	}
	start := time.Now()
	ver, err := sc.Version()
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Check{
			Name:      "clamav.ping",
			Category:  "clamav",
			Status:    StatusWarn,
			Detail:    fmt.Sprintf("clamd unreachable (fail-open): %v (timeout=%s)", err, timeout),
			LatencyMS: lat,
		}
	}
	rev := antivirus.ParseSignatureRevision(ver)
	return Check{Name: "clamav.ping", Category: "clamav", Status: StatusPass, Detail: fmt.Sprintf("%s (sig=%s)", ver, rev), LatencyMS: lat}
}

func checkNTP(ctx context.Context, opts Options, nowFn func() time.Time) Check {
	if opts.SkipNTP {
		return Check{Name: "ntp.offset", Category: "ntp", Status: StatusSkip, Detail: "skipped via flag"}
	}
	start := time.Now()
	offset, err := querySNTPOffset(ctx, opts.NTPServer, opts.Timeout, nowFn)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Check{
			Name:      "ntp.offset",
			Category:  "ntp",
			Status:    StatusWarn,
			Detail:    fmt.Sprintf("NTP unreachable (%s): %v", opts.NTPServer, err),
			LatencyMS: lat,
		}
	}
	absOff := offset
	if absOff < 0 {
		absOff = -absOff
	}
	detail := fmt.Sprintf("server=%s offset=%dms", opts.NTPServer, offset.Milliseconds())
	if absOff > ntpFailOffset {
		return Check{Name: "ntp.offset", Category: "ntp", Status: StatusFail, Detail: detail, LatencyMS: lat}
	}
	if absOff > ntpWarnOffset {
		return Check{Name: "ntp.offset", Category: "ntp", Status: StatusWarn, Detail: detail, LatencyMS: lat}
	}
	return Check{Name: "ntp.offset", Category: "ntp", Status: StatusPass, Detail: detail, LatencyMS: lat}
}

func querySNTPOffset(ctx context.Context, addr string, timeout time.Duration, nowFn func() time.Time) (offset time.Duration, err error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return 0, err
	}
	defer func() {
		if cErr := conn.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	if dlErr := conn.SetDeadline(time.Now().Add(timeout)); dlErr != nil {
		return 0, dlErr
	}
	var req [sntpPacketBytes]byte
	req[0] = 0x1b // LI=0, VN=3, Mode=3 (client)
	t1 := nowFn()
	nw, err := conn.Write(req[:])
	if err != nil {
		return 0, err
	}
	if nw != len(req) {
		return 0, fmt.Errorf("short SNTP write: %d/%d", nw, len(req))
	}
	var resp [sntpPacketBytes]byte
	nr, err := conn.Read(resp[:])
	if err != nil {
		return 0, err
	}
	if nr < sntpPacketBytes {
		return 0, fmt.Errorf("short SNTP reply: %d/%d", nr, sntpPacketBytes)
	}
	t4 := nowFn()
	t2 := parseNTPTimestamp(resp[32:40])
	t3 := parseNTPTimestamp(resp[40:48])
	return ((t2.Sub(t1)) + (t3.Sub(t4))) / 2, nil
}

func parseNTPTimestamp(b []byte) time.Time {
	sec := int64(binary.BigEndian.Uint32(b[0:4])) - ntpEpochDelta
	frac := int64(binary.BigEndian.Uint32(b[4:8]))
	nsec := (frac * 1_000_000_000) >> 32
	return time.Unix(sec, nsec).UTC()
}

func checkDNS(ctx context.Context, deps Deps, opts Options) []Check {
	if opts.SkipDNS {
		return []Check{{Name: "dns", Category: "dns", Status: StatusSkip, Detail: "skipped via flag"}}
	}
	if deps.DNSCheck == nil {
		return []Check{{Name: "dns", Category: "dns", Status: StatusSkip, Detail: "DNS checker not wired"}}
	}
	domains, err := selectDNSDomains(deps.Dir, opts.Domain)
	if err != nil {
		return []Check{{Name: "dns.domains", Category: "dns", Status: StatusFail, Detail: fmt.Sprintf("list domains: %v", err)}}
	}
	if len(domains) == 0 {
		return []Check{{Name: "dns", Category: "dns", Status: StatusSkip, Detail: "no domains found"}}
	}
	out := make([]Check, 0, len(domains)*4)
	for i := range domains {
		dctx, cancel := context.WithTimeout(ctx, opts.Timeout*2)
		items, dErr := deps.DNSCheck(dctx, domains[i])
		cancel()
		if dErr != nil {
			out = append(out, Check{Name: "dns:" + domains[i], Category: "dns", Status: StatusWarn, Detail: dErr.Error()})
			continue
		}
		out = append(out, items...)
	}
	return out
}

func selectDNSDomains(dir Directory, single string) ([]string, error) {
	if d := strings.TrimSpace(single); d != "" {
		return []string{d}, nil
	}
	if dir == nil {
		return nil, nil
	}
	rows, err := dir.ListDomains()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, min(len(rows), MaxDNSDomains))
	for i := range rows {
		if len(out) >= MaxDNSDomains {
			break
		}
		out = append(out, rows[i].Name)
	}
	return out, nil
}

func checkDaemonsAndPods(ctx context.Context, deps Deps, timeout time.Duration) []Check {
	client := deps.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	versions := make(map[string]bool)
	out := make([]Check, 0, 16)
	out = append(out, probeLocalHealthTargets(ctx, deps, client, versions)...)
	out = append(out, probeRemotePodsDoctor(ctx, deps, timeout, versions)...)
	if len(versions) > 1 {
		list := make([]string, 0, len(versions))
		for v := range versions {
			list = append(list, v)
		}
		slices.Sort(list)
		out = append(out, Check{
			Name:     "cluster.versions",
			Category: "pods",
			Status:   StatusWarn,
			Detail:   "version mismatch across daemons/pods: " + strings.Join(list, ", "),
		})
	}
	return out
}

func probeLocalHealthTargets(ctx context.Context, deps Deps, client *http.Client, versions map[string]bool) []Check {
	targets := loadLocalHealthTargets(deps)
	if len(targets) == 0 {
		return []Check{{Name: "daemons.local", Category: "daemons", Status: StatusSkip, Detail: "no health targets configured"}}
	}
	out := make([]Check, 0, len(targets))
	for i := range targets {
		chk, ver := probeOneHealthTarget(ctx, client, targets[i])
		if ver != "" {
			versions[ver] = true
		}
		out = append(out, chk)
	}
	return out
}

func loadLocalHealthTargets(deps Deps) []directory.HealthTarget {
	if deps.Dir != nil {
		if rows, err := deps.Dir.ListHealthTargets(); err == nil && len(rows) > 0 {
			return rows
		}
	}
	if deps.Cfg == nil || len(deps.Cfg.HealthAddrs) == 0 {
		return nil
	}
	names := make([]string, 0, len(deps.Cfg.HealthAddrs))
	for k := range deps.Cfg.HealthAddrs {
		names = append(names, k)
	}
	slices.Sort(names)
	out := make([]directory.HealthTarget, 0, len(names))
	for i := range names {
		u := doctorHealthURL(deps.Cfg.HealthAddrs[names[i]])
		if u != "" {
			out = append(out, directory.HealthTarget{Name: names[i], URL: u})
		}
	}
	return out
}

func doctorHealthURL(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return u
	}
	if strings.HasPrefix(u, ":") {
		u = "127.0.0.1" + u
	}
	return "http://" + u + "/healthz"
}

func probeOneHealthTarget(ctx context.Context, client *http.Client, target directory.HealthTarget) (Check, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL, nil)
	if err != nil {
		return Check{Name: "daemon:" + target.Name, Category: "daemons", Status: StatusFail, Detail: err.Error()}, ""
	}
	start := time.Now()
	resp, err := client.Do(req)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return Check{Name: "daemon:" + target.Name, Category: "daemons", Status: StatusFail, Detail: err.Error(), LatencyMS: lat}, ""
	}
	defer closeBodyQuietly(resp)
	var body struct {
		OK      bool   `json:"ok"`
		Version string `json:"version"`
	}
	if decErr := json.NewDecoder(resp.Body).Decode(&body); decErr != nil {
		return Check{Name: "daemon:" + target.Name, Category: "daemons", Status: StatusWarn, Detail: fmt.Sprintf("HTTP %d invalid JSON", resp.StatusCode), LatencyMS: lat}, ""
	}
	st := StatusPass
	detail := fmt.Sprintf("up (version=%s)", body.Version)
	if resp.StatusCode != http.StatusOK || !body.OK {
		st = StatusWarn
		detail = fmt.Sprintf("degraded HTTP %d (version=%s)", resp.StatusCode, body.Version)
	} else if lat >= podWarnLatency {
		st = StatusWarn
		detail = fmt.Sprintf("high latency %dms (version=%s)", lat, body.Version)
	}
	return Check{Name: "daemon:" + target.Name, Category: "daemons", Status: st, Detail: detail, LatencyMS: lat}, body.Version
}

func closeBodyQuietly(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		if err := resp.Body.Close(); err != nil {
			return
		}
	}
}

func probeRemotePodsDoctor(ctx context.Context, deps Deps, timeout time.Duration, versions map[string]bool) []Check {
	if deps.Bridge == nil || deps.Dir == nil || deps.Cfg == nil {
		return nil
	}
	servers, err := deps.Dir.ListServers()
	if err != nil {
		return []Check{{Name: "pods.list", Category: "pods", Status: StatusWarn, Detail: fmt.Sprintf("list servers: %v", err)}}
	}
	localID := deps.Cfg.NodeIDValue()
	out := make([]Check, 0, len(servers))
	for i := range servers {
		srv := servers[i]
		if !srv.Enabled || srv.ID == localID {
			continue
		}
		out = append(out, probeOneRemotePod(ctx, deps.Bridge, srv, timeout, versions))
	}
	return out
}

func probeOneRemotePod(ctx context.Context, bridge *podbridge.Client, srv directory.Server, timeout time.Duration, versions map[string]bool) Check {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	resp, err := bridge.AdminHealth(pctx, srv.ID)
	lat := time.Since(start).Milliseconds()
	name := fmt.Sprintf("pod:%d:%s", srv.ID, srv.Name)
	if err != nil {
		return Check{Name: name, Category: "pods", Status: StatusFail, Detail: err.Error(), LatencyMS: lat}
	}
	down := 0
	for i := range resp.Results {
		it := resp.Results[i]
		if it.Version != "" && it.Version != "-" {
			versions[it.Version] = true
		}
		if it.Status != "Up" {
			down++
		}
	}
	if down > 0 {
		return Check{Name: name, Category: "pods", Status: StatusFail, Detail: fmt.Sprintf("%d/%d target(s) not up", down, len(resp.Results)), LatencyMS: lat}
	}
	st := StatusPass
	detail := fmt.Sprintf("%d/%d targets up", len(resp.Results), len(resp.Results))
	if lat >= podWarnLatency {
		st = StatusWarn
		detail = fmt.Sprintf("high inter-pod latency (%s)", detail)
	}
	return Check{Name: name, Category: "pods", Status: st, Detail: detail, LatencyMS: lat}
}
