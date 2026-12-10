package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EgressPoolSpec defines one outbound IP pool in the relay worker snapshot.
type EgressPoolSpec struct {
	ID             int64
	Name           string
	IsDefault      bool
	OverflowPoolID *int64
	StrictLocal    bool
	Enabled        bool
}

// EgressIPSpec defines one outbound source IP and its SMTP identity/warmup rules.
type EgressIPSpec struct {
	ID                      int64
	PoolID                  int64
	IP                      string
	HeloName                string
	PTRHost                 string
	ServerID                *int
	Weight                  int
	Enabled                 bool
	Paused                  bool
	WarmupEnabled           bool
	WarmupProfile           string
	WarmupScheduleJSON      string
	WarmupStartedAt         int64
	WarmupHourlyPacing      bool
	WarmupAutoPause         bool
	WarmupErrorThresholdPct int
}

// EgressConfig is the complete egress routing snapshot installed into Worker.
type EgressConfig struct {
	Pools      []EgressPoolSpec
	IPs        []EgressIPSpec
	DomainPool map[string]int64
	OrgPool    map[int64]int64
	DomainOrg  map[string]int64
	NodeID     int
	LocalIPs   map[string]bool // nil auto-discovers via net.InterfaceAddrs
}

// EgressQuotaStore persists atomic warmup quotas and daily outcome counters.
type EgressQuotaStore interface {
	TryConsume(ip string, now time.Time, dailyCap, hourlyCap int) (allowed bool, nextSlot time.Time, err error)
	RecordOutcome(ip string, now time.Time, sentDelta int, tempFail, permFail bool) (daySent, dayTemp, dayPerm int, err error)
	AutoPauseIP(ipID int64, reason string) error
}

// EgressDeferError signals that delivery must wait until a later warmup quota
// slot (or local interface availability under strict_local) without counting an attempt.
type EgressDeferError struct {
	Until  time.Time
	Reason string
}

func (e *EgressDeferError) Error() string { return e.Reason }

// EgressSelection holds the resolved outbound IP and EHLO identity for one attempt.
type EgressSelection struct {
	IPSpec        EgressIPSpec
	PoolName      string
	QuotaConsumed bool
	FallbackWarn  string
}

type egressState struct {
	pools         map[int64]EgressPoolSpec
	poolIPs       map[int64][]EgressIPSpec
	defaultPoolID int64
	domainPool    map[string]int64
	orgPool       map[int64]int64
	domainOrg     map[string]int64
	nodeID        int
	localIPs      map[string]bool
	cursors       map[int64]*atomic.Uint64
	runtimePaused sync.Map
}

func (s *egressState) markPaused(ipID int64) {
	if s != nil && ipID > 0 {
		s.runtimePaused.Store(ipID, true)
	}
}

func (s *egressState) isPaused(ip EgressIPSpec) bool {
	if ip.Paused {
		return true
	}
	if s != nil {
		if pausedVal, ok := s.runtimePaused.Load(ip.ID); ok && pausedVal == true {
			return true
		}
	}
	return false
}

var (
	relayWarmupConservative = []int{
		50, 75, 100, 150, 225, 350, 500, 750, 1100, 1600,
		2300, 3200, 4500, 6200, 8500, 11500, 15000, 20000, 26000, 34000,
		45000, 60000, 80000, 105000, 135000, 175000, 225000, 290000, 375000, 500000,
	}
	relayWarmupStandard = []int{
		100, 200, 400, 800, 1500, 3000, 6000, 12000, 24000, 45000,
		80000, 140000, 250000, 450000,
	}
	relayWarmupAggressive = []int{
		500, 1500, 4500, 12000, 35000, 100000, 250000,
	}
)

// DiscoverLocalIPs returns the set of normalized IP addresses assigned to local network interfaces.
func DiscoverLocalIPs() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for i := range addrs {
		ip := extractAddrIP(addrs[i])
		if ip != "" {
			out[ip] = true
		}
	}
	return out
}

func extractAddrIP(a net.Addr) string {
	switch v := a.(type) {
	case *net.IPNet:
		return normalizeNetIP(v.IP)
	case *net.IPAddr:
		return normalizeNetIP(v.IP)
	}
	return ""
}

func normalizeNetIP(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	return addr.Unmap().String()
}

func newEgressState(cfg EgressConfig) *egressState {
	local := cfg.LocalIPs
	if local == nil {
		local = DiscoverLocalIPs()
	}
	st := &egressState{
		pools:      make(map[int64]EgressPoolSpec, len(cfg.Pools)),
		poolIPs:    make(map[int64][]EgressIPSpec),
		domainPool: lowerDomainPoolMap(cfg.DomainPool),
		orgPool:    copyOrgPoolMap(cfg.OrgPool),
		domainOrg:  lowerDomainPoolMap(cfg.DomainOrg),
		nodeID:     cfg.NodeID,
		localIPs:   local,
		cursors:    make(map[int64]*atomic.Uint64, len(cfg.Pools)),
	}
	for i := range cfg.Pools {
		p := cfg.Pools[i]
		st.pools[p.ID] = p
		st.cursors[p.ID] = &atomic.Uint64{}
		if p.Enabled && p.IsDefault {
			st.defaultPoolID = p.ID
		}
	}
	for i := range cfg.IPs {
		st.poolIPs[cfg.IPs[i].PoolID] = append(st.poolIPs[cfg.IPs[i].PoolID], cfg.IPs[i])
	}
	return st
}

func lowerDomainPoolMap(src map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(src))
	for k := range src {
		out[strings.ToLower(strings.TrimSpace(k))] = src[k]
	}
	return out
}

func copyOrgPoolMap(src map[int64]int64) map[int64]int64 {
	out := make(map[int64]int64, len(src))
	for k := range src {
		out[k] = src[k]
	}
	return out
}

// EvaluateEgressWarmup computes the active daily and hourly quota for spec at now.
func EvaluateEgressWarmup(spec EgressIPSpec, now time.Time) (dailyCap, hourlyCap int, active bool) {
	if !spec.WarmupEnabled {
		return 0, 0, false
	}
	sched := warmupSchedule(spec.WarmupProfile, spec.WarmupScheduleJSON)
	if len(sched) == 0 {
		return 0, 0, false
	}
	start := time.Unix(spec.WarmupStartedAt, 0).UTC()
	if spec.WarmupStartedAt <= 0 {
		start = now.UTC()
	}
	startDay := time.Date(start.Year(), start.Month(), start.Day(), 0, 0, 0, 0, time.UTC)
	curDay := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	elapsed := max(int(curDay.Sub(startDay)/(24*time.Hour)), 0)
	if elapsed >= len(sched) {
		return 0, 0, false
	}
	daily := sched[elapsed]
	if spec.WarmupHourlyPacing {
		return daily, max((daily+23)/24, 1), true
	}
	return daily, 0, true
}

func warmupSchedule(profile, customJSON string) []int {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "conservative":
		return relayWarmupConservative
	case "standard", "":
		return relayWarmupStandard
	case "aggressive":
		return relayWarmupAggressive
	case "custom":
		var out []int
		if err := json.Unmarshal([]byte(strings.TrimSpace(customJSON)), &out); err != nil {
			return nil
		}
		return out
	}
	return nil
}

func (s *egressState) resolvePoolID(senderDomain string) int64 {
	if s == nil {
		return 0
	}
	dom := strings.ToLower(strings.TrimSpace(senderDomain))
	if pid, ok := s.domainPool[dom]; ok && pid > 0 {
		return pid
	}
	if orgID, ok := s.domainOrg[dom]; ok && orgID > 0 {
		if pid, okOrg := s.orgPool[orgID]; okOrg && pid > 0 {
			return pid
		}
	}
	return s.defaultPoolID
}

func (s *egressState) hasDualStack(poolID int64) (hasV4, hasV6 bool) {
	if s == nil || poolID == 0 {
		return false, false
	}
	for i := range s.poolIPs[poolID] {
		ip := s.poolIPs[poolID][i]
		addr, err := netip.ParseAddr(ip.IP)
		if err != nil || !ip.Enabled || s.isPaused(ip) {
			continue
		}
		if addr.Is4() {
			hasV4 = true
		} else if addr.Is6() {
			hasV6 = true
		}
	}
	return hasV4, hasV6
}

func (s *egressState) selectEgress(senderDomain string, now time.Time, quota EgressQuotaStore, family string) (EgressSelection, error) {
	rootID := s.resolvePoolID(senderDomain)
	if rootID == 0 {
		return EgressSelection{}, nil
	}
	rootPool, ok := s.pools[rootID]
	if !ok || !rootPool.Enabled {
		return EgressSelection{}, nil
	}
	return s.walkPoolChain(rootPool, now, quota, family)
}

func (s *egressState) walkPoolChain(rootPool EgressPoolSpec, now time.Time, quota EgressQuotaStore, family string) (EgressSelection, error) {
	visited := map[int64]bool{}
	var earliestSlot time.Time
	hadLocalCandidates := false
	curID := rootPool.ID
	for curID > 0 && !visited[curID] {
		visited[curID] = true
		pool, exists := s.pools[curID]
		if !exists || !pool.Enabled {
			break
		}
		sel, slot, foundCand, err := s.tryPool(pool, now, quota, family)
		if err != nil || sel.IPSpec.IP != "" {
			return sel, err
		}
		hadLocalCandidates = hadLocalCandidates || foundCand
		earliestSlot = earlierTime(earliestSlot, slot)
		curID = nextPoolID(pool)
	}
	return finishExhaustedChain(rootPool, now, earliestSlot, hadLocalCandidates)
}

func nextPoolID(p EgressPoolSpec) int64 {
	if p.OverflowPoolID == nil {
		return 0
	}
	return *p.OverflowPoolID
}

func earlierTime(cur, next time.Time) time.Time {
	if next.IsZero() {
		return cur
	}
	if cur.IsZero() || next.Before(cur) {
		return next
	}
	return cur
}

func finishExhaustedChain(root EgressPoolSpec, now, earliestSlot time.Time, hadCandidates bool) (EgressSelection, error) {
	if !earliestSlot.IsZero() {
		return EgressSelection{}, &EgressDeferError{
			Until:  earliestSlot,
			Reason: fmt.Sprintf("egress pool %q warmup quota reached; deferred until %s", root.Name, earliestSlot.UTC().Format(time.RFC3339)),
		}
	}
	if hadCandidates || root.StrictLocal {
		until := now.UTC().Add(5 * time.Minute)
		return EgressSelection{}, &EgressDeferError{
			Until:  until,
			Reason: fmt.Sprintf("egress pool %q has no eligible local IP (strict_local=%t)", root.Name, root.StrictLocal),
		}
	}
	return EgressSelection{
		PoolName:     root.Name,
		FallbackWarn: fmt.Sprintf("egress pool %q has no matching local interface IP; falling back to OS default", root.Name),
	}, nil
}

func (s *egressState) tryPool(pool EgressPoolSpec, now time.Time, quota EgressQuotaStore, family string) (sel EgressSelection, nextSlot time.Time, foundCand bool, err error) {
	cands := s.eligibleCandidates(pool.ID, family)
	if len(cands) == 0 {
		return EgressSelection{}, time.Time{}, false, nil
	}
	startIdx := s.pickWRRIndex(pool.ID, cands)
	for offset := range len(cands) {
		cand := cands[(startIdx+offset)%len(cands)]
		picked, slot, qErr := tryConsumeCandidate(pool.Name, cand, now, quota)
		if qErr != nil {
			return EgressSelection{}, time.Time{}, true, qErr
		}
		if picked.IPSpec.IP != "" {
			return picked, time.Time{}, true, nil
		}
		nextSlot = earlierTime(nextSlot, slot)
	}
	return EgressSelection{}, nextSlot, true, nil
}

func tryConsumeCandidate(poolName string, cand EgressIPSpec, now time.Time, quota EgressQuotaStore) (EgressSelection, time.Time, error) {
	dailyCap, hourlyCap, active := EvaluateEgressWarmup(cand, now)
	if !active || quota == nil {
		return EgressSelection{IPSpec: cand, PoolName: poolName, QuotaConsumed: false}, time.Time{}, nil
	}
	ok, slot, err := quota.TryConsume(cand.IP, now, dailyCap, hourlyCap)
	if err != nil {
		return EgressSelection{}, time.Time{}, err
	}
	if ok {
		return EgressSelection{IPSpec: cand, PoolName: poolName, QuotaConsumed: true}, time.Time{}, nil
	}
	return EgressSelection{}, slot, nil
}

func (s *egressState) eligibleCandidates(poolID int64, family string) []EgressIPSpec {
	raw := s.poolIPs[poolID]
	out := make([]EgressIPSpec, 0, len(raw))
	for i := range raw {
		ip := raw[i]
		if !ip.Enabled || s.isPaused(ip) || !nodeMatches(ip.ServerID, s.nodeID) {
			continue
		}
		if !s.localIPs[ip.IP] || !familyMatches(ip.IP, family) {
			continue
		}
		out = append(out, ip)
	}
	return out
}

func nodeMatches(serverID *int, nodeID int) bool {
	return serverID == nil || *serverID == nodeID
}

func familyMatches(ipStr, family string) bool {
	if family == "" {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	if family == "tcp4" {
		return addr.Is4()
	}
	if family == "tcp6" {
		return addr.Is6()
	}
	return true
}

func (s *egressState) pickWRRIndex(poolID int64, cands []EgressIPSpec) int {
	if len(cands) <= 1 {
		return 0
	}
	total := 0
	for i := range cands {
		total += max(cands[i].Weight, 1)
	}
	cursor := s.cursors[poolID]
	if cursor == nil {
		return 0
	}
	// #nosec G115 -- total is positive bounded weight sum
	slot := int((cursor.Add(1) - 1) % uint64(total))
	acc := 0
	for i := range cands {
		acc += max(cands[i].Weight, 1)
		if slot < acc {
			return i
		}
	}
	return 0
}

func dialPort25WithLocal(host, localIP string) (net.Conn, error) {
	return dialAddrWithLocal(net.JoinHostPort(host, "25"), localIP)
}

func dialAddrWithLocal(addrPort, localIP string) (net.Conn, error) {
	if localIP == "" {
		return net.DialTimeout("tcp", addrPort, dialTimeout)
	}
	addr, err := netip.ParseAddr(localIP)
	if err != nil {
		return nil, fmt.Errorf("relay: invalid egress local IP %q: %w", localIP, err)
	}
	addr = addr.Unmap()
	network := "tcp4"
	if addr.Is6() {
		network = "tcp6"
	}
	d := &net.Dialer{
		Timeout:   dialTimeout,
		LocalAddr: &net.TCPAddr{IP: net.IP(addr.AsSlice())},
	}
	return d.Dial(network, addrPort)
}

func probeTargetFamily(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return singleAddrFamily(addr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := mxResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	return resolvedHostFamily(addrs)
}

func singleAddrFamily(addr netip.Addr) string {
	if addr.Unmap().Is6() {
		return "tcp6"
	}
	return "tcp4"
}

func resolvedHostFamily(addrs []net.IPAddr) string {
	var hasV4, hasV6 bool
	for i := range addrs {
		if addrs[i].IP.To4() != nil {
			hasV4 = true
		} else if len(addrs[i].IP) == net.IPv6len {
			hasV6 = true
		}
	}
	if hasV4 == hasV6 {
		return ""
	}
	if hasV4 {
		return "tcp4"
	}
	return "tcp6"
}

func isEgressDefer(err error) (*EgressDeferError, bool) {
	return errors.AsType[*EgressDeferError](err)
}
