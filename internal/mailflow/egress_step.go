package mailflow

import (
	"fmt"
	"strings"

	"hermex/internal/directory"
)

func (s *simState) runEgressStep() {
	domains := s.collectEgressDomains()
	step := StepResult{Stage: "egress", Status: "ok"}
	if len(domains) == 0 {
		step.Summary = "local delivery only (no outbound egress required)"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	summaries := make([]EgressSummary, 0, len(domains))
	for i := range domains {
		summaries = append(summaries, s.resolveOneEgress(domains[i]))
	}
	s.resp.Egress = summaries
	step.Summary = fmt.Sprintf("resolved %d outbound egress route(s)", len(summaries))
	step.Details = map[string]any{"routes": summaries}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) collectEgressDomains() []string {
	var out []string
	seen := map[string]bool{}
	add := func(dom string) {
		d := strings.ToLower(strings.TrimSpace(dom))
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	senderDom := addrDomain(s.msg.Sender)
	for i := range s.routes {
		rr := s.routes[i]
		if rr.SplitHost != "" {
			add(addrDomain(rr.Original))
		}
		if len(rr.ExtTargets) > 0 {
			add(senderDom)
		}
	}
	if s.resp.Direction == "outbound" {
		add(senderDom)
	}
	return out
}

func (s *simState) resolveOneEgress(domain string) EgressSummary {
	sum := EgressSummary{Domain: domain, Mode: "direct_mx"}
	if splitHost, err := s.deps.Dir.SplitRelayHost(domain); err == nil && strings.TrimSpace(splitHost) != "" {
		sum.Mode = "split_domain"
		sum.GatewayHost = splitHost
		sum.Notes = append(sum.Notes, "split-domain relay overrides direct MX")
		return sum
	}
	if gw, ok, err := s.deps.Dir.GetSMTPGateway(domain); err == nil && ok && gw.Enabled {
		sum.Mode = "smtp_gateway"
		sum.GatewayHost = gw.Host
		sum.GatewayPort = gw.Port
		sum.Encryption = gw.Encryption
		return sum
	}
	if gw, ok, err := s.deps.Dir.GetSMTPGateway(directory.GlobalGateway); err == nil && ok && gw.Enabled {
		sum.Mode = "global_gateway"
		sum.GatewayHost = gw.Host
		sum.GatewayPort = gw.Port
		sum.Encryption = gw.Encryption
		return sum
	}
	s.fillEgressPoolCandidates(domain, &sum)
	return sum
}

func (s *simState) fillEgressPoolCandidates(domain string, sum *EgressSummary) {
	poolName, ips, err := s.deps.Dir.ResolveDomainEgressIPs(domain)
	if err != nil {
		sum.Notes = append(sum.Notes, "could not resolve egress pool")
		return
	}
	if poolName == "" {
		sum.Notes = append(sum.Notes, "default OS routing (no egress pool assigned)")
		return
	}
	sum.Mode = "egress_pool"
	sum.PoolName = poolName
	for i := range ips {
		ip := ips[i]
		day, dailyCap, hourlyCap, active := directory.EvaluateWarmupCap(ip, s.now)
		cand := EgressIPCandidate{
			IP: ip.IP, HeloName: ip.HeloName, PTRHost: ip.PTRHost,
			Paused: ip.Paused, WarmupActive: active, WarmupDay: day,
			DailyCap: dailyCap, HourlyCap: hourlyCap,
		}
		sum.Candidates = append(sum.Candidates, cand)
	}
}
