package dns01

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"hermex/internal/directory"
)

// ProviderResolver looks up the configured enabled DNS-01 provider for a domain or host.
type ProviderResolver interface {
	ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error)
}

// RouterSolver routes each ACME DNS-01 challenge dynamically to the domain's configured
// DNS provider and CNAME override settings without requiring gateway restarts.
type RouterSolver struct {
	Resolver ProviderResolver
	mu       sync.Mutex
	active   map[string]*certmagic.DNS01Solver
}

// NewRouterSolver constructs a dynamic DNS-01 solver backed by resolver.
func NewRouterSolver(resolver ProviderResolver) *RouterSolver {
	return &RouterSolver{
		Resolver: resolver,
		active:   map[string]*certmagic.DNS01Solver{},
	}
}

// Present creates the _acme-challenge TXT record via the domain's resolved provider.
func (s *RouterSolver) Present(ctx context.Context, challenge acme.Challenge) error {
	if s.Resolver == nil {
		return fmt.Errorf("dns01: no DNS-01 provider resolver configured")
	}
	cfg, ok, err := s.Resolver.ResolveACMEDNSProviderForName(challenge.Identifier.Value)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("dns01: no enabled DNS-01 provider matches %q", challenge.Identifier.Value)
	}
	prov, err := Build(cfg)
	if err != nil {
		return err
	}
	override := resolveOverrideDomain(cfg)
	solver := &certmagic.DNS01Solver{
		DNSManager: certmagic.DNSManager{
			DNSProvider:        prov,
			TTL:                time.Duration(cfg.TTLSeconds) * time.Second,
			PropagationDelay:   time.Duration(cfg.PropagationDelaySeconds) * time.Second,
			PropagationTimeout: propagationTimeoutDuration(cfg.PropagationTimeoutSeconds),
			Resolvers:          cfg.Resolvers,
			OverrideDomain:     override,
		},
	}
	if err := solver.Present(ctx, challenge); err != nil {
		return err
	}
	s.mu.Lock()
	s.active[challengeMemoryKey(challenge)] = solver
	s.mu.Unlock()
	return nil
}

// Wait waits for DNS propagation of the presented TXT record.
func (s *RouterSolver) Wait(ctx context.Context, challenge acme.Challenge) error {
	s.mu.Lock()
	solver := s.active[challengeMemoryKey(challenge)]
	s.mu.Unlock()
	if solver == nil {
		return fmt.Errorf("dns01: no active solver state for %q", challenge.Identifier.Value)
	}
	return solver.Wait(ctx, challenge)
}

// CleanUp deletes the temporary TXT record created by Present.
func (s *RouterSolver) CleanUp(ctx context.Context, challenge acme.Challenge) error {
	key := challengeMemoryKey(challenge)
	s.mu.Lock()
	solver := s.active[key]
	delete(s.active, key)
	s.mu.Unlock()
	if solver == nil {
		return nil
	}
	return solver.CleanUp(ctx, challenge)
}

func challengeMemoryKey(c acme.Challenge) string {
	return strings.ToLower(strings.TrimSpace(c.Identifier.Value)) + "|" + c.DNS01KeyAuthorization()
}

func propagationTimeoutDuration(secs int) time.Duration {
	if secs < 0 {
		return -1
	}
	if secs == 0 {
		return 2 * time.Minute
	}
	return time.Duration(secs) * time.Second
}

func resolveOverrideDomain(cfg directory.ACMEDNSProvider) string {
	if cfg.OverrideDomain != "" {
		return cfg.OverrideDomain
	}
	if cfg.Provider == directory.ACMEDNSProviderAcmeDNS {
		return strings.TrimSuffix(strings.TrimSpace(cfg.Config["fulldomain"]), ".")
	}
	return ""
}
