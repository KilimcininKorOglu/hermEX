package tlscert

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/certmagic"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/tlscert/dns01"
)

// ACMEOptions configures ACMEProvider construction with storage, challenge routing,
// optional private CA trust roots, and logging.
type ACMEOptions struct {
	DNSResolver dns01.ProviderResolver
	CARootFile  string
	Logger      *logging.Logger
}

// ACMEProvider serves certificates that CertMagic obtains and renews from an ACME
// CA (Let's Encrypt by default) via TLS-ALPN-01 (RFC 8737), DNS-01 (RFC 8555 §8.4),
// or auto hybrid mode. It satisfies serve.TLSSource so the gateway uses it in place
// of the manual Provider and hot-reloads challenge/issuer configuration when database
// settings change without restarting the daemon.
type ACMEProvider struct {
	mu          sync.RWMutex
	cache       *certmagic.Cache
	storage     certmagic.Storage
	alpnMagic   *certmagic.Config
	alpnIssuer  *certmagic.ACMEIssuer
	dnsMagic    *certmagic.Config
	dnsIssuer   *certmagic.ACMEIssuer
	settings    directory.TLSSettings
	dnsResolver dns01.ProviderResolver
	trustedPool *x509.CertPool
	fileCert    *tls.Certificate // config-file fallback served until ACME obtains a name; nil if none
	pqcDisabled atomic.Bool      // false = hybrid X25519MLKEM768 enabled (default)
	echKeys     atomic.Pointer[[]tls.EncryptedClientHelloKey]
	logger      *logging.Logger
}

// NewACME builds an ACME-managed certificate source backed by FileStorage.
func NewACME(cfg *config.Config, storageDir string, settings directory.TLSSettings, caRootFile string, logger *logging.Logger) (*ACMEProvider, error) {
	return NewACMEWithStorage(cfg, &certmagic.FileStorage{Path: storageDir}, settings, caRootFile, logger)
}

// NewACMEWithStorage builds an ACME-managed certificate source backed by storage.
func NewACMEWithStorage(cfg *config.Config, storage certmagic.Storage, settings directory.TLSSettings, caRootFile string, logger *logging.Logger) (*ACMEProvider, error) {
	return NewACMEWithOptions(cfg, storage, settings, ACMEOptions{
		CARootFile: caRootFile,
		Logger:     logger,
	})
}

// NewACMEWithOptions builds an ACME-managed certificate source supporting
// tls-alpn-01, dns-01, and auto (hybrid) validation challenges.
func NewACMEWithOptions(cfg *config.Config, storage certmagic.Storage, settings directory.TLSSettings, opts ACMEOptions) (*ACMEProvider, error) {
	if storage == nil {
		return nil, errors.New("tlscert: storage is required for ACME")
	}
	p := &ACMEProvider{
		storage:     storage,
		dnsResolver: opts.DNSResolver,
		logger:      opts.Logger,
	}
	p.cache = certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
			return p.configForCert(cert), nil
		},
	})
	if opts.CARootFile != "" {
		pool, err := loadACMERoots(opts.CARootFile)
		if err != nil {
			if opts.Logger != nil {
				opts.Logger.Warn(logging.TLS, "acme.caroots", logging.Fields{"detail": "ACME CA roots unreadable; using the system trust store", "error": err.Error()})
			}
		} else {
			p.trustedPool = pool
		}
	}
	if cfg != nil && cfg.TLSEnabled() {
		tc, err := cfg.TLSConfig()
		if err != nil {
			return nil, err
		}
		if len(tc.Certificates) > 0 {
			p.fileCert = &tc.Certificates[0]
		}
	}
	p.configureIssuers(settings)
	p.SetPQCEnabled(settings.PQCEnabled)
	return p, nil
}

func (p *ACMEProvider) configForCert(cert certmagic.Certificate) *certmagic.Config {
	p.mu.RLock()
	alpn, dnsCfg, resolver := p.alpnMagic, p.dnsMagic, p.dnsResolver
	p.mu.RUnlock()
	if dnsCfg == nil {
		return alpn
	}
	if alpn == nil {
		return dnsCfg
	}
	for _, n := range cert.Names {
		if strings.HasPrefix(n, "*.") {
			return dnsCfg
		}
		if resolver != nil {
			if _, ok, err := resolver.ResolveACMEDNSProviderForName(n); err == nil && ok {
				return dnsCfg
			}
		}
	}
	return alpn
}

// UpdateSettings atomically rebuilds internal CertMagic issuers when ACME
// settings change at runtime without restarting the gateway listener.
func (p *ACMEProvider) UpdateSettings(settings directory.TLSSettings) {
	norm := normalizeACMESettings(settings)
	p.SetPQCEnabled(norm.PQCEnabled)
	p.mu.Lock()
	defer p.mu.Unlock()
	if acmeSettingsEqual(p.settings, norm) {
		return
	}
	p.configureIssuersLocked(norm)
}

func (p *ACMEProvider) configureIssuers(settings directory.TLSSettings) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.configureIssuersLocked(normalizeACMESettings(settings))
}

func (p *ACMEProvider) configureIssuersLocked(settings directory.TLSSettings) {
	p.settings = settings
	p.alpnMagic, p.alpnIssuer = nil, nil
	p.dnsMagic, p.dnsIssuer = nil, nil

	if settings.ACMEChallenge != directory.ACMEChallengeDNS01 {
		alpnCfg := certmagic.New(p.cache, certmagic.Config{Storage: p.storage})
		alpnIss := certmagic.NewACMEIssuer(alpnCfg, p.baseACMEIssuerTemplate(settings, false))
		alpnCfg.Issuers = []certmagic.Issuer{alpnIss}
		p.alpnMagic, p.alpnIssuer = alpnCfg, alpnIss
	}
	if settings.ACMEChallenge == directory.ACMEChallengeDNS01 || settings.ACMEChallenge == directory.ACMEChallengeAuto {
		dnsCfg := certmagic.New(p.cache, certmagic.Config{Storage: p.storage})
		dnsIss := certmagic.NewACMEIssuer(dnsCfg, p.baseACMEIssuerTemplate(settings, true))
		dnsCfg.Issuers = []certmagic.Issuer{dnsIss}
		p.dnsMagic, p.dnsIssuer = dnsCfg, dnsIss
	}
}

func (p *ACMEProvider) baseACMEIssuerTemplate(settings directory.TLSSettings, useDNS bool) certmagic.ACMEIssuer {
	tpl := certmagic.ACMEIssuer{
		CA:                   settings.ACMECAURL,
		Email:                settings.ACMEEmail,
		Agreed:               settings.ACMEAgreed,
		DisableHTTPChallenge: true,
		TrustedRoots:         p.trustedPool,
	}
	if useDNS {
		tpl.DisableTLSALPNChallenge = true
		tpl.DNS01Solver = dns01.NewRouterSolver(p.dnsResolver)
	}
	return tpl
}

func normalizeACMESettings(s directory.TLSSettings) directory.TLSSettings {
	out := s
	ch := strings.ToLower(strings.TrimSpace(out.ACMEChallenge))
	if ch == "" {
		ch = directory.ACMEChallengeTLSALPN01
	}
	out.ACMEChallenge = ch
	return out
}

func acmeSettingsEqual(a, b directory.TLSSettings) bool {
	return a.Mode == b.Mode &&
		a.ACMEEmail == b.ACMEEmail &&
		a.ACMECAURL == b.ACMECAURL &&
		a.ACMEAgreed == b.ACMEAgreed &&
		a.ACMEChallenge == b.ACMEChallenge &&
		a.PQCEnabled == b.PQCEnabled
}

// SetPQCEnabled toggles post-quantum hybrid X25519MLKEM768 negotiation for new
// TLS handshakes without restarting the gateway listener.
func (p *ACMEProvider) SetPQCEnabled(enabled bool) {
	p.pqcDisabled.Store(!enabled)
}

// PQCEnabled reports whether post-quantum hybrid X25519MLKEM768 is enabled.
func (p *ACMEProvider) PQCEnabled() bool {
	return !p.pqcDisabled.Load()
}

// TLSEnabled always reports true: an ACME provider is constructed only when the
// operator has chosen acme mode, and its job is to terminate TLS.
func (p *ACMEProvider) TLSEnabled() bool { return true }

// SetECHKeys atomically replaces the dynamic RFC 9849 ECH keys served on new
// TLS 1.3 handshakes without restarting the listener.
func (p *ACMEProvider) SetECHKeys(keys []tls.EncryptedClientHelloKey) {
	if len(keys) == 0 {
		p.echKeys.Store(nil)
		return
	}
	cp := make([]tls.EncryptedClientHelloKey, len(keys))
	copy(cp, keys)
	p.echKeys.Store(&cp)
}

// TLSConfig returns a tls.Config whose GetCertificate resolves per handshake from
// CertMagic's managed cache (or falls back to the config-file cert).
func (p *ACMEProvider) TLSConfig() (*tls.Config, error) {
	p.mu.RLock()
	cfg := p.alpnMagic
	if cfg == nil {
		cfg = p.dnsMagic
	}
	p.mu.RUnlock()
	tc := cfg.TLSConfig()
	tc.GetCertificate = p.getCertificate
	tc.GetEncryptedClientHelloKeys = p.getECHKeys
	tc.MinVersion = tls.VersionTLS12
	tc.CurvePreferences = config.DefaultCurvePreferences()
	tc.NextProtos = append([]string{"h2", "http/1.1"}, tc.NextProtos...)
	tc.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if !p.pqcDisabled.Load() {
			return tc, nil
		}
		cloned := tc.Clone()
		cloned.GetConfigForClient = nil
		cloned.CurvePreferences = config.ClassicCurvePreferences()
		return cloned, nil
	}
	return tc, nil
}

func (p *ACMEProvider) getECHKeys(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
	echPtr := p.echKeys.Load()
	if echPtr == nil || len(*echPtr) == 0 {
		return nil, nil
	}
	return *echPtr, nil
}

// getCertificate resolves TLS-ALPN-01 challenge handshakes and managed certificates.
func (p *ACMEProvider) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.RLock()
	primary := p.alpnMagic
	secondary := p.dnsMagic
	p.mu.RUnlock()

	if primary != nil {
		if cert, err := primary.GetCertificate(hello); err == nil {
			return cert, nil
		}
	}
	if secondary != nil {
		if cert, err := secondary.GetCertificate(hello); err == nil {
			return cert, nil
		}
	}
	if p.fileCert != nil {
		return p.fileCert, nil
	}
	return nil, fmt.Errorf("tlscert: no ACME certificate available for %q", hello.ServerName)
}

// Manage obtains certificates for names that are missing and renews any that are
// near expiry, splitting names between DNS-01 and TLS-ALPN-01 in auto mode.
func (p *ACMEProvider) Manage(ctx context.Context, names []string) error {
	p.mu.RLock()
	challenge := p.settings.ACMEChallenge
	alpn := p.alpnMagic
	dnsCfg := p.dnsMagic
	resolver := p.dnsResolver
	p.mu.RUnlock()

	if challenge == directory.ACMEChallengeDNS01 {
		if dnsCfg == nil {
			return errors.New("tlscert: DNS-01 issuer not configured")
		}
		return dnsCfg.ManageSync(ctx, names)
	}
	if challenge != directory.ACMEChallengeAuto || dnsCfg == nil {
		return alpn.ManageSync(ctx, names)
	}
	alpnNames, dnsNames := partitionAutoNames(names, resolver)
	var errs []error
	if len(dnsNames) > 0 {
		if err := dnsCfg.ManageSync(ctx, dnsNames); err != nil {
			errs = append(errs, err)
		}
	}
	if len(alpnNames) > 0 && alpn != nil {
		if err := alpn.ManageSync(ctx, alpnNames); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func partitionAutoNames(names []string, resolver dns01.ProviderResolver) (alpnNames, dnsNames []string) {
	for _, name := range names {
		if strings.HasPrefix(name, "*.") {
			dnsNames = append(dnsNames, name)
			continue
		}
		if resolver != nil {
			if _, ok, err := resolver.ResolveACMEDNSProviderForName(name); err == nil && ok {
				dnsNames = append(dnsNames, name)
				continue
			}
		}
		alpnNames = append(alpnNames, name)
	}
	return alpnNames, dnsNames
}

// ChallengeMode returns the currently configured ACME challenge mode.
func (p *ACMEProvider) ChallengeMode() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.settings.ACMEChallenge
}

// LoadObtainedCert reads the obtained certificate chain and private key for domain
// straight from CertMagic's storage as PEM, checking the active issuerKey(s).
func (p *ACMEProvider) LoadObtainedCert(ctx context.Context, domain string) (certPEM, keyPEM []byte, notAfter int64, ok bool, err error) {
	p.mu.RLock()
	keys := p.activeIssuerKeysLocked()
	p.mu.RUnlock()
	for _, issuerKey := range keys {
		certPEM, keyPEM, notAfter, ok, err = p.loadObtainedFromIssuer(ctx, issuerKey, domain)
		if err != nil {
			return nil, nil, 0, false, err
		}
		if ok {
			return certPEM, keyPEM, notAfter, true, nil
		}
	}
	return nil, nil, 0, false, nil
}

func (p *ACMEProvider) activeIssuerKeysLocked() []string {
	var keys []string
	if p.dnsIssuer != nil {
		keys = append(keys, p.dnsIssuer.IssuerKey())
	}
	if p.alpnIssuer != nil {
		k := p.alpnIssuer.IssuerKey()
		if len(keys) == 0 || keys[0] != k {
			keys = append(keys, k)
		}
	}
	return keys
}

func (p *ACMEProvider) loadObtainedFromIssuer(ctx context.Context, issuerKey, domain string) (certPEM, keyPEM []byte, notAfter int64, ok bool, err error) {
	certPEM, err = p.storage.Load(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, 0, false, nil
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	keyPEM, err = p.storage.Load(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, 0, false, nil
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, nil, 0, false, fmt.Errorf("tlscert: stored certificate for %q is not PEM", domain)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, 0, false, fmt.Errorf("tlscert: parse stored certificate for %q: %w", domain, err)
	}
	return certPEM, keyPEM, leaf.NotAfter.UnixMilli(), true, nil
}

// loadACMERoots reads a PEM bundle into a certificate pool for trusting a private
// ACME endpoint.
func loadACMERoots(path string) (*x509.CertPool, error) {
	// #nosec G304 -- the CA bundle path comes from the operator's config, never from a client
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tlscert: read ACME CA roots: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("tlscert: no certificates parsed from %s", path)
	}
	return pool, nil
}
