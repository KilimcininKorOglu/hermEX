// Package tlscert supplies TLS serving certificates to the hermEX listeners from
// the directory's certificate store, refreshed on a poll so an operator's uploaded
// certificate, or a renewal, applies without restarting the daemon. It falls
// back to the configuration-file certificate when the store has no match, so a
// deployment that sets tls_cert/tls_key keeps working unchanged.
package tlscert

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

// pollInterval is how often RunMaintenance re-probes the certificate store. The
// store is a database with no push channel, so each TLS daemon polls for a changed
// certificate rather than being notified; this is the staleness/load tradeoff. The
// probe is only a cheap version query (TLSCertVersion), the full reload runs only
// when it moves, so a short interval is inexpensive: at 15s an admin upload or a
// mirrored renewal applies within seconds, not a minute. (ACME-obtained certificates
// also depend on the gateway's separate ~15-min mirror cycle, which this does not
// change, that governs when a renewal reaches the store, this governs how fast the
// daemons pick it up once it lands.)
const pollInterval = 15 * time.Second

// CertStore is the certificate persistence the provider reads from;
// *directory.SQLDirectory satisfies it.
type CertStore interface {
	LoadTLSCerts() ([]directory.TLSCertData, error)
	TLSCertVersion() (version, count int64, err error)
}

// snapshot is the parsed certificate set served at a point in time, keyed by
// lowercased SNI name ("" is the default). It is replaced atomically on refresh.
type snapshot struct {
	byName map[string]*tls.Certificate
}

// Provider resolves a certificate per TLS handshake (by SNI) from a poll-refreshed
// snapshot of the store, falling back to the configuration-file certificate. It
// satisfies the serve.TLSSource interface so a listener uses it in place of the
// static config certificate.
type Provider struct {
	store       CertStore
	logger      *logging.Logger
	fileCert    atomic.Pointer[tls.Certificate] // config-file fallback, hot-swappable on SIGHUP; nil if none
	snap        atomic.Pointer[snapshot]
	pqcDisabled atomic.Bool // false = hybrid X25519MLKEM768 enabled (default)
	echKeys     atomic.Pointer[[]tls.EncryptedClientHelloKey]
	ver         int64 // last store version seen by refresh (only touched by refresh)
	cnt         int64 // last store row count seen by refresh
	// lastExpiryNotice throttles the expiry warning; only the RunMaintenance
	// goroutine reads or writes it, the same goroutine that owns ver and cnt.
	lastExpiryNotice time.Time
}

// New builds a provider over store, with cfg supplying the configuration-file
// fallback certificate (when cfg.TLSEnabled()). A file-certificate parse error is
// fatal, it mirrors the previous startup behaviour, but a store read failure is
// not: the provider serves the file certificate and the poll retries, so a
// momentarily unreachable database never stops TLS from coming up. logger may be
// nil to disable the provider's own logging.
func New(cfg *config.Config, store CertStore, logger *logging.Logger) (*Provider, error) {
	p := &Provider{store: store, logger: logger, ver: -1, cnt: -1}
	if cfg != nil && cfg.TLSEnabled() {
		tc, err := cfg.TLSConfig()
		if err != nil {
			return nil, err
		}
		if len(tc.Certificates) > 0 {
			cert := tc.Certificates[0]
			p.fileCert.Store(&cert)
		}
	}
	p.snap.Store(&snapshot{byName: map[string]*tls.Certificate{}})
	if err := p.Refresh(); err != nil {
		p.warn("initial certificate load failed; serving the file certificate until the store is reachable", err)
	}
	return p, nil
}

// SetFileCertificate reloads the fallback certificate pair from disk and swaps
// it atomically. When both paths are empty the fallback is cleared; on parse or
// read error the previous certificate stays active.
func (p *Provider) SetFileCertificate(certPath, keyPath string) error {
	if p == nil {
		return nil
	}
	if strings.TrimSpace(certPath) == "" && strings.TrimSpace(keyPath) == "" {
		p.fileCert.Store(nil)
		return nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("tlscert: reload file keypair: %w", err)
	}
	p.fileCert.Store(&cert)
	return nil
}

// TLSEnabled reports whether the provider can present any certificate, a stored
// one or the configuration-file fallback. A listener consults it once at startup
// to choose TLS over plaintext; switching a plaintext listener to TLS still needs
// a restart.
func (p *Provider) TLSEnabled() bool {
	if p.fileCert.Load() != nil {
		return true
	}
	return len(p.snap.Load().byName) > 0
}

// SetPQCEnabled toggles post-quantum hybrid X25519MLKEM768 negotiation for new
// TLS handshakes without rebuilding listeners.
func (p *Provider) SetPQCEnabled(enabled bool) {
	p.pqcDisabled.Store(!enabled)
}

// PQCEnabled reports whether post-quantum hybrid X25519MLKEM768 is enabled.
func (p *Provider) PQCEnabled() bool {
	return !p.pqcDisabled.Load()
}

// SetECHKeys atomically replaces the dynamic RFC 9849 ECH keys served on new
// TLS 1.3 handshakes without restarting the listener.
func (p *Provider) SetECHKeys(keys []tls.EncryptedClientHelloKey) {
	if len(keys) == 0 {
		p.echKeys.Store(nil)
		return
	}
	cp := make([]tls.EncryptedClientHelloKey, len(keys))
	copy(cp, keys)
	p.echKeys.Store(&cp)
}

// TLSConfig returns a tls.Config whose GetCertificate resolves per handshake, so a
// certificate replaced in the store is served without rebuilding the listener.
func (p *Provider) TLSConfig() (*tls.Config, error) {
	base := &tls.Config{
		GetCertificate:              p.getCertificate,
		GetEncryptedClientHelloKeys: p.getECHKeys,
		MinVersion:                  tls.VersionTLS12,
		CurvePreferences:            config.DefaultCurvePreferences(),
		SessionTicketsDisabled:      false,
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if !p.pqcDisabled.Load() {
			return base, nil
		}
		cloned := base.Clone()
		cloned.GetConfigForClient = nil
		cloned.CurvePreferences = config.ClassicCurvePreferences()
		return cloned, nil
	}
	return base, nil
}

func (p *Provider) getECHKeys(*tls.ClientHelloInfo) ([]tls.EncryptedClientHelloKey, error) {
	echPtr := p.echKeys.Load()
	if echPtr == nil || len(*echPtr) == 0 {
		return nil, nil
	}
	return *echPtr, nil
}

// getCertificate picks the certificate for a handshake: an exact SNI match in the
// store, else a wildcard stored for the name's parent, else the store default (the
// "" name), else the configuration-file fallback. A stored certificate takes
// precedence over the file so an upload overrides the configured one.
func (p *Provider) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	byName := p.snap.Load().byName
	name := strings.ToLower(hello.ServerName)
	if c, ok := byName[name]; ok {
		return c, nil
	}
	// RFC 6125 6.4.3: "*.example.com" stands for exactly one leftmost label, so
	// only the name's immediate parent is tried.
	if _, parent, ok := strings.Cut(name, "."); ok && strings.Contains(parent, ".") {
		if c, ok := byName["*."+parent]; ok {
			return c, nil
		}
	}
	if c, ok := byName[""]; ok {
		return c, nil
	}
	if fc := p.fileCert.Load(); fc != nil {
		return fc, nil
	}
	return nil, fmt.Errorf("tlscert: no certificate for server name %q", hello.ServerName)
}

// Expiry reports when the soonest-expiring certificate the provider can serve
// stops being valid, and whether there is any certificate at all. It considers
// every stored certificate plus the configuration-file fallback, because a
// handshake may land on any of them: the earliest expiry is the one that bites
// first. A daemon reports it through ExpiryCheck so an operator sees a renewal
// that failed before clients do.
func (p *Provider) Expiry() (time.Time, bool) {
	var earliest time.Time
	found := false
	consider := func(c *tls.Certificate) {
		leaf := c.Leaf
		if leaf == nil {
			// Go populates Leaf when parsing a key pair; parse defensively for a
			// certificate assembled another way.
			if len(c.Certificate) == 0 {
				return
			}
			parsed, err := x509.ParseCertificate(c.Certificate[0])
			if err != nil {
				return
			}
			leaf = parsed
		}
		if !found || leaf.NotAfter.Before(earliest) {
			earliest, found = leaf.NotAfter, true
		}
	}
	for _, c := range p.snap.Load().byName {
		consider(c)
	}
	if fc := p.fileCert.Load(); fc != nil {
		consider(fc)
	}
	return earliest, found
}

type pqcSettingsReader interface {
	GetTLSSettings() (directory.TLSSettings, bool, error)
}

// Refresh reloads the snapshot from the store when its version probe has moved
// since the last load, and syncs live PQC toggle state when the store exposes it.
// A row that fails to parse is skipped (and logged) so one bad upload cannot drop
// the certificates that do parse.
func (p *Provider) Refresh() error {
	p.refreshPQCSetting()
	ver, cnt, err := p.store.TLSCertVersion()
	if err != nil {
		return err
	}
	if ver == p.ver && cnt == p.cnt {
		return nil
	}
	rows, err := p.store.LoadTLSCerts()
	if err != nil {
		return err
	}
	byName := make(map[string]*tls.Certificate, len(rows))
	for _, r := range rows {
		cert, err := tls.X509KeyPair([]byte(r.CertPEM), []byte(r.KeyPEM))
		if err != nil {
			p.warn("skipping an unparseable stored certificate", fmt.Errorf("name %q: %w", r.Name, err))
			continue
		}
		byName[strings.ToLower(r.Name)] = &cert
	}
	p.snap.Store(&snapshot{byName: byName})
	p.ver, p.cnt = ver, cnt
	return nil
}

// RunMaintenance polls the store every pollInterval and refreshes the snapshot when
// it changes, so an admin's upload or renewal applies without a restart. It runs
// until the process exits, mirroring the other settings-reload loops. The same poll
// reports an approaching expiry to the central log, so a failed renewal reaches the
// operator without anyone opening a status page.
func (p *Provider) RunMaintenance() {
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for range tick.C {
		if err := p.Refresh(); err != nil {
			p.warn("certificate refresh failed; keeping the current certificates", err)
		}
		p.noteExpiry(time.Now())
	}
}

func (p *Provider) refreshPQCSetting() {
	reader, ok := p.store.(pqcSettingsReader)
	if !ok {
		return
	}
	st, _, err := reader.GetTLSSettings()
	if err != nil {
		p.warn("TLS settings read failed; keeping previous PQC state", err)
		return
	}
	p.SetPQCEnabled(st.PQCEnabled)
}

// warn emits a TLS-subsystem warning when a logger is configured.
func (p *Provider) warn(detail string, err error) {
	if p.logger == nil {
		return
	}
	p.logger.Warn(logging.TLS, "certificate.reload", logging.Fields{"detail": detail, "error": err.Error()})
}
