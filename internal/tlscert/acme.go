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

	"github.com/caddyserver/certmagic"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

// ACMEProvider serves certificates that CertMagic obtains and renews from an ACME
// CA (Let's Encrypt by default) via the TLS-ALPN-01 challenge. It is the gateway's
// certificate source in "acme" mode, satisfying serve.TLSSource so the front door
// uses it in place of the manual Provider. Names are managed proactively (not
// on-demand): the gateway obtains the full tenant allowlist up front so a name that
// only ever sees mail traffic, which never reaches this HTTPS listener, is still
// covered, and the certificate exists before the first client connects.
type ACMEProvider struct {
	magic    *certmagic.Config
	issuer   *certmagic.ACMEIssuer // kept for its storage IssuerKey when mirroring certs
	fileCert *tls.Certificate      // config-file fallback served until ACME obtains a name; nil if none
	logger   *logging.Logger
}

// NewACME builds an ACME-managed certificate source. cfg supplies the
// configuration-file fallback certificate (when cfg.TLSEnabled()): until CertMagic
// has obtained a name, or whenever the CA is unreachable or rate-limited, the
// front door still serves that certificate rather than failing every handshake, the
// same invariant the manual provider holds. storageDir holds CertMagic's account,
// certificate and lock state (its built-in FileStorage, which provides the correct
// cross-process locking). The CA directory, account email and ToS agreement come
// from settings; an empty CA URL uses CertMagic's default (Let's Encrypt
// production). caRootFile, when set, is a PEM bundle of additional roots trusted for
// the ACME endpoint itself, needed only against a private/test CA (pebble) whose
// API serves a self-signed certificate; production CAs use publicly trusted TLS and
// leave it empty. An unreadable caRootFile is logged and ignored rather than fatal,
// so a misconfigured roots path degrades ACME to the system trust store instead of
// crash-looping the front door. logger may be nil.
func NewACME(cfg *config.Config, storageDir string, settings directory.TLSSettings, caRootFile string, logger *logging.Logger) (*ACMEProvider, error) {
	return NewACMEWithStorage(cfg, &certmagic.FileStorage{Path: storageDir}, settings, caRootFile, logger)
}

// NewACMEWithStorage builds an ACME-managed certificate source backed by a
// caller-supplied certmagic.Storage (for example MariaDB SQLStorage in multi-node
// clusters).
func NewACMEWithStorage(cfg *config.Config, storage certmagic.Storage, settings directory.TLSSettings, caRootFile string, logger *logging.Logger) (*ACMEProvider, error) {
	if storage == nil {
		return nil, errors.New("tlscert: storage is required for ACME")
	}
	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})
	magic = certmagic.New(cache, certmagic.Config{
		Storage: storage,
	})

	acme := certmagic.ACMEIssuer{
		CA:                   settings.ACMECAURL,
		Email:                settings.ACMEEmail,
		Agreed:               settings.ACMEAgreed,
		DisableHTTPChallenge: true, // the gateway terminates TLS, so TLS-ALPN-01 is the fit
	}
	if caRootFile != "" {
		pool, err := loadACMERoots(caRootFile)
		if err != nil {
			// A bad roots path must not crash-loop the front door; fall back to the
			// system trust store. ACME then fails against a private CA, but the
			// config-file fallback keeps the gateway serving.
			if logger != nil {
				logger.Warn(logging.TLS, "acme.caroots", logging.Fields{"detail": "ACME CA roots unreadable; using the system trust store", "error": err.Error()})
			}
		} else {
			acme.TrustedRoots = pool
		}
	}
	issuer := certmagic.NewACMEIssuer(magic, acme)
	magic.Issuers = []certmagic.Issuer{issuer}

	p := &ACMEProvider{magic: magic, issuer: issuer, logger: logger}
	if cfg != nil && cfg.TLSEnabled() {
		tc, err := cfg.TLSConfig()
		if err != nil {
			return nil, err
		}
		if len(tc.Certificates) > 0 {
			p.fileCert = &tc.Certificates[0]
		}
	}
	return p, nil
}

// TLSEnabled always reports true: an ACME provider is constructed only when the
// operator has chosen acme mode, and its job is to terminate TLS.
func (p *ACMEProvider) TLSEnabled() bool { return true }

// TLSConfig returns a tls.Config whose GetCertificate resolves per handshake from
// CertMagic's managed set and also answers the TLS-ALPN-01 challenge, with HTTP/2
// advertised first for the gateway's HTTP traffic. A handshake for a name CertMagic
// has not obtained falls back to the config-file certificate (see getCertificate).
func (p *ACMEProvider) TLSConfig() (*tls.Config, error) {
	tc := p.magic.TLSConfig()
	tc.GetCertificate = p.getCertificate
	tc.NextProtos = append([]string{"h2", "http/1.1"}, tc.NextProtos...)
	return tc, nil
}

// getCertificate resolves a handshake through CertMagic, which both serves managed
// certificates and answers the TLS-ALPN-01 challenge, and, only when CertMagic has
// nothing for the name (not yet obtained, CA unreachable, or rate-limited), falls
// back to the config-file certificate so the front door stays up while ACME catches
// up. The challenge path inside CertMagic always succeeds for a validation handshake,
// so the fallback never shadows it.
func (p *ACMEProvider) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := p.magic.GetCertificate(hello)
	if err == nil {
		return cert, nil
	}
	if p.fileCert != nil {
		return p.fileCert, nil
	}
	return nil, err
}

// Manage obtains certificates for names that are missing and renews any that are
// near expiry, blocking until done. The gateway calls it at startup and whenever the
// tenant allowlist grows, so coverage tracks the domain set.
func (p *ACMEProvider) Manage(ctx context.Context, names []string) error {
	return p.magic.ManageSync(ctx, names)
}

// LoadObtainedCert reads the obtained certificate chain and private key for domain
// straight from CertMagic's storage as PEM, with the leaf's expiry in Unix millis.
// ok is false when the certificate has not been obtained yet, so the caller skips it
// without treating it as an error. Returning the stored PEM verbatim is deliberate:
// re-encoding a parsed private key would be brittle across key types, and the gateway
// only needs to copy the bytes to the store the mail daemons read.
func (p *ACMEProvider) LoadObtainedCert(ctx context.Context, domain string) (certPEM, keyPEM []byte, notAfter int64, ok bool, err error) {
	issuerKey := p.issuer.IssuerKey()
	certPEM, err = p.magic.Storage.Load(ctx, certmagic.StorageKeys.SiteCert(issuerKey, domain))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, 0, false, nil
	}
	if err != nil {
		return nil, nil, 0, false, err
	}
	keyPEM, err = p.magic.Storage.Load(ctx, certmagic.StorageKeys.SitePrivateKey(issuerKey, domain))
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
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tlscert: read ACME CA roots: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("tlscert: no certificates parsed from %s", path)
	}
	return pool, nil
}
