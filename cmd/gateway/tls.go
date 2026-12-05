package main

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
)

// gatewayTLS selects the front door's certificate source from the stored TLS mode.
// In manual mode it is the poll-refreshed Provider (operator-uploaded certs in
// tls_certs plus the config-file fallback); in acme mode it is CertMagic obtaining
// and renewing Let's Encrypt certificates for the tenant allowlist via TLS-ALPN-01.
// It returns the source and a maintenance function to run in the background after
// serving starts, for acme the obtain must happen once the challenge listener is
// up, so it is never run inline here. A directory read failure falls back to manual
// rather than sinking the front door.
func gatewayTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) (serve.TLSSource, func(), error) {
	settings, _, err := dir.GetTLSSettings()
	if err != nil {
		if logger != nil {
			logger.Warn(logging.TLS, "settings.read", logging.Fields{"detail": "TLS settings unreadable; serving in manual mode", "error": err.Error()})
		}
		settings = directory.TLSSettings{Mode: "manual"}
	}

	if settings.Mode == "acme" {
		legacyDir := cfg.ACMEStorage
		if legacyDir == "" {
			legacyDir = filepath.Join(cfg.DataDir, "acme")
		}
		sqlStore := tlscert.NewSQLStorage(dir)
		if _, mErr := tlscert.MigrateLegacyACMEDir(context.Background(), sqlStore, legacyDir, logger); mErr != nil && logger != nil {
			logger.Warn(logging.TLS, "acme.legacy_import.fail", logging.Fields{"err": mErr.Error()})
		}
		acme, err := tlscert.NewACMEWithStorage(cfg, sqlStore, settings, cfg.ACMECARoot, logger)
		if err != nil {
			return nil, nil, err
		}
		maintain := func() { acmeMaintain(acme, dir, cfg.Hostname, cfg.AdminHostname, logger) }
		return acme, maintain, nil
	}

	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		return nil, nil, err
	}
	return provider, provider.RunMaintenance, nil
}

// acmeMaintain keeps the ACME certificates current and distributed. Each cycle it
// obtains certificates for the active tenant allowlist (CertMagic also renews
// managed certificates on its own, so this mainly covers a newly added domain) and
// then mirrors what it has into the tls_certs store. It runs after the gateway is
// serving so the TLS-ALPN-01 challenge reaches the live listener.
func acmeMaintain(acme *tlscert.ACMEProvider, dir *directory.SQLDirectory, hostname, adminHost string, logger *logging.Logger) {
	cycle := func() {
		names, err := acmeNames(dir, hostname, adminHost, logger)
		if err != nil {
			if logger != nil {
				logger.Warn(logging.TLS, "acme.allowlist", logging.Fields{"detail": "could not read the domain allowlist", "error": err.Error()})
			}
			return
		}
		if err := acme.Manage(context.Background(), names); err != nil && logger != nil {
			logger.Warn(logging.TLS, "acme.manage", logging.Fields{"detail": "obtaining certificates failed; will retry on the next poll", "error": err.Error()})
		}
		mirrorACMECerts(acme, dir, names, logger)
	}
	cycle()
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	for range tick.C {
		cycle()
	}
}

// mirrorACMECerts copies each obtained certificate from CertMagic's storage into the
// tls_certs store, so the mail daemons, which terminate TLS on their own ports and
// only read that store, present the same Let's Encrypt certificate as the gateway.
// It is a reconcile, not an event hook: it handles both a fresh obtain and a renewal
// with one path, and writes a name only when its expiry differs from what the store
// already holds, so an unchanged certificate does not churn the daemons' poll.
func mirrorACMECerts(acme *tlscert.ACMEProvider, dir *directory.SQLDirectory, names []string, logger *logging.Logger) {
	existing, err := dir.ListTLSCerts()
	if err != nil {
		warnMirror(logger, "could not read the certificate store", "", err)
		return
	}
	have := make(map[string]int64, len(existing))
	for _, c := range existing {
		have[c.Name] = c.NotAfter
	}
	for _, name := range names {
		mirrorOneCert(acme, dir, name, have[name], logger)
	}
}

// mirrorOneCert copies one obtained certificate into the store, skipping a name whose
// stored expiry already matches.
func mirrorOneCert(acme *tlscert.ACMEProvider, dir *directory.SQLDirectory, name string, storedNotAfter int64, logger *logging.Logger) {
	certPEM, keyPEM, notAfter, ok, err := acme.LoadObtainedCert(context.Background(), name)
	if err != nil {
		warnMirror(logger, "could not read an obtained certificate", name, err)
		return
	}
	if !ok || storedNotAfter == notAfter {
		return
	}
	if err := dir.SetTLSCert(name, string(certPEM), string(keyPEM), notAfter); err != nil {
		warnMirror(logger, "could not store a mirrored certificate", name, err)
		return
	}
	if logger != nil {
		logger.Info(logging.TLS, "acme.mirror", logging.Fields{"detail": "mirrored an ACME certificate to the store", "name": name})
	}
}

// warnMirror records a mirror failure, naming the certificate when the failure is
// about one.
func warnMirror(logger *logging.Logger, detail, name string, err error) {
	if logger == nil {
		return
	}
	fields := logging.Fields{"detail": detail, "error": err.Error()}
	if name != "" {
		fields["name"] = name
	}
	logger.Warn(logging.TLS, "acme.mirror", fields)
}

// acmeNames is the host-name allowlist the gateway obtains certificates for, read
// from the directory. Only active domains are included, a suspended domain
// (domain_status != 0) is not served, and obtaining a certificate for it would waste
// the CA's per-account rate limit. The MTA-STS policy host is added only when the
// operator publishes MTA-STS (see expandACMENames).
func acmeNames(dir mtastsDirectory, hostname, adminHost string, logger *logging.Logger) ([]string, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return nil, err
	}
	// The mta-sts.<domain> host needs a certificate only when MTA-STS is published,
	// otherwise the owner has not pointed it at the gateway, so a TLS-ALPN-01 order
	// for it would fail and waste the CA rate limit. A settings read failure (e.g. the
	// mtasts_settings table not yet migrated on an upgraded DB) must NOT sink the whole
	// allowlist: treat it as publishing-off and obtain the mail/autodiscover/autoconfig
	// certs anyway, mirroring the admin side and the gatewayTLS degrade-to-manual
	// pattern. The zero value is Enabled:false, so the mta-sts hosts are simply omitted
	// until the read succeeds. The failure is recorded, so the missing mta-sts
	// certificates have a cause in the log.
	sts, _, err := dir.GetMTASTSSettings()
	if err != nil && logger != nil {
		logger.Warn(logging.TLS, "settings.read", logging.Fields{"detail": "MTA-STS settings unreadable; mta-sts hosts left out of the ACME names", "error": err.Error()})
	}
	active := make([]string, 0, len(domains))
	var wkdExtra []string
	for _, d := range domains {
		if d.Status == 0 {
			active = append(active, d.Name)
			if d.WKDEnabled {
				wkdExtra = append(wkdExtra, "openpgpkey."+strings.ToLower(d.Name))
			}
		}
	}
	return expandACMENames(active, hostname, sts.Enabled, append(wkdExtra, adminHost)...), nil
}

// expandACMENames builds the certificate name set: the server's own hostname plus,
// for each domain, the mail/autodiscover/autoconfig hosts the owner points at the
// server (the prescribed CNAMEs), the mta-sts host when MTA-STS publishing is on,
// and each extra name, the admin panel's host when one is configured.
// The apex is deliberately excluded, it is the tenant's own website, not the mail
// front door, so it would not resolve here and TLS-ALPN-01 would fail for it. Each
// included name must resolve to the gateway on :443. The result is deduplicated and
// sorted so the obtain order is stable, and lowercased first, since names that
// differ only in case are one DNS name (RFC 4343).
func expandACMENames(domains []string, hostname string, mtastsEnabled bool, extra ...string) []string {
	set := map[string]bool{}
	for _, h := range append([]string{hostname}, extra...) {
		if h = normalizeHost(h); h != "" {
			set[h] = true
		}
	}
	for _, d := range domains {
		d = strings.ToLower(d)
		if d == "" {
			continue
		}
		set["mail."+d] = true
		set["autodiscover."+d] = true
		set["autoconfig."+d] = true
		if mtastsEnabled {
			set["mta-sts."+d] = true
		}
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
