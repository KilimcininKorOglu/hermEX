package main

import (
	"context"
	"path/filepath"
	"slices"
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
// and renewing ACME certificates for the tenant allowlist via TLS-ALPN-01, DNS-01,
// or auto hybrid mode, polling live DB configuration changes without restarting.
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
		acme, err := tlscert.NewACMEWithOptions(cfg, sqlStore, settings, tlscert.ACMEOptions{
			DNSResolver: dir,
			CARootFile:  cfg.ACMECARoot,
			Logger:      logger,
		})
		if err != nil {
			return nil, nil, err
		}
		acme.SetPQCEnabled(settings.PQCEnabled)
		maintain := func() { acmeMaintain(acme, dir, cfg.Hostname, cfg.AdminHostname, logger) }
		return acme, maintain, nil
	}

	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		return nil, nil, err
	}
	return provider, provider.RunMaintenance, nil
}

type acmePollSnapshot struct {
	challenge string
	wildcard  bool
	pqc       bool
	email     string
	caURL     string
	agreed    bool
	reqAt     int64
	dnsVer    int64
	dnsCnt    int64
	namesKey  string
}

func (s acmePollSnapshot) equalConfig(other acmePollSnapshot) bool {
	return s.challenge == other.challenge &&
		s.wildcard == other.wildcard &&
		s.pqc == other.pqc &&
		s.email == other.email &&
		s.caURL == other.caURL &&
		s.agreed == other.agreed &&
		s.reqAt == other.reqAt &&
		s.dnsVer == other.dnsVer &&
		s.dnsCnt == other.dnsCnt &&
		s.namesKey == other.namesKey
}

// acmeMaintain keeps ACME certificates current, reloads DB settings/providers every 15s,
// honors immediate manual reconcile triggers, and runs periodic renewal every 15 minutes.
func acmeMaintain(acme *tlscert.ACMEProvider, dir *directory.SQLDirectory, hostname, adminHost string, logger *logging.Logger) {
	state := &acmeMaintainState{
		acme:      acme,
		dir:       dir,
		hostname:  hostname,
		adminHost: adminHost,
		logger:    logger,
	}
	state.step(true)
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for range tick.C {
		state.step(false)
	}
}

type acmeMaintainState struct {
	acme        *tlscert.ACMEProvider
	dir         *directory.SQLDirectory
	hostname    string
	adminHost   string
	logger      *logging.Logger
	lastSnap    acmePollSnapshot
	lastFullRun time.Time
}

func (s *acmeMaintainState) step(force bool) {
	settings, snap, names, ok := s.loadPollState()
	if !ok {
		return
	}
	due := force || time.Since(s.lastFullRun) >= 15*time.Minute || !snap.equalConfig(s.lastSnap)
	if !due {
		return
	}
	s.lastSnap = snap
	s.lastFullRun = time.Now()
	s.acme.SetPQCEnabled(settings.PQCEnabled)
	if settings.Mode != "acme" {
		return
	}
	s.acme.UpdateSettings(settings)
	errMsg := s.manageAndRecord(names)
	if errMsg != "" && s.logger != nil {
		s.logger.Warn(logging.TLS, "acme.manage", logging.Fields{"detail": "obtaining certificates failed; will retry on the next poll", "error": errMsg})
	}
	mirrorACMECerts(s.acme, s.dir, names, s.logger)
}

func (s *acmeMaintainState) loadPollState() (directory.TLSSettings, acmePollSnapshot, []string, bool) {
	settings, _, err := s.dir.GetTLSSettings()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn(logging.TLS, "acme.settings.read", logging.Fields{"error": err.Error()})
		}
		return directory.TLSSettings{}, acmePollSnapshot{}, nil, false
	}
	dnsVer, dnsCnt, vErr := s.dir.ACMEDNSConfigVersion()
	if vErr != nil && s.logger != nil {
		s.logger.Warn(logging.TLS, "acme.dns_version", logging.Fields{"error": vErr.Error()})
	}
	names, nErr := acmeNamesWithOptions(s.dir, settings, s.dir, s.hostname, s.adminHost, s.logger)
	if nErr != nil {
		if s.logger != nil {
			s.logger.Warn(logging.TLS, "acme.allowlist", logging.Fields{"detail": "could not read the domain allowlist", "error": nErr.Error()})
		}
		return directory.TLSSettings{}, acmePollSnapshot{}, nil, false
	}
	snap := acmePollSnapshot{
		challenge: settings.ACMEChallenge,
		wildcard:  settings.ACMEWildcard,
		pqc:       settings.PQCEnabled,
		email:     settings.ACMEEmail,
		caURL:     settings.ACMECAURL,
		agreed:    settings.ACMEAgreed,
		reqAt:     settings.ACMEReconcileRequestedAt,
		dnsVer:    dnsVer,
		dnsCnt:    dnsCnt,
		namesKey:  strings.Join(names, ","),
	}
	return settings, snap, names, true
}

func (s *acmeMaintainState) manageAndRecord(names []string) string {
	errMsg := ""
	if manageErr := s.acme.Manage(context.Background(), names); manageErr != nil {
		errMsg = manageErr.Error()
	}
	if rErr := s.dir.RecordACMEReconcileResult(time.Now().UnixMilli(), errMsg); rErr != nil && s.logger != nil {
		s.logger.Warn(logging.TLS, "acme.reconcile.record", logging.Fields{"error": rErr.Error()})
	}
	return errMsg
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

type acmeDNSResolver interface {
	ResolveACMEDNSProviderForName(name string) (directory.ACMEDNSProvider, bool, error)
}

// acmeNames is the host-name allowlist the gateway obtains certificates for, read
// from the directory using TLS-ALPN-01 defaults.
func acmeNames(dir mtastsDirectory, hostname, adminHost string, logger *logging.Logger) ([]string, error) {
	return acmeNamesWithOptions(dir, directory.TLSSettings{ACMEChallenge: directory.ACMEChallengeTLSALPN01}, nil, hostname, adminHost, logger)
}

func acmeNamesWithOptions(dir mtastsDirectory, settings directory.TLSSettings, dnsRes acmeDNSResolver, hostname, adminHost string, logger *logging.Logger) ([]string, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return nil, err
	}
	sts, _, err := dir.GetMTASTSSettings()
	if err != nil && logger != nil {
		logger.Warn(logging.TLS, "settings.read", logging.Fields{"detail": "MTA-STS settings unreadable; mta-sts hosts left out of the ACME names", "error": err.Error()})
	}
	set := map[string]bool{}
	var wildDomains []string
	var exactDomains, wkdExtra []string
	activeTargetIDs := map[int64]bool{}
	for _, d := range domains {
		if d.Status != 0 {
			continue
		}
		activeTargetIDs[d.ID] = true
		if domainWantsWildcard(d, settings, dnsRes) {
			wild := "*." + strings.ToLower(d.Name)
			set[wild] = true
			wildDomains = append(wildDomains, strings.ToLower(d.Name))
			continue
		}
		exactDomains = append(exactDomains, d.Name)
		if d.WKDEnabled {
			wkdExtra = append(wkdExtra, "openpgpkey."+strings.ToLower(d.Name))
		}
	}
	exactDomains, wkdExtra = appendAliasACMEDomains(dir, activeTargetIDs, sts.Enabled, exactDomains, wkdExtra, logger)
	for _, n := range expandACMENames(exactDomains, "", sts.Enabled, wkdExtra...) {
		set[n] = true
	}
	addServerHostUnlessCovered(set, hostname, wildDomains)
	addServerHostUnlessCovered(set, adminHost, wildDomains)
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func appendAliasACMEDomains(dir mtastsDirectory, activeTargets map[int64]bool, globalSTS bool, exactDomains, wkdExtra []string, logger *logging.Logger) ([]string, []string) {
	type domainAliasLister interface {
		ListDomainAliases() ([]directory.DomainAlias, error)
	}
	al, ok := dir.(domainAliasLister)
	if !ok {
		return exactDomains, wkdExtra
	}
	aliases, err := al.ListDomainAliases()
	if err != nil {
		if logger != nil {
			logger.Warn(logging.TLS, "domain_aliases.read", logging.Fields{"detail": "domain aliases unreadable; alias hosts left out of ACME names", "error": err.Error()})
		}
		return exactDomains, wkdExtra
	}
	for i := range aliases {
		a := aliases[i]
		if a.Status != 0 || !activeTargets[a.TargetDomainID] {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(a.AliasDomain))
		exactDomains = append(exactDomains, name)
		if a.WKDEnabled {
			wkdExtra = append(wkdExtra, "openpgpkey."+name)
		}
		if globalSTS && a.MTASTSEnabled {
			wkdExtra = append(wkdExtra, "mta-sts."+name)
		}
	}
	return exactDomains, wkdExtra
}

func domainWantsWildcard(d directory.DomainInfo, settings directory.TLSSettings, dnsRes acmeDNSResolver) bool {
	want := settings.ACMEWildcard
	if d.ACMEWildcard != nil {
		want = *d.ACMEWildcard
	}
	if !want {
		return false
	}
	ch := strings.ToLower(strings.TrimSpace(settings.ACMEChallenge))
	if ch == directory.ACMEChallengeDNS01 {
		return true
	}
	if ch != directory.ACMEChallengeAuto {
		return false
	}
	if d.ACMEDNSProviderID != nil && *d.ACMEDNSProviderID > 0 {
		return true
	}
	if dnsRes == nil {
		return false
	}
	_, ok, err := dnsRes.ResolveACMEDNSProviderForName(d.Name)
	return err == nil && ok
}

func addServerHostUnlessCovered(set map[string]bool, rawHost string, wildDomains []string) {
	h := normalizeHost(rawHost)
	if h == "" {
		return
	}
	if _, parent, ok := strings.Cut(h, "."); ok && slices.Contains(wildDomains, parent) {
		return
	}
	set[h] = true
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
