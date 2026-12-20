package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var tlsCertCommands = []command{
	{
		name:    "list-tls-certs",
		note:    "list uploaded TLS certificates and expiry dates",
		minArgs: 0, maxArgs: 0,
		run: runListTLSCerts,
	},
	{
		name:    "upload-tls-cert",
		args:    "<name> <cert-path> <key-path>",
		note:    "upload a PEM certificate and private key pair for SNI name (or 'default')",
		minArgs: 4, maxArgs: 4,
		run: runUploadTLSCert,
	},
	{
		name:    "delete-tls-cert",
		args:    "<name>",
		note:    "delete an uploaded TLS certificate by SNI name (or 'default')",
		minArgs: 2, maxArgs: 2,
		run: runDeleteTLSCert,
	},
	{
		name:    "set-tls-mode",
		args:    "<mode> [options]...",
		note:    "set TLS mode (manual or acme), challenge (--challenge), wildcard (--wildcard), S/MIME cipher, and PQC (--pqc=bool)",
		minArgs: 2, maxArgs: 0,
		run: runSetTLSMode,
	},
	{
		name:    "show-tls-settings",
		note:    "show TLS mode, ACME challenge/wildcard settings, and last reconcile status",
		minArgs: 0, maxArgs: 0,
		run: runShowTLSSettings,
	},
	{
		name:    "reconcile-tls-acme",
		note:    "trigger an immediate ACME certificate reconcile cycle on the gateway",
		minArgs: 0, maxArgs: 0,
		run: runReconcileTLSACME,
	},
	{
		name:    "list-bimi-roots",
		note:    "list operator-configured BIMI VMC root CAs",
		minArgs: 0, maxArgs: 0,
		run: runListBIMIRoots,
	},
	{
		name:    "add-bimi-root",
		args:    "<label> <cert-path>",
		note:    "add a trusted PEM CA certificate for BIMI VMC verification",
		minArgs: 3, maxArgs: 3,
		run: runAddBIMIRoot,
	},
	{
		name:    "delete-bimi-root",
		args:    "<id>",
		note:    "remove a BIMI VMC root CA by numeric ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteBIMIRoot,
	},
}

func init() {
	commands = append(commands, tlsCertCommands...)
}

func parseCertificateLeaf(certBytes, keyBytes []byte) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		return nil, fmt.Errorf("certificate and key are not a valid pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("leaf certificate parse error: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	return leaf, nil
}

func runListTLSCerts(c *cmdContext) {
	certs, err := c.dir.ListTLSCerts()
	if err != nil {
		log.Fatalf("hermex-admin: list-tls-certs: %v", err)
	}
	if len(certs) == 0 {
		outln("no TLS certificates stored in directory")
		return
	}
	outf("%-30s %-25s %s\n", "NAME", "EXPIRES (UTC)", "STATUS")
	for idx := range certs {
		entry := certs[idx]
		name := entry.Name
		if name == "" {
			name = "(default)"
		}
		exp := time.UnixMilli(entry.NotAfter).UTC()
		status := "valid"
		if time.Now().After(exp) {
			status = "expired"
		}
		outf("%-30s %-25s %s\n", name, exp.Format("2006-01-02 15:04:05"), status)
	}
}

func certCoversHost(dnsNames []string, host string) bool {
	_, parent, hasParent := strings.Cut(host, ".")
	for _, dn := range dnsNames {
		dn = strings.ToLower(dn)
		if dn == host || (hasParent && !strings.HasPrefix(host, "*.") && dn == "*."+parent) {
			return true
		}
	}
	return false
}

func runUploadTLSCert(c *cmdContext) {
	name := strings.ToLower(strings.TrimSpace(c.args[1]))
	if name == "default" {
		name = ""
	}
	certBytes, err := os.ReadFile(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: upload-tls-cert: read cert: %v", err)
	}
	keyBytes, err := os.ReadFile(c.args[3])
	if err != nil {
		log.Fatalf("hermex-admin: upload-tls-cert: read key: %v", err)
	}
	leaf, err := parseCertificateLeaf(certBytes, keyBytes)
	if err != nil {
		log.Fatalf("hermex-admin: upload-tls-cert: %v", err)
	}
	if name != "" && !certCoversHost(leaf.DNSNames, name) {
		log.Fatalf("hermex-admin: upload-tls-cert: certificate does not cover %q (DNS names: %s)", name, strings.Join(leaf.DNSNames, ", "))
	}
	notAfter := leaf.NotAfter.UnixMilli()
	if err := c.dir.SetTLSCert(name, string(certBytes), string(keyBytes), notAfter); err != nil {
		log.Fatalf("hermex-admin: upload-tls-cert: set: %v", err)
	}
	displayName := name
	if displayName == "" {
		displayName = "(default)"
	}
	outf("TLS certificate for %s stored (expires %s)\n", displayName, leaf.NotAfter.UTC().Format("2006-01-02"))
}

func runDeleteTLSCert(c *cmdContext) {
	name := strings.ToLower(strings.TrimSpace(c.args[1]))
	if name == "default" {
		name = ""
	}
	if err := c.dir.DeleteTLSCert(name); err != nil {
		log.Fatalf("hermex-admin: delete-tls-cert: %v", err)
	}
	displayName := name
	if displayName == "" {
		displayName = "(default)"
	}
	outf("TLS certificate for %s removed\n", displayName)
}

func parseTLSModeFlags(args []string, s *directory.TLSSettings) error {
	for idx := range args {
		if err := applyTLSModeFlag(args[idx], s); err != nil {
			return err
		}
	}
	return nil
}

func applyTLSModeFlag(a string, s *directory.TLSSettings) error {
	if handled, err := applyTLSModeBoolFlag(a, s); handled || err != nil {
		return err
	}
	return applyTLSModeValueFlag(a, s)
}

func applyTLSModeBoolFlag(a string, s *directory.TLSSettings) (bool, error) {
	switch {
	case a == "--agree-tos":
		s.ACMEAgreed = true
		return true, nil
	case a == "--wildcard":
		s.ACMEWildcard = true
		return true, nil
	case strings.HasPrefix(a, "--wildcard="):
		return true, applyWildcardFlagValue(strings.TrimPrefix(a, "--wildcard="), s)
	case strings.HasPrefix(a, "--pqc="):
		b, err := parseOnOffFlag(strings.TrimPrefix(a, "--pqc="))
		if err != nil {
			return true, err
		}
		s.PQCEnabled = *b
		return true, nil
	default:
		return false, nil
	}
}

func applyTLSModeValueFlag(a string, s *directory.TLSSettings) error {
	switch {
	case strings.HasPrefix(a, "--email="):
		s.ACMEEmail = strings.TrimSpace(strings.TrimPrefix(a, "--email="))
	case strings.HasPrefix(a, "--ca-url="):
		s.ACMECAURL = strings.TrimSpace(strings.TrimPrefix(a, "--ca-url="))
	case strings.HasPrefix(a, "--challenge="):
		ch := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--challenge=")))
		if err := directory.ValidACMEChallenge(ch); err != nil {
			return err
		}
		s.ACMEChallenge = ch
	case strings.HasPrefix(a, "--smime-cipher="):
		cipher := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--smime-cipher=")))
		if err := directory.ValidSMIMECipher(cipher); err != nil {
			return err
		}
		s.SMIMECipher = cipher
	default:
		return fmt.Errorf("unknown option %q", a)
	}
	return nil
}

func applyWildcardFlagValue(raw string, s *directory.TLSSettings) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on", "yes":
		s.ACMEWildcard = true
		return nil
	case "false", "0", "off", "no":
		s.ACMEWildcard = false
		return nil
	default:
		return fmt.Errorf("invalid --wildcard value %q", raw)
	}
}

func validateACMESettings(s directory.TLSSettings) {
	if s.ACMEEmail == "" {
		log.Fatal("hermex-admin: set-tls-mode acme requires --email=<email>")
	}
	if !s.ACMEAgreed {
		log.Fatal("hermex-admin: set-tls-mode acme requires --agree-tos")
	}
	if s.ACMECAURL == "" {
		log.Fatal("hermex-admin: set-tls-mode acme requires --ca-url=<url>")
	}
}

func runSetTLSMode(c *cmdContext) {
	mode := strings.ToLower(strings.TrimSpace(c.args[1]))
	if mode != "acme" && mode != "manual" {
		log.Fatalf("hermex-admin: set-tls-mode: unknown mode %q (must be 'manual' or 'acme')", c.args[1])
	}
	settings, found, err := c.dir.GetTLSSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-tls-mode: get: %v", err)
	}
	if !found {
		settings = directory.TLSSettings{Mode: "manual", PQCEnabled: true}
	}
	settings.Mode = mode
	if len(c.args) > 2 {
		if err := parseTLSModeFlags(c.args[2:], &settings); err != nil {
			log.Fatalf("hermex-admin: set-tls-mode: %v", err)
		}
	}
	if mode == "acme" {
		validateACMESettings(settings)
	}
	if err := c.dir.SetTLSSettings(settings); err != nil {
		log.Fatalf("hermex-admin: set-tls-mode: set: %v", err)
	}
	outf("TLS mode set to %s (challenge=%s wildcard=%t smime_cipher=%s pqc=%t)\n", mode, settings.ACMEChallenge, settings.ACMEWildcard, settings.SMIMECipher, settings.PQCEnabled)
}

func runShowTLSSettings(c *cmdContext) {
	st, _, err := c.dir.GetTLSSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-tls-settings: %v", err)
	}
	writeACMECLIJSON("show-tls-settings", st)
}

func runReconcileTLSACME(c *cmdContext) {
	ts, err := c.dir.TriggerACMEReconcile()
	if err != nil {
		log.Fatalf("hermex-admin: reconcile-tls-acme: %v", err)
	}
	writeACMECLIJSON("reconcile-tls-acme", map[string]any{"requested_at": ts})
}

func runListBIMIRoots(c *cmdContext) {
	roots, err := c.dir.ListBIMIRootCAs()
	if err != nil {
		log.Fatalf("hermex-admin: list-bimi-roots: %v", err)
	}
	if len(roots) == 0 {
		outln("no custom BIMI root CAs configured")
		return
	}
	for idx := range roots {
		r := roots[idx]
		outf("%d\t%s\t%s\n", r.ID, r.Label, r.FingerprintSHA256)
	}
}

func runAddBIMIRoot(c *cmdContext) {
	label := strings.TrimSpace(c.args[1])
	rawPEM, err := os.ReadFile(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: add-bimi-root: read cert: %v", err)
	}
	added, err := c.dir.AddBIMIRootCA(label, string(rawPEM))
	if err != nil {
		log.Fatalf("hermex-admin: add-bimi-root: %v", err)
	}
	outf("BIMI root CA %d (%s) added: sha256=%s\n", added.ID, added.Label, added.FingerprintSHA256)
}

func runDeleteBIMIRoot(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-bimi-root: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteBIMIRootCA(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-bimi-root: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-bimi-root: root CA %d not found", id)
	}
	outf("BIMI root CA %d deleted\n", id)
}
