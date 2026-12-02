package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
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
		note:    "set TLS certificate mode: manual or acme (--email, --ca-url, --agree-tos)",
		minArgs: 2, maxArgs: 0,
		run: runSetTLSMode,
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
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--email="):
			s.ACMEEmail = strings.TrimSpace(strings.TrimPrefix(a, "--email="))
		case strings.HasPrefix(a, "--ca-url="):
			s.ACMECAURL = strings.TrimSpace(strings.TrimPrefix(a, "--ca-url="))
		case a == "--agree-tos":
			s.ACMEAgreed = true
		default:
			return fmt.Errorf("unknown option %q", a)
		}
	}
	return nil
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
		settings = directory.TLSSettings{Mode: "manual"}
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
	outf("TLS mode set to %s\n", mode)
}
