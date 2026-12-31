package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/directory"
	pgplib "hermex/internal/openpgp"
	"hermex/internal/securitytxt"
)

var securityTxtCommands = []command{
	{
		name:    "show-security-txt",
		args:    "[--domain=<name|id>]",
		note:    "print global or per-domain RFC 9116 security.txt policy",
		minArgs: 1, maxArgs: 2,
		run: runShowSecurityTxt,
	},
	{
		name: "list-security-txt-overrides",
		note: "list all per-domain RFC 9116 security.txt overrides",
		run:  runListSecurityTxtOverrides,
	},
	{
		name:    "set-security-txt",
		args:    "[--domain=<name|id>] [options]...",
		note:    "configure global or per-domain RFC 9116 security.txt policy",
		minArgs: 1, maxArgs: 0,
		run: runSetSecurityTxt,
	},
	{
		name:    "delete-security-txt-override",
		args:    "<domain|id>",
		note:    "delete a per-domain RFC 9116 security.txt override",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSecurityTxtOverride,
	},
	{
		name:    "generate-security-txt-key",
		args:    "[--domain=<name|id>] [--algorithm=curve25519|rsa4096] [--expiry-days=N]",
		note:    "generate and encrypt an OpenPGP signing key for security.txt",
		minArgs: 1, maxArgs: 4,
		run: runGenerateSecurityTxtKey,
	},
	{
		name:    "import-security-txt-key",
		args:    "[--domain=<name|id>] --key-file=<path> --passphrase=<pass> [--pub-file=<path>]",
		note:    "import a passphrase-protected OpenPGP signing key for security.txt",
		minArgs: 3, maxArgs: 5,
		run: runImportSecurityTxtKey,
	},
	{
		name:    "delete-security-txt-key",
		args:    "[--domain=<name|id>]",
		note:    "delete the stored OpenPGP signing key for global or per-domain security.txt",
		minArgs: 1, maxArgs: 2,
		run: runDeleteSecurityTxtKey,
	},
	{
		name:    "preview-security-txt",
		args:    "[--domain=<name|id>] [--host=<fqdn>]",
		note:    "print the rendered (and clearsigned when managed) RFC 9116 security.txt body",
		minArgs: 1, maxArgs: 3,
		run: runPreviewSecurityTxt,
	},
}

func init() {
	commands = append(commands, securityTxtCommands...)
}

func resolveCLISecTxtDomain(dir *directory.SQLDirectory, raw string) (int64, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" || strings.EqualFold(s, "global") {
		return 0, "", nil
	}
	if id, err := strconv.ParseInt(s, 10, 64); err == nil && id > 0 {
		return lookupSecTxtDomainByID(dir, id)
	}
	return lookupSecTxtDomainByName(dir, s)
}

func lookupSecTxtDomainByID(dir *directory.SQLDirectory, id int64) (int64, string, error) {
	dd, ok, err := dir.GetDomain(id)
	if err != nil || !ok {
		return 0, "", fmt.Errorf("domain id %d not found", id)
	}
	return id, dd.Name, nil
}

func lookupSecTxtDomainByName(dir *directory.SQLDirectory, name string) (int64, string, error) {
	domains, err := dir.ListDomains()
	if err != nil {
		return 0, "", err
	}
	for _, d := range domains {
		if strings.EqualFold(d.Name, name) {
			return d.ID, d.Name, nil
		}
	}
	return 0, "", fmt.Errorf("domain %q not found", name)
}

func runShowSecurityTxt(c *cmdContext) {
	fs := newCLIFlagSet("show-security-txt")
	domRaw := fs.String("domain", "", "domain name or id (default global)")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: show-security-txt: %v", err)
	}
	domID, _, err := resolveCLISecTxtDomain(c.dir, *domRaw)
	if err != nil {
		log.Fatalf("hermex-admin: show-security-txt: %v", err)
	}
	pol, found, err := c.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: show-security-txt: %v", err)
	}
	printCLIJSON(map[string]any{"policy": pol, "configured": found})
}

func runListSecurityTxtOverrides(c *cmdContext) {
	rows, err := c.dir.ListSecurityTxtOverrides()
	if err != nil {
		log.Fatalf("hermex-admin: list-security-txt-overrides: %v", err)
	}
	if rows == nil {
		rows = []directory.SecurityTxtPolicy{}
	}
	printCLIJSON(map[string]any{"overrides": rows})
}

type secTxtCLISetFlags struct {
	domain        *string
	enabled       *string
	signMode      *string
	contacts      *string
	expires       *string
	autoCanonical *string
	canonical     *string
	publishEncURL *string
	encryption    *string
	policy        *string
	acks          *string
	hiring        *string
	languages     *string
	comments      *string
	ext           *string
	presignedFile *string
	pubFile       *string
}

func bindSecTxtCLISetFlags(fs interface {
	String(string, string, string) *string
}) secTxtCLISetFlags {
	return secTxtCLISetFlags{
		domain:        fs.String("domain", "", "domain name or id"),
		enabled:       fs.String("enabled", "", "on|off"),
		signMode:      fs.String("sign-mode", "", "unsigned|managed|presigned"),
		contacts:      fs.String("contacts", "", "comma-separated Contact URIs"),
		expires:       fs.String("expires", "", "RFC 3339 UTC expiry timestamp"),
		autoCanonical: fs.String("auto-canonical", "", "on|off"),
		canonical:     fs.String("canonical", "", "comma-separated extra Canonical URIs"),
		publishEncURL: fs.String("publish-encryption-url", "", "on|off"),
		encryption:    fs.String("encryption", "", "comma-separated Encryption URIs"),
		policy:        fs.String("policy", "", "comma-separated Policy URIs"),
		acks:          fs.String("acknowledgments", "", "comma-separated Acknowledgments URIs"),
		hiring:        fs.String("hiring", "", "comma-separated Hiring URIs"),
		languages:     fs.String("languages", "", "Preferred-Languages tags"),
		comments:      fs.String("comments", "", "semicolon-separated comments"),
		ext:           fs.String("ext", "", "semicolon-separated Name:value extension fields"),
		presignedFile: fs.String("presigned-file", "", "path to OpenPGP clearsigned security.txt file"),
		pubFile:       fs.String("pub-file", "", "optional path to ASCII-armored public key"),
	}
}

func runSetSecurityTxt(c *cmdContext) {
	fs := newCLIFlagSet("set-security-txt")
	f := bindSecTxtCLISetFlags(fs)
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	domID, _, err := resolveCLISecTxtDomain(c.dir, *f.domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	base, _, err := c.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	updated, err := applySecTxtCLIFlags(base, f)
	if err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	if err := c.dir.SetSecurityTxtPolicy(updated); err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	saved, _, err := c.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: set-security-txt: %v", err)
	}
	printCLIJSON(map[string]any{"policy": saved})
}

func applySecTxtCLIFlags(pol directory.SecurityTxtPolicy, f secTxtCLISetFlags) (directory.SecurityTxtPolicy, error) {
	if err := applyCLIBoolPairs([]cliBoolFlag{
		{dst: &pol.Enabled, raw: *f.enabled},
		{dst: &pol.AutoCanonical, raw: *f.autoCanonical},
		{dst: &pol.PublishEncryptionURL, raw: *f.publishEncURL},
	}); err != nil {
		return pol, err
	}
	applySecTxtStringFlags(&pol, f)
	if rawExp := strings.TrimSpace(*f.expires); rawExp != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSuffix(rawExp, "z")+ternaryZ(strings.HasSuffix(rawExp, "z")))
		if err != nil {
			return pol, errors.New("--expires must be RFC 3339 UTC")
		}
		pol.ExpiresAt = t.UTC().UnixMilli()
	}
	return applySecTxtFileFlags(pol, f)
}

func ternaryZ(hasLowerZ bool) string {
	if hasLowerZ {
		return "Z"
	}
	return ""
}

func applySecTxtStringFlags(pol *directory.SecurityTxtPolicy, f secTxtCLISetFlags) {
	if s := strings.TrimSpace(*f.signMode); s != "" {
		pol.SignMode = s
	}
	assignCSV(&pol.Contacts, *f.contacts)
	assignCSV(&pol.CanonicalURLs, *f.canonical)
	assignCSV(&pol.EncryptionURLs, *f.encryption)
	assignCSV(&pol.PolicyURLs, *f.policy)
	assignCSV(&pol.AcknowledgmentsURLs, *f.acks)
	assignCSV(&pol.HiringURLs, *f.hiring)
	if strings.TrimSpace(*f.languages) != "" {
		pol.PreferredLanguages = strings.TrimSpace(*f.languages)
	}
	if strings.TrimSpace(*f.comments) != "" {
		pol.Comments = splitSepTrim(*f.comments, ";")
	}
	if strings.TrimSpace(*f.ext) != "" {
		pol.ExtFields = parseCLIExtFields(*f.ext)
	}
}

func applySecTxtFileFlags(pol directory.SecurityTxtPolicy, f secTxtCLISetFlags) (directory.SecurityTxtPolicy, error) {
	if p := strings.TrimSpace(*f.presignedFile); p != "" {
		data, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return pol, err
		}
		pol.PresignedBody = string(data)
	}
	if p := strings.TrimSpace(*f.pubFile); p != "" {
		data, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return pol, err
		}
		pol.PGPPublicKey = string(data)
	}
	return pol, nil
}

func assignCSV(dst *[]string, raw string) {
	if strings.TrimSpace(raw) != "" {
		*dst = splitCSVTrim(raw)
	}
}

func splitSepTrim(raw, sep string) []string {
	out := []string{}
	for part := range strings.SplitSeq(raw, sep) {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func parseCLIExtFields(raw string) []securitytxt.ExtField {
	out := []securitytxt.ExtField{}
	for _, part := range splitSepTrim(raw, ";") {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			out = append(out, securitytxt.ExtField{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
		} else {
			out = append(out, securitytxt.ExtField{Name: part})
		}
	}
	return out
}

func runDeleteSecurityTxtOverride(c *cmdContext) {
	domID, _, err := resolveCLISecTxtDomain(c.dir, c.args[1])
	if err != nil || domID <= 0 {
		log.Fatalf("hermex-admin: delete-security-txt-override: domain must be a valid hosted domain (%v)", err)
	}
	deleted, err := c.dir.DeleteSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-security-txt-override: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-security-txt-override: override not found for domain %d", domID)
	}
	printCLIJSON(map[string]any{"deleted": true, "domain_id": domID})
}

func runGenerateSecurityTxtKey(c *cmdContext) {
	fs := newCLIFlagSet("generate-security-txt-key")
	domRaw := fs.String("domain", "", "domain name or id")
	algo := fs.String("algorithm", pgplib.AlgoCurve25519, "curve25519|rsa4096")
	expDays := fs.Int("expiry-days", securitytxt.DefaultKeyExpiry, "key lifetime in days")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: generate-security-txt-key: %v", err)
	}
	domID, domName, err := resolveCLISecTxtDomain(c.dir, *domRaw)
	if err != nil {
		log.Fatalf("hermex-admin: generate-security-txt-key: %v", err)
	}
	host := defaultSecTxtHost(domName, c.cfg.Hostname)
	pass, err := randomHexPassphrase(32)
	if err != nil {
		log.Fatalf("hermex-admin: generate-security-txt-key: %v", err)
	}
	pub, priv, _, info, err := pgplib.GenerateKey("Security Team", "security@"+host, *algo, pass, *expDays)
	if err != nil {
		log.Fatalf("hermex-admin: generate-security-txt-key: %v", err)
	}
	saveAndPrintCLISecTxtKey(c, "generate-security-txt-key", domID, pub, priv, pass, info)
}

func defaultSecTxtHost(domName, fallback string) string {
	if domName != "" {
		return domName
	}
	if fallback != "" {
		return fallback
	}
	return "security.local"
}

func randomHexPassphrase(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if n, err := rand.Read(buf); err != nil || n != len(buf) {
		return "", errors.New("entropy failure")
	}
	return hex.EncodeToString(buf), nil
}

func saveAndPrintCLISecTxtKey(c *cmdContext, cmdName string, domID int64, pub, priv, pass string, info pgplib.KeyInfo) {
	var expMs int64
	if info.ExpiresAt != nil {
		expMs = info.ExpiresAt.UnixMilli()
	}
	if err := c.dir.SetSecurityTxtKey(domID, pub, priv, pass, info.Fingerprint, info.KeyID, info.Algorithm, expMs); err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	saved, _, err := c.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmdName, err)
	}
	printCLIJSON(map[string]any{"policy": saved})
}

func runImportSecurityTxtKey(c *cmdContext) {
	fs := newCLIFlagSet("import-security-txt-key")
	domRaw := fs.String("domain", "", "domain name or id")
	keyFile := fs.String("key-file", "", "path to armored private key")
	pass := fs.String("passphrase", "", "private key passphrase")
	pubFile := fs.String("pub-file", "", "optional path to armored public key")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: import-security-txt-key: %v", err)
	}
	domID, _, err := resolveCLISecTxtDomain(c.dir, *domRaw)
	if err != nil {
		log.Fatalf("hermex-admin: import-security-txt-key: %v", err)
	}
	privBytes, err := os.ReadFile(filepath.Clean(*keyFile))
	if err != nil {
		log.Fatalf("hermex-admin: import-security-txt-key: %v", err)
	}
	ent, info, err := pgplib.ParsePrivateKey(string(privBytes), *pass)
	if err != nil {
		log.Fatalf("hermex-admin: import-security-txt-key: invalid private key or passphrase")
	}
	pubArmor, err := resolveImportedSecTxtPub(ent, info.Fingerprint, *pubFile)
	if err != nil {
		log.Fatalf("hermex-admin: import-security-txt-key: %v", err)
	}
	saveAndPrintCLISecTxtKey(c, "import-security-txt-key", domID, pubArmor, string(privBytes), *pass, info)
}

func resolveImportedSecTxtPub(ent *openpgp.Entity, wantFP, pubFile string) (string, error) {
	p := strings.TrimSpace(pubFile)
	if p == "" {
		return pgplib.ExportPublicArmor(ent)
	}
	rawPub, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	_, pubInfo, pErr := pgplib.ParsePublicKey(string(rawPub))
	if pErr != nil || pubInfo.Fingerprint != wantFP {
		return "", errors.New("public key does not match private key")
	}
	return strings.TrimSpace(string(rawPub)), nil
}

func runDeleteSecurityTxtKey(c *cmdContext) {
	fs := newCLIFlagSet("delete-security-txt-key")
	domRaw := fs.String("domain", "", "domain name or id")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: delete-security-txt-key: %v", err)
	}
	domID, _, err := resolveCLISecTxtDomain(c.dir, *domRaw)
	if err != nil {
		log.Fatalf("hermex-admin: delete-security-txt-key: %v", err)
	}
	if _, err := c.dir.DeleteSecurityTxtKey(domID); err != nil {
		log.Fatalf("hermex-admin: delete-security-txt-key: %v", err)
	}
	printCLIJSON(map[string]any{"deleted": true, "domain_id": domID})
}

func runPreviewSecurityTxt(c *cmdContext) {
	fs := newCLIFlagSet("preview-security-txt")
	domRaw := fs.String("domain", "", "domain name or id")
	hostFlag := fs.String("host", "", "request host for Canonical URI")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: preview-security-txt: %v", err)
	}
	domID, domName, err := resolveCLISecTxtDomain(c.dir, *domRaw)
	if err != nil {
		log.Fatalf("hermex-admin: preview-security-txt: %v", err)
	}
	pol, _, err := c.dir.GetSecurityTxtPolicy(domID)
	if err != nil {
		log.Fatalf("hermex-admin: preview-security-txt: %v", err)
	}
	host := defaultSecTxtHost(strings.TrimSpace(*hostFlag), defaultSecTxtHost(domName, c.cfg.Hostname))
	priv, pass, err := loadSecTxtPreviewSecrets(c.dir, domID, pol)
	if err != nil {
		log.Fatalf("hermex-admin: preview-security-txt: %v", err)
	}
	out, rErr := securitytxt.RenderAndSignWithArmor(pol.ToDocument(), host, priv, pass, time.Now().UTC())
	if rErr != nil {
		log.Fatalf("hermex-admin: preview-security-txt: %v", rErr)
	}
	outln(string(out))
}

func loadSecTxtPreviewSecrets(dir *directory.SQLDirectory, domID int64, pol directory.SecurityTxtPolicy) (string, string, error) {
	if pol.SignMode != securitytxt.SignModeManaged || !pol.HasSigningKey {
		return "", "", nil
	}
	sec, found, err := dir.GetSecurityTxtSigningSecrets(domID)
	if err != nil || !found {
		return "", "", err
	}
	return sec.PrivateKeyArmor, sec.Passphrase, nil
}
