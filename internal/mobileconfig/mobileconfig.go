// Package mobileconfig builds and CMS/PKCS#7-signs Apple Configuration Profiles
// (.mobileconfig) for iOS, iPadOS, and macOS mail, CalDAV, CardDAV, and
// Exchange ActiveSync provisioning.
package mobileconfig

import (
	"bytes"
	"crypto"
	"crypto/sha1" // #nosec G505 -- RFC 4122 version 5 deterministic UUID requires SHA-1
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/smallstep/pkcs7"

	"hermex/internal/directory"
)

const (
	// ModeSuite emits IMAP/SMTP, CalDAV, and CardDAV payloads.
	ModeSuite = "suite"
	// ModeEAS emits a single Exchange ActiveSync payload (iOS/iPadOS/visionOS).
	ModeEAS = "eas"

	ComponentIMAP    = "imap"
	ComponentCalDAV  = "caldav"
	ComponentCardDAV = "carddav"
	ComponentEAS     = "eas"

	AuthAuto     = "auto"
	AuthPassword = "password"
	AuthOAuth2   = "oauth2"

	PlatformIOS   = "ios"
	PlatformMacOS = "macos"

	MIMETypeSigned   = "application/x-apple-aspen-config"
	MIMETypeUnsigned = "application/x-apple-aspen-config; charset=utf-8"

	plistHeader = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n"
	plistFooter = "</plist>\n"
)

// ErrNoSigningCert indicates no TLS certificate and key pair could be loaded.
var ErrNoSigningCert = errors.New("mobileconfig: no signing certificate available")

// ErrInvalidInput indicates a caller-supplied parameter failed validation.
var ErrInvalidInput = errors.New("mobileconfig: invalid profile input")

// ProfileInput carries the validated account and server fields for a profile.
type ProfileInput struct {
	Email             string
	DisplayName       string
	Domain            string
	Hostname          string
	Organization      string
	Mode              string
	Components        []string
	AuthMode          string
	Platform          string
	OAuthAvailable    bool
	OAuthRequired     bool
	OAuthAuthorizeURL string
	OAuthTokenURL     string
}

// BuildResult holds the finished profile bytes and response metadata.
type BuildResult struct {
	Bytes        []byte
	Filename     string
	ContentType  string
	Signed       bool
	Mode         string
	Components   []string
	PayloadTypes []string
	SHA256       string
	UseOAuth     bool
}

// CertLoader reads stored serving TLS certificates and private keys.
type CertLoader interface {
	LoadTLSCerts() ([]directory.TLSCertData, error)
}

// ParseComponents resolves mode/components/platform into a validated slice.
func ParseComponents(mode string, raw []string, platform string) (resolvedMode string, comps []string, err error) {
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat != "" && plat != PlatformIOS && plat != PlatformMacOS {
		return "", nil, fmt.Errorf("%w: unsupported platform %q", ErrInvalidInput, platform)
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	comps, err = collectComponents(m, raw)
	if err != nil {
		return "", nil, err
	}
	hasEAS := slices.Contains(comps, ComponentEAS)
	if hasEAS && len(comps) > 1 {
		return "", nil, fmt.Errorf("%w: eas cannot be combined with imap, caldav, or carddav", ErrInvalidInput)
	}
	if hasEAS && plat == PlatformMacOS {
		return "", nil, fmt.Errorf("%w: eas profile is not supported on macOS; use suite", ErrInvalidInput)
	}
	if hasEAS {
		return ModeEAS, comps, nil
	}
	return ModeSuite, comps, nil
}

func collectComponents(mode string, raw []string) ([]string, error) {
	if len(raw) == 0 {
		switch mode {
		case "", ModeSuite:
			return []string{ComponentIMAP, ComponentCalDAV, ComponentCardDAV}, nil
		case ModeEAS:
			return []string{ComponentEAS}, nil
		default:
			return nil, fmt.Errorf("%w: unsupported mode %q", ErrInvalidInput, mode)
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		for part := range strings.SplitSeq(entry, ",") {
			name := strings.ToLower(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			if !isValidComponent(name) {
				return nil, fmt.Errorf("%w: unsupported component %q", ErrInvalidInput, name)
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one component is required", ErrInvalidInput)
	}
	return out, nil
}

func isValidComponent(name string) bool {
	switch name {
	case ComponentIMAP, ComponentCalDAV, ComponentCardDAV, ComponentEAS:
		return true
	default:
		return false
	}
}

// ValidateProfileInput checks all caller-supplied fields before XML assembly.
func ValidateProfileInput(in ProfileInput) (ProfileInput, error) {
	out := in
	out.Email = strings.TrimSpace(in.Email)
	if err := validateEmail(out.Email); err != nil {
		return ProfileInput{}, err
	}
	var err error
	if out.Domain, out.Hostname, err = validateProfileHosts(out.Email, in.Domain, in.Hostname); err != nil {
		return ProfileInput{}, err
	}
	if out.DisplayName, err = cleanLabel(in.DisplayName, 128); err != nil {
		return ProfileInput{}, err
	}
	if out.Organization, err = cleanLabel(in.Organization, 128); err != nil {
		return ProfileInput{}, err
	}
	if out.AuthMode, err = normalizeAuthMode(in.AuthMode); err != nil {
		return ProfileInput{}, err
	}
	return out, nil
}

func validateProfileHosts(email, rawDomain, rawHost string) (domain, hostname string, err error) {
	domain = strings.ToLower(strings.TrimSpace(rawDomain))
	if domain == "" {
		if idx := strings.LastIndexByte(email, '@'); idx >= 0 {
			domain = strings.ToLower(email[idx+1:])
		}
	}
	if err := validateHostname(domain); err != nil {
		return "", "", fmt.Errorf("%w: invalid domain", ErrInvalidInput)
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	if err := validateHostname(hostname); err != nil {
		return "", "", fmt.Errorf("%w: invalid hostname", ErrInvalidInput)
	}
	return domain, hostname, nil
}

func normalizeAuthMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return AuthAuto, nil
	}
	if mode != AuthAuto && mode != AuthPassword && mode != AuthOAuth2 {
		return "", fmt.Errorf("%w: unsupported auth mode %q", ErrInvalidInput, raw)
	}
	return mode, nil
}

func validateEmail(addr string) error {
	if invalidEmailChars(addr) {
		return fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr {
		return fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	return validateHostname(domain)
}

func invalidEmailChars(addr string) bool {
	return addr == "" || len(addr) > 254 || hasControlChar(addr) || strings.ContainsAny(addr, " \t")
}

func validateHostname(host string) error {
	if host == "" || len(host) > 253 || hasControlChar(host) || hasInvalidHostEdges(host) {
		return fmt.Errorf("%w: invalid host", ErrInvalidInput)
	}
	for i := range len(host) {
		if !isHostByte(host[i]) {
			return fmt.Errorf("%w: invalid host", ErrInvalidInput)
		}
	}
	return nil
}

func hasInvalidHostEdges(host string) bool {
	if strings.ContainsAny(host, ":/?#\\ \t") || strings.Contains(host, "..") {
		return true
	}
	return strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".")
}

func isHostByte(c byte) bool {
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	isDigit := c >= '0' && c <= '9'
	return isAlpha || isDigit || c == '-' || c == '.'
}

func cleanLabel(raw string, maxRunes int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if hasControlChar(trimmed) {
		return "", fmt.Errorf("%w: control character in label", ErrInvalidInput)
	}
	if utf8.RuneCountInString(trimmed) > maxRunes {
		return "", fmt.Errorf("%w: label too long", ErrInvalidInput)
	}
	return trimmed, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// BuildProfile builds an Apple .mobileconfig XML plist and optionally signs it
// with certPEM/keyPEM. When certPEM or keyPEM is empty, allowUnsigned controls
// whether unsigned XML is returned or ErrNoSigningCert is returned.
func BuildProfile(in ProfileInput, certPEM, keyPEM string, allowUnsigned bool) (BuildResult, error) {
	norm, err := ValidateProfileInput(in)
	if err != nil {
		return BuildResult{}, err
	}
	mode, comps, err := ParseComponents(norm.Mode, norm.Components, norm.Platform)
	if err != nil {
		return BuildResult{}, err
	}
	useOAuth := norm.AuthMode == AuthOAuth2 || (norm.AuthMode == AuthAuto && norm.OAuthRequired)
	if norm.AuthMode == AuthOAuth2 && !norm.OAuthAvailable {
		return BuildResult{}, fmt.Errorf("%w: oauth2 is not enabled for this domain", ErrInvalidInput)
	}
	xmlBytes, payloadTypes, err := renderProfileXML(norm, mode, comps, useOAuth)
	if err != nil {
		return BuildResult{}, err
	}
	return finalizeBuildResult(norm, mode, comps, payloadTypes, useOAuth, xmlBytes, certPEM, keyPEM, allowUnsigned)
}

func finalizeBuildResult(
	norm ProfileInput,
	mode string,
	comps []string,
	payloadTypes []string,
	useOAuth bool,
	xmlBytes []byte,
	certPEM, keyPEM string,
	allowUnsigned bool,
) (BuildResult, error) {
	outBytes := xmlBytes
	signed := false
	contentType := MIMETypeUnsigned
	if strings.TrimSpace(certPEM) != "" && strings.TrimSpace(keyPEM) != "" {
		der, sErr := SignProfile(xmlBytes, certPEM, keyPEM)
		if sErr != nil {
			return BuildResult{}, sErr
		}
		outBytes = der
		signed = true
		contentType = MIMETypeSigned
	} else if !allowUnsigned {
		return BuildResult{}, ErrNoSigningCert
	}
	sum := sha256.Sum256(outBytes)
	return BuildResult{
		Bytes:        outBytes,
		Filename:     safeFilename(norm.Domain, mode),
		ContentType:  contentType,
		Signed:       signed,
		Mode:         mode,
		Components:   comps,
		PayloadTypes: payloadTypes,
		SHA256:       hex.EncodeToString(sum[:]),
		UseOAuth:     useOAuth,
	}, nil
}

func renderProfileXML(in ProfileInput, mode string, comps []string, useOAuth bool) ([]byte, []string, error) {
	label := in.Organization
	if label == "" {
		label = in.Domain
	}
	idBase := profileIdentifierBase(in.Domain, in.Email, mode)
	var pw plistWriter
	pw.raw(plistHeader)
	pw.raw("<dict>\n")
	pw.raw("  <key>PayloadContent</key>\n  <array>\n")
	payloadTypes := make([]string, 0, len(comps))
	for _, comp := range comps {
		pt, err := writeComponentPayload(&pw, in, label, idBase, comp, useOAuth)
		if err != nil {
			return nil, nil, err
		}
		payloadTypes = append(payloadTypes, pt)
	}
	pw.raw("  </array>\n")
	pw.str("PayloadDisplayName", label+" ("+profileTitleSuffix(mode)+")", 1)
	pw.str("PayloadIdentifier", idBase, 1)
	pw.str("PayloadOrganization", label, 1)
	pw.bool("PayloadRemovalDisallowed", false, 1)
	pw.str("PayloadType", "Configuration", 1)
	pw.str("PayloadUUID", deterministicUUID(idBase), 1)
	pw.integer("PayloadVersion", 1, 1)
	pw.raw("</dict>\n")
	pw.raw(plistFooter)
	if pw.err != nil {
		return nil, nil, pw.err
	}
	return pw.buf.Bytes(), payloadTypes, nil
}

func writeComponentPayload(pw *plistWriter, in ProfileInput, label, idBase, comp string, useOAuth bool) (string, error) {
	switch comp {
	case ComponentIMAP:
		writeIMAPPayload(pw, in, label, idBase+".mail")
		return "com.apple.mail.managed", nil
	case ComponentCalDAV:
		writeDAVPayload(pw, in, label, idBase+".caldav", "CalDAV", "com.apple.caldav.account", "Calendar")
		return "com.apple.caldav.account", nil
	case ComponentCardDAV:
		writeDAVPayload(pw, in, label, idBase+".carddav", "CardDAV", "com.apple.carddav.account", "Contacts")
		return "com.apple.carddav.account", nil
	case ComponentEAS:
		writeEASPayload(pw, in, label, idBase+".eas", useOAuth)
		return "com.apple.eas.account", nil
	default:
		return "", fmt.Errorf("%w: unsupported component %q", ErrInvalidInput, comp)
	}
}

func writeIMAPPayload(pw *plistWriter, in ProfileInput, label, ident string) {
	pw.raw("    <dict>\n")
	pw.str("EmailAccountDescription", label+" Mail", 3)
	if in.DisplayName != "" {
		pw.str("EmailAccountName", in.DisplayName, 3)
	}
	pw.str("EmailAccountType", "EmailTypeIMAP", 3)
	pw.str("EmailAddress", in.Email, 3)
	pw.str("IncomingMailServerAuthentication", "EmailAuthPassword", 3)
	pw.str("IncomingMailServerHostName", in.Hostname, 3)
	pw.integer("IncomingMailServerPortNumber", 993, 3)
	pw.bool("IncomingMailServerUseSSL", true, 3)
	pw.str("IncomingMailServerUsername", in.Email, 3)
	pw.str("OutgoingMailServerAuthentication", "EmailAuthPassword", 3)
	pw.str("OutgoingMailServerHostName", in.Hostname, 3)
	pw.integer("OutgoingMailServerPortNumber", 465, 3)
	pw.bool("OutgoingMailServerUseSSL", true, 3)
	pw.str("OutgoingMailServerUsername", in.Email, 3)
	pw.bool("OutgoingPasswordSameAsIncomingPassword", true, 3)
	pw.bool("PreventMove", false, 3)
	writePayloadMeta(pw, "com.apple.mail.managed", ident, label+" Mail")
	pw.raw("    </dict>\n")
}

func writeDAVPayload(pw *plistWriter, in ProfileInput, label, ident, prefix, payloadType, noun string) {
	principal := "https://" + in.Hostname + "/dav/principals/" + escapeEmailPath(in.Email) + "/"
	pw.raw("    <dict>\n")
	pw.str(prefix+"AccountDescription", label+" "+noun, 3)
	pw.str(prefix+"HostName", in.Hostname, 3)
	pw.integer(prefix+"Port", 443, 3)
	pw.str(prefix+"PrincipalURL", principal, 3)
	pw.bool(prefix+"UseSSL", true, 3)
	pw.str(prefix+"Username", in.Email, 3)
	writePayloadMeta(pw, payloadType, ident, label+" "+noun)
	pw.raw("    </dict>\n")
}

func writeEASPayload(pw *plistWriter, in ProfileInput, label, ident string, useOAuth bool) {
	pw.raw("    <dict>\n")
	pw.str("AccountName", label+" ActiveSync", 3)
	pw.str("EmailAddress", in.Email, 3)
	pw.str("Host", in.Hostname, 3)
	pw.integer("MailNumberOfPastDaysToSync", 7, 3)
	pw.bool("PreventMove", false, 3)
	pw.bool("SSL", true, 3)
	pw.str("UserName", in.Email, 3)
	if useOAuth {
		authURL := strings.TrimSpace(in.OAuthAuthorizeURL)
		if authURL == "" {
			authURL = "https://" + in.Hostname + "/oauth2/authorize"
		}
		tokURL := strings.TrimSpace(in.OAuthTokenURL)
		if tokURL == "" {
			tokURL = "https://" + in.Hostname + "/oauth2/token"
		}
		pw.bool("OAuth", true, 3)
		pw.str("OAuthSignInURL", authURL, 3)
		pw.str("OAuthTokenRequestURL", tokURL, 3)
	}
	writePayloadMeta(pw, "com.apple.eas.account", ident, label+" ActiveSync")
	pw.raw("    </dict>\n")
}

func writePayloadMeta(pw *plistWriter, payloadType, ident, displayName string) {
	pw.str("PayloadDisplayName", displayName, 3)
	pw.str("PayloadIdentifier", ident, 3)
	pw.str("PayloadType", payloadType, 3)
	pw.str("PayloadUUID", deterministicUUID(ident), 3)
	pw.integer("PayloadVersion", 1, 3)
}

func escapeEmailPath(email string) string {
	return strings.ReplaceAll(url.PathEscape(email), "%40", "@")
}

func profileTitleSuffix(mode string) string {
	if mode == ModeEAS {
		return "ActiveSync"
	}
	return "Mail & DAV"
}

func profileIdentifierBase(domain, email, mode string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(domain) + "|" + strings.ToLower(email) + "|" + mode))
	return "com.hermex.mobileconfig." + domain + "." + mode + "." + hex.EncodeToString(sum[:4])
}

func safeFilename(domain, mode string) string {
	buf := make([]byte, 0, len(domain))
	for i := range len(domain) {
		c := domain[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			buf = append(buf, c)
		}
	}
	if len(buf) == 0 {
		buf = append(buf, "mail"...)
	}
	return string(buf) + "-" + mode + ".mobileconfig"
}

func deterministicUUID(seed string) string {
	// RFC 4122 version 5 UUID using DNS namespace (6ba7b810-9dad-11d1-80b4-00c04fd430c8).
	ns := [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	buf := make([]byte, 0, len(ns)+len(seed))
	buf = append(buf, ns[:]...)
	buf = append(buf, seed...)
	// #nosec G401 -- RFC 4122 version 5 deterministic UUID requires SHA-1
	digest := sha1.Sum(buf)
	var sum [16]byte
	copy(sum[:], digest[:16])
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type plistWriter struct {
	buf bytes.Buffer
	err error
}

func (pw *plistWriter) raw(s string) {
	if pw.err != nil {
		return
	}
	if _, err := pw.buf.WriteString(s); err != nil {
		pw.err = err
	}
}

func (pw *plistWriter) indent(depth int) {
	for range depth {
		pw.raw("  ")
	}
}

func (pw *plistWriter) key(name string, depth int) {
	pw.indent(depth)
	pw.raw("<key>")
	pw.escape(name)
	pw.raw("</key>\n")
}

func (pw *plistWriter) escape(s string) {
	if pw.err != nil {
		return
	}
	if err := xml.EscapeText(&pw.buf, []byte(s)); err != nil {
		pw.err = err
	}
}

func (pw *plistWriter) str(name, value string, depth int) {
	pw.key(name, depth)
	pw.indent(depth)
	pw.raw("<string>")
	pw.escape(value)
	pw.raw("</string>\n")
}

func (pw *plistWriter) integer(name string, value int, depth int) {
	pw.key(name, depth)
	pw.indent(depth)
	pw.raw(fmt.Sprintf("<integer>%d</integer>\n", value))
}

func (pw *plistWriter) bool(name string, value bool, depth int) {
	pw.key(name, depth)
	pw.indent(depth)
	if value {
		pw.raw("<true/>\n")
		return
	}
	pw.raw("<false/>\n")
}

// SignProfile wraps xmlBytes in a DER-encoded CMS/PKCS#7 SignedData structure
// using the leaf certificate, optional intermediate chain, and private key.
func SignProfile(xmlBytes []byte, certPEM, keyPEM string) ([]byte, error) {
	certs, err := parseCertChainPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(xmlBytes)
	if err != nil {
		return nil, fmt.Errorf("mobileconfig: create signed data: %w", err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSignerChain(certs[0], key, certs[1:], pkcs7.SignerInfoConfig{}); err != nil {
		return nil, fmt.Errorf("mobileconfig: sign profile: %w", err)
	}
	der, err := sd.Finish()
	if err != nil {
		return nil, fmt.Errorf("mobileconfig: finalize signature: %w", err)
	}
	return der, nil
}

func parseCertChainPEM(certPEM string) ([]*x509.Certificate, error) {
	rest := []byte(certPEM)
	var certs []*x509.Certificate
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("mobileconfig: parse certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate block in PEM", ErrNoSigningCert)
	}
	return certs, nil
}

func parsePrivateKeyPEM(keyPEM string) (crypto.PrivateKey, error) {
	rest := []byte(keyPEM)
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		key, ok, err := tryParseKeyBlock(block)
		if err != nil {
			return nil, err
		}
		if ok {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: no private key block in PEM", ErrNoSigningCert)
}

func tryParseKeyBlock(block *pem.Block) (crypto.PrivateKey, bool, error) {
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		return k, err == nil, err
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		return k, err == nil, err
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		return k, err == nil, err
	default:
		return nil, false, nil
	}
}

// ResolveSigningCert selects the serving TLS cert/key matching hostname from
// loader (exact -> single-label wildcard -> default), falling back to PEM files.
func ResolveSigningCert(loader CertLoader, hostname, tlsCertFile, tlsKeyFile string) (certPEM, keyPEM string, found bool, err error) {
	if loader != nil {
		cert, key, ok, lErr := findStoredCert(loader, hostname)
		if lErr != nil {
			return "", "", false, lErr
		}
		if ok {
			return cert, key, true, nil
		}
	}
	if strings.TrimSpace(tlsCertFile) != "" && strings.TrimSpace(tlsKeyFile) != "" {
		// #nosec G304 -- tlsCertFile is an operator-configured server path from config.json
		cRaw, cErr := os.ReadFile(tlsCertFile)
		if cErr != nil {
			return "", "", false, fmt.Errorf("mobileconfig: read fallback cert: %w", cErr)
		}
		// #nosec G304 -- tlsKeyFile is an operator-configured server path from config.json
		kRaw, kErr := os.ReadFile(tlsKeyFile)
		if kErr != nil {
			return "", "", false, fmt.Errorf("mobileconfig: read fallback key: %w", kErr)
		}
		return string(cRaw), string(kRaw), true, nil
	}
	return "", "", false, nil
}

func findStoredCert(loader CertLoader, hostname string) (string, string, bool, error) {
	rows, err := loader.LoadTLSCerts()
	if err != nil {
		return "", "", false, err
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	wild := ""
	if _, parent, ok := strings.Cut(host, "."); ok && strings.Contains(parent, ".") {
		wild = "*." + parent
	}
	bestRank := 0
	var best directory.TLSCertData
	for _, row := range rows {
		if strings.TrimSpace(row.CertPEM) == "" || strings.TrimSpace(row.KeyPEM) == "" {
			continue
		}
		rank := matchCertRank(strings.ToLower(strings.TrimSpace(row.Name)), host, wild)
		if rank > bestRank {
			bestRank = rank
			best = row
		}
	}
	if bestRank == 0 {
		return "", "", false, nil
	}
	return best.CertPEM, best.KeyPEM, true, nil
}

func matchCertRank(name, host, wild string) int {
	if name == host && host != "" {
		return 3
	}
	if wild != "" && name == wild {
		return 2
	}
	if name == "" {
		return 1
	}
	return 0
}

// WriteHTTPResponse writes a .mobileconfig download with strict headers.
func WriteHTTPResponse(w http.ResponseWriter, res BuildResult) {
	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", res.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if res.Signed {
		w.Header().Set("X-MobileConfig-Signed", "true")
	} else {
		w.Header().Set("X-MobileConfig-Signed", "false")
	}
	w.WriteHeader(http.StatusOK)
	n, err := w.Write(res.Bytes)
	if err != nil || n < 0 {
		return
	}
}
