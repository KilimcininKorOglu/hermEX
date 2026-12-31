// Package securitytxt validates, renders, and OpenPGP-clearsigns RFC 9116
// security.txt vulnerability disclosure files.
package securitytxt

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	pgpcrypto "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	pgplib "hermex/internal/openpgp"
)

// Signing modes stored in security_txt_policies.sign_mode.
const (
	SignModeUnsigned  = "unsigned"
	SignModeManaged   = "managed"
	SignModePresigned = "presigned"

	// RFC 9116 Section 5.4 defensive limits.
	MaxFileBytes  = 32 * 1024
	MaxLineBytes  = 2048
	MaxLines      = 1000
	MaxExpiryDays = 366

	// Well-known HTTP paths served at the gateway front door.
	WellKnownPath    = "/.well-known/security.txt"
	LegacyPath       = "/security.txt"
	PublicKeyPath    = "/.well-known/security-pgp-key.asc"
	DefaultExpDays   = 180
	DefaultKeyExpiry = 365
)

var (
	// ErrInvalid reports an RFC 9116 validation failure.
	ErrInvalid = errors.New("securitytxt: invalid policy")
	// ErrExpired reports a policy whose Expires timestamp has passed.
	ErrExpired = errors.New("securitytxt: policy expired")

	langTagRe   = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)
	fieldNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	hexRe       = regexp.MustCompile(`^[0-9a-fA-F]+$`)

	reservedFields = map[string]bool{
		"contact":             true,
		"expires":             true,
		"canonical":           true,
		"encryption":          true,
		"acknowledgments":     true,
		"hiring":              true,
		"policy":              true,
		"preferred-languages": true,
	}
)

// ExtField represents one RFC 9116 Section 2.4 extension field line.
type ExtField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Document holds the structured RFC 9116 fields to validate and render.
type Document struct {
	Enabled              bool
	SignMode             string
	Contacts             []string
	ExpiresAt            int64 // Unix milliseconds (UTC)
	AutoCanonical        bool
	CanonicalURLs        []string
	PublishEncryptionURL bool
	EncryptionURLs       []string
	AcknowledgmentsURLs  []string
	HiringURLs           []string
	PolicyURLs           []string
	PreferredLanguages   string
	Comments             []string
	ExtFields            []ExtField
	PresignedBody        string
	PublicKeyArmor       string
}

// NormalizeAndValidate trims entries, applies default sign_mode, and enforces
// RFC 9116 syntax, URI scheme rules, expiry bounds, and Section 5.4 size caps.
func NormalizeAndValidate(doc Document, now time.Time) (Document, error) {
	doc.SignMode = strings.ToLower(strings.TrimSpace(doc.SignMode))
	if doc.SignMode == "" {
		doc.SignMode = SignModeUnsigned
	}
	if !validSignMode(doc.SignMode) {
		return doc, fmt.Errorf("%w: sign_mode must be unsigned, managed, or presigned", ErrInvalid)
	}
	doc = cleanSlices(doc)
	if doc.SignMode == SignModePresigned {
		return validatePresignedDoc(doc, now)
	}
	return validateStructuredDoc(doc, now)
}

func validSignMode(mode string) bool {
	return mode == SignModeUnsigned || mode == SignModeManaged || mode == SignModePresigned
}

func cleanSlices(doc Document) Document {
	doc.Contacts = cleanList(doc.Contacts)
	doc.CanonicalURLs = cleanList(doc.CanonicalURLs)
	doc.EncryptionURLs = cleanList(doc.EncryptionURLs)
	doc.AcknowledgmentsURLs = cleanList(doc.AcknowledgmentsURLs)
	doc.HiringURLs = cleanList(doc.HiringURLs)
	doc.PolicyURLs = cleanList(doc.PolicyURLs)
	doc.Comments = cleanComments(doc.Comments)
	doc.PreferredLanguages = strings.TrimSpace(doc.PreferredLanguages)
	if doc.ExtFields == nil {
		doc.ExtFields = []ExtField{}
	}
	return doc
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if s := strings.TrimSpace(raw); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func cleanComments(in []string) []string {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "#"))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func validateStructuredDoc(doc Document, now time.Time) (Document, error) {
	if err := validateURIFields(doc); err != nil {
		return doc, err
	}
	if err := validateLanguages(doc.PreferredLanguages); err != nil {
		return doc, err
	}
	if err := validateComments(doc.Comments); err != nil {
		return doc, err
	}
	cleanedExt, err := validateExtFields(doc.ExtFields)
	if err != nil {
		return doc, err
	}
	doc.ExtFields = cleanedExt
	if err := validateDocRequirements(doc, now); err != nil {
		return doc, err
	}
	rendered, err := RenderBody(doc, "example.com")
	if err != nil {
		return doc, err
	}
	if err := CheckBodyLimits(rendered); err != nil {
		return doc, err
	}
	return doc, nil
}

func validateDocRequirements(doc Document, now time.Time) error {
	if doc.Enabled && len(doc.Contacts) == 0 {
		return fmt.Errorf("%w: at least one Contact URI is required when enabled", ErrInvalid)
	}
	if doc.ExpiresAt == 0 {
		if doc.Enabled {
			return fmt.Errorf("%w: Expires timestamp is required when enabled", ErrInvalid)
		}
		return nil
	}
	exp := time.UnixMilli(doc.ExpiresAt).UTC()
	if !exp.After(now) {
		return fmt.Errorf("%w: Expires timestamp must be in the future", ErrInvalid)
	}
	if exp.After(now.Add(MaxExpiryDays * 24 * time.Hour)) {
		return fmt.Errorf("%w: Expires timestamp must be within %d days", ErrInvalid, MaxExpiryDays)
	}
	return nil
}

func validateURIFields(doc Document) error {
	if err := validateEach(doc.Contacts, validateContactURI, "Contact"); err != nil {
		return err
	}
	if err := validateEach(doc.CanonicalURLs, validateHTTPSURI, "Canonical"); err != nil {
		return err
	}
	if err := validateEach(doc.EncryptionURLs, validateEncryptionURI, "Encryption"); err != nil {
		return err
	}
	if err := validateEach(doc.AcknowledgmentsURLs, validateHTTPSURI, "Acknowledgments"); err != nil {
		return err
	}
	if err := validateEach(doc.HiringURLs, validateHTTPSURI, "Hiring"); err != nil {
		return err
	}
	return validateEach(doc.PolicyURLs, validateHTTPSURI, "Policy")
}

func validateEach(items []string, fn func(string) error, field string) error {
	for _, item := range items {
		if err := fn(item); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrInvalid, field, err)
		}
	}
	return nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateContactURI(raw string) error {
	if err := checkFieldValueLen(raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URI")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return errors.New("https URI requires a host")
		}
		return nil
	case "mailto":
		if strings.TrimSpace(u.Opaque) == "" || !strings.Contains(u.Opaque, "@") {
			return errors.New("mailto URI requires an email address")
		}
		return nil
	case "tel":
		if strings.TrimSpace(u.Opaque) == "" {
			return errors.New("tel URI requires a phone number")
		}
		return nil
	default:
		return errors.New("contact must use https, mailto, or tel URI scheme")
	}
}

func validateHTTPSURI(raw string) error {
	if err := checkFieldValueLen(raw); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return errors.New("must be a valid https:// URI")
	}
	return nil
}

func validateEncryptionURI(raw string) error {
	if err := checkFieldValueLen(raw); err != nil {
		return err
	}
	if strings.Contains(strings.ToUpper(raw), "BEGIN PGP") {
		return errors.New("inline PGP keys are forbidden (use a URI)")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URI")
	}
	return checkEncryptionScheme(u)
}

func checkEncryptionScheme(u *url.URL) error {
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return errors.New("https URI requires a host")
		}
		return nil
	case "openpgp4fpr":
		fp := strings.TrimSpace(u.Opaque)
		if (len(fp) != 40 && len(fp) != 64) || !hexRe.MatchString(fp) {
			return errors.New("openpgp4fpr must carry a 40 or 64 hex fingerprint")
		}
		return nil
	case "dns":
		if strings.TrimSpace(u.Opaque) == "" {
			return errors.New("dns URI requires a record target")
		}
		return nil
	default:
		return errors.New("encryption must use https, openpgp4fpr, or dns URI scheme")
	}
}

func checkFieldValueLen(raw string) error {
	if raw == "" || len(raw) > MaxLineBytes || hasControlChars(raw) {
		return errors.New("empty, oversized, or contains control characters")
	}
	return nil
}

func validateLanguages(raw string) error {
	if raw == "" {
		return nil
	}
	if err := checkFieldValueLen(raw); err != nil {
		return fmt.Errorf("%w: Preferred-Languages: %v", ErrInvalid, err)
	}
	for part := range strings.SplitSeq(raw, ",") {
		tag := strings.TrimSpace(part)
		if tag == "" || !langTagRe.MatchString(tag) {
			return fmt.Errorf("%w: invalid Preferred-Languages tag %q", ErrInvalid, tag)
		}
	}
	return nil
}

func validateComments(comments []string) error {
	for _, c := range comments {
		if err := checkFieldValueLen(c); err != nil {
			return fmt.Errorf("%w: comment: %v", ErrInvalid, err)
		}
	}
	return nil
}

func validateExtFields(in []ExtField) ([]ExtField, error) {
	out := make([]ExtField, 0, len(in))
	for _, f := range in {
		name := strings.TrimSpace(f.Name)
		val := strings.TrimSpace(f.Value)
		if name == "" && val == "" {
			continue
		}
		if !fieldNameRe.MatchString(name) || reservedFields[strings.ToLower(name)] {
			return nil, fmt.Errorf("%w: invalid or reserved extension field %q", ErrInvalid, name)
		}
		if err := checkFieldValueLen(val); err != nil {
			return nil, fmt.Errorf("%w: extension field %q: %v", ErrInvalid, name, err)
		}
		out = append(out, ExtField{Name: name, Value: val})
	}
	return out, nil
}

func validatePresignedDoc(doc Document, now time.Time) (Document, error) {
	body := strings.TrimSpace(doc.PresignedBody)
	if body == "" {
		if doc.Enabled {
			return doc, fmt.Errorf("%w: presigned_body is required in presigned mode", ErrInvalid)
		}
		doc.PresignedBody = ""
		return doc, nil
	}
	if err := CheckBodyLimits(body); err != nil {
		return doc, err
	}
	blk, rest := clearsign.Decode([]byte(body))
	if blk == nil || len(bytes.TrimSpace(rest)) > 0 {
		return doc, fmt.Errorf("%w: presigned_body must be a single OpenPGP cleartext signature block", ErrInvalid)
	}
	expTime, err := validatePresignedCleartext(string(blk.Plaintext), now)
	if err != nil {
		return doc, err
	}
	if pub := strings.TrimSpace(doc.PublicKeyArmor); pub != "" {
		if err := verifyPresignedSignature(body, pub); err != nil {
			return doc, err
		}
	}
	doc.PresignedBody = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n") + "\r\n"
	doc.ExpiresAt = expTime.UnixMilli()
	return doc, nil
}

func validatePresignedCleartext(plain string, now time.Time) (time.Time, error) {
	contacts := 0
	var expires []string
	for line := range strings.SplitSeq(strings.ReplaceAll(plain, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		k, v, ok := strings.Cut(trim, ":")
		if !ok {
			return time.Time{}, fmt.Errorf("%w: malformed line in presigned security.txt", ErrInvalid)
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "contact":
			if err := validateContactURI(strings.TrimSpace(v)); err != nil {
				return time.Time{}, fmt.Errorf("%w: presigned Contact: %v", ErrInvalid, err)
			}
			contacts++
		case "expires":
			expires = append(expires, strings.TrimSpace(v))
		}
	}
	return checkPresignedRequired(contacts, expires, now)
}

func checkPresignedRequired(contacts int, expires []string, now time.Time) (time.Time, error) {
	if contacts == 0 {
		return time.Time{}, fmt.Errorf("%w: presigned security.txt requires Contact", ErrInvalid)
	}
	if len(expires) != 1 {
		return time.Time{}, fmt.Errorf("%w: presigned security.txt requires exactly one Expires field", ErrInvalid)
	}
	exp, err := parseRFC3339Flexible(expires[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: presigned Expires must be RFC 3339", ErrInvalid)
	}
	if !exp.After(now) {
		return time.Time{}, fmt.Errorf("%w: presigned Expires timestamp is in the past", ErrInvalid)
	}
	return exp.UTC(), nil
}

func parseRFC3339Flexible(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if strings.HasSuffix(s, "z") {
		s = s[:len(s)-1] + "Z"
	}
	return time.Parse(time.RFC3339, s)
}

func verifyPresignedSignature(signedBody, pubArmor string) error {
	ent, info, err := pgplib.ParsePublicKey(pubArmor)
	if err != nil || ent == nil {
		return fmt.Errorf("%w: invalid public key for presigned verification", ErrInvalid)
	}
	res, vErr := pgplib.Verify([]byte(signedBody), pgpcrypto.EntityList{ent})
	if vErr != nil || !res.Verified || res.Fingerprint != info.Fingerprint {
		return fmt.Errorf("%w: presigned OpenPGP signature failed verification", ErrInvalid)
	}
	return nil
}

// CheckBodyLimits enforces RFC 9116 Section 5.4 size, line-count, and line-length bounds.
func CheckBodyLimits(body string) error {
	if len(body) > MaxFileBytes {
		return fmt.Errorf("%w: file exceeds %d bytes", ErrInvalid, MaxFileBytes)
	}
	norm := strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > MaxLines {
		return fmt.Errorf("%w: file exceeds %d lines", ErrInvalid, MaxLines)
	}
	for _, line := range lines {
		if len(line) > MaxLineBytes {
			return fmt.Errorf("%w: line exceeds %d bytes", ErrInvalid, MaxLineBytes)
		}
	}
	return nil
}

// IsExpired reports whether the policy's Expires timestamp has passed at now.
func IsExpired(doc Document, now time.Time) bool {
	if doc.ExpiresAt <= 0 {
		return true
	}
	return !time.UnixMilli(doc.ExpiresAt).UTC().After(now)
}

// RenderBody renders the unsigned RFC 9116 plain-text body for host using CRLF line endings.
func RenderBody(doc Document, host string) (string, error) {
	if doc.SignMode == SignModePresigned {
		return doc.PresignedBody, nil
	}
	var b strings.Builder
	for _, c := range doc.Comments {
		if err := writeLine(&b, "# "+c); err != nil {
			return "", err
		}
	}
	if err := writeCanonicalAndContact(&b, doc, host); err != nil {
		return "", err
	}
	if err := writeOptionalFields(&b, doc, host); err != nil {
		return "", err
	}
	if doc.ExpiresAt > 0 {
		exp := time.UnixMilli(doc.ExpiresAt).UTC().Format(time.RFC3339)
		if err := writeLine(&b, "Expires: "+exp); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

func writeCanonicalAndContact(b *strings.Builder, doc Document, host string) error {
	seen := map[string]bool{}
	if doc.AutoCanonical && strings.TrimSpace(host) != "" {
		u := "https://" + strings.ToLower(strings.TrimSpace(host)) + WellKnownPath
		seen[u] = true
		if err := writeLine(b, "Canonical: "+u); err != nil {
			return err
		}
	}
	for _, c := range doc.CanonicalURLs {
		if !seen[c] {
			seen[c] = true
			if err := writeLine(b, "Canonical: "+c); err != nil {
				return err
			}
		}
	}
	return writeFieldLines(b, "Contact", doc.Contacts)
}

func writeOptionalFields(b *strings.Builder, doc Document, host string) error {
	encList := buildEncryptionList(doc, host)
	if err := writeFieldLines(b, "Encryption", encList); err != nil {
		return err
	}
	if err := writeFieldLines(b, "Acknowledgments", doc.AcknowledgmentsURLs); err != nil {
		return err
	}
	if err := writeFieldLines(b, "Hiring", doc.HiringURLs); err != nil {
		return err
	}
	if err := writeFieldLines(b, "Policy", doc.PolicyURLs); err != nil {
		return err
	}
	if doc.PreferredLanguages != "" {
		if err := writeLine(b, "Preferred-Languages: "+doc.PreferredLanguages); err != nil {
			return err
		}
	}
	for _, ext := range doc.ExtFields {
		if err := writeLine(b, ext.Name+": "+ext.Value); err != nil {
			return err
		}
	}
	return nil
}

func buildEncryptionList(doc Document, host string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(doc.EncryptionURLs)+1)
	if doc.PublishEncryptionURL && doc.SignMode == SignModeManaged && strings.TrimSpace(doc.PublicKeyArmor) != "" && strings.TrimSpace(host) != "" {
		u := "https://" + strings.ToLower(strings.TrimSpace(host)) + PublicKeyPath
		seen[u] = true
		out = append(out, u)
	}
	for _, item := range doc.EncryptionURLs {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func writeFieldLines(b *strings.Builder, name string, values []string) error {
	for _, v := range values {
		if err := writeLine(b, name+": "+v); err != nil {
			return err
		}
	}
	return nil
}

func writeLine(b *strings.Builder, line string) error {
	if _, err := b.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return nil
}

// RenderAndSign renders doc for host and clearsigns it when SignMode is managed
// and a decrypted signer entity is provided.
func RenderAndSign(doc Document, host string, signer *pgpcrypto.Entity, now time.Time) ([]byte, error) {
	if doc.SignMode == SignModePresigned {
		if IsExpired(doc, now) {
			return nil, ErrExpired
		}
		return []byte(doc.PresignedBody), nil
	}
	if IsExpired(doc, now) {
		return nil, ErrExpired
	}
	body, err := RenderBody(doc, host)
	if err != nil {
		return nil, err
	}
	if err := CheckBodyLimits(body); err != nil {
		return nil, err
	}
	if doc.SignMode == SignModeManaged {
		if signer == nil {
			return nil, fmt.Errorf("%w: signing key is required in managed mode", ErrInvalid)
		}
		signed, sErr := pgplib.Clearsign([]byte(body), signer)
		if sErr != nil {
			return nil, sErr
		}
		return signed, nil
	}
	return []byte(body), nil
}

// RenderAndSignWithArmor decrypts privArmor/passphrase when managed mode is active
// and returns the final RFC 9116 bytes to publish for host.
func RenderAndSignWithArmor(doc Document, host, privArmor, passphrase string, now time.Time) ([]byte, error) {
	var signer *pgpcrypto.Entity
	if doc.SignMode == SignModeManaged {
		ent, _, err := pgplib.ParsePrivateKey(privArmor, passphrase)
		if err != nil {
			return nil, err
		}
		signer = ent
	}
	return RenderAndSign(doc, host, signer, now)
}
