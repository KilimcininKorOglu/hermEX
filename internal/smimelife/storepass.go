// Package smimelife implements automated user S/MIME certificate lifecycle
// (RFC 8823 ACME email-reply-00, RFC 7030 EST, RFC 8894 SCEP) and outbound
// gateway automatic S/MIME / OpenPGP encryption with key discovery.
package smimelife

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/smime"
)

// DeriveStoreP12Password matches webmailapi's per-mailbox PKCS#12 wrapping derivation.
func DeriveStoreP12Password(secret []byte, mailboxGUID mapi.GUID) string {
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("smime-p12-at-rest-v2")); err != nil {
		return ""
	}
	if _, err := mac.Write([]byte(mailboxGUID.String())); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// InstallServerIdentity stores a server-mode S/MIME keypair inside PrSmimeIdentity.
// When force is false and the user already holds a browser-vault identity, it is preserved.
func InstallServerIdentity(maildir string, webmailSecret []byte, key crypto.PrivateKey, cert *x509.Certificate, force bool) (skippedBrowser bool, err error) {
	if len(webmailSecret) == 0 || key == nil || cert == nil {
		return false, errors.New("smimelife: secret, key, and cert are required")
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return false, err
	}
	defer func() {
		if cerr := st.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	return writeServerP12(st, webmailSecret, key, cert, force)
}

func writeServerP12(st *objectstore.Store, webmailSecret []byte, key crypto.PrivateKey, cert *x509.Certificate, force bool) (bool, error) {
	if skipped, serr := shouldPreserveBrowserVault(st, force); skipped || serr != nil {
		return skipped, serr
	}
	guid, err := st.StoreGUID()
	if err != nil {
		return false, err
	}
	p12, err := pkcs12.Modern.Encode(key, cert, nil, DeriveStoreP12Password(webmailSecret, guid))
	if err != nil {
		return false, err
	}
	return false, st.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "server", Cert: cert.Raw, P12: p12})
}

func shouldPreserveBrowserVault(st *objectstore.Store, force bool) (bool, error) {
	if force {
		return false, nil
	}
	cur, ok, err := st.GetSmimeIdentity()
	if err != nil {
		return false, err
	}
	return ok && cur.Mode == "browser" && len(cur.Cert) > 0, nil
}

// UnlockServerIdentity decrypts a user's server-mode S/MIME keypair from maildir.
func UnlockServerIdentity(maildir string, webmailSecret []byte) (crypto.PrivateKey, *x509.Certificate, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return nil, nil, false
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	id, ok, gerr := st.GetSmimeIdentity()
	if gerr != nil || !ok || id.Mode != "server" || len(id.P12) == 0 {
		return nil, nil, false
	}
	guid, err := st.StoreGUID()
	if err != nil {
		return nil, nil, false
	}
	key, cert, err := smime.ParseIdentity(id.P12, DeriveStoreP12Password(webmailSecret, guid))
	if err != nil {
		return nil, nil, false
	}
	return key, cert, true
}

// ReadPublishedCertDER returns the user's published S/MIME public cert DER bytes if present.
func ReadPublishedCertDER(maildir string) ([]byte, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return nil, false
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	id, ok, gerr := st.GetSmimeIdentity()
	if gerr != nil || !ok || len(id.Cert) == 0 {
		return nil, false
	}
	return id.Cert, true
}

// ReadPublishedOpenPGP returns a user's armored OpenPGP public key if present.
func ReadPublishedOpenPGP(maildir string) (string, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return "", false
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	id, ok, gerr := st.GetOpenPGPIdentity()
	if gerr != nil || !ok || strings.TrimSpace(id.PublicKey) == "" {
		return "", false
	}
	return id.PublicKey, true
}

// UnlockServerOpenPGP returns a user's unlocked server-mode OpenPGP entity if stored.
func UnlockServerOpenPGP(maildir string, webmailSecret []byte) (*openpgp.Entity, bool) {
	privArmor, guid, ok := readServerOpenPGPRecord(maildir)
	if !ok {
		return nil, false
	}
	entities, rerr := openpgp.ReadArmoredKeyRing(strings.NewReader(privArmor))
	if rerr != nil || len(entities) == 0 {
		return nil, false
	}
	if !decryptOpenPGPEntity(entities[0], []byte(deriveOpenPGPPass(webmailSecret, guid))) {
		return nil, false
	}
	return entities[0], true
}

func readServerOpenPGPRecord(maildir string) (string, mapi.GUID, bool) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return "", mapi.GUID{}, false
	}
	defer func() {
		if cerr := st.Close(); cerr != nil {
			return
		}
	}()
	id, ok, gerr := st.GetOpenPGPIdentity()
	if gerr != nil || !ok || id.Mode != "server" || strings.TrimSpace(id.PrivateKey) == "" {
		return "", mapi.GUID{}, false
	}
	guid, err := st.StoreGUID()
	if err != nil {
		return "", mapi.GUID{}, false
	}
	return id.PrivateKey, guid, true
}

func decryptOpenPGPEntity(ent *openpgp.Entity, pw []byte) bool {
	if ent.PrivateKey != nil && ent.PrivateKey.Encrypted {
		if derr := ent.PrivateKey.Decrypt(pw); derr != nil {
			return false
		}
	}
	for i := range ent.Subkeys {
		if ent.Subkeys[i].PrivateKey != nil && ent.Subkeys[i].PrivateKey.Encrypted {
			if derr := ent.Subkeys[i].PrivateKey.Decrypt(pw); derr != nil {
				return false
			}
		}
	}
	return true
}

func deriveOpenPGPPass(secret []byte, guid mapi.GUID) string {
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte("openpgp-key-at-rest-v1")); err != nil {
		return ""
	}
	if _, err := mac.Write([]byte(guid.String())); err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// GenerateUserKeyAndCSR creates a user keypair and RFC 8823-compliant PKCS#10 CSR.
func GenerateUserKeyAndCSR(email, keyAlg, keyUsageMode string) (privKey crypto.PrivateKey, keyPEM string, csrDER []byte, err error) {
	addr := strings.ToLower(strings.TrimSpace(email))
	if addr == "" || !strings.Contains(addr, "@") {
		return nil, "", nil, errors.New("smimelife: valid email is required for CSR")
	}
	privKey, err = generateKeyForAlg(keyAlg)
	if err != nil {
		return nil, "", nil, err
	}
	derKey, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, "", nil, err
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derKey}))
	tmpl := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: addr},
		EmailAddresses: []string{addr},
	}
	if ext := keyUsageExtension(keyUsageMode); len(ext.Value) > 0 {
		tmpl.ExtraExtensions = []pkix.Extension{ext}
	}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader, tmpl, privKey)
	if err != nil {
		return nil, "", nil, err
	}
	return privKey, keyPEM, csrDER, nil
}

func generateKeyForAlg(alg string) (crypto.PrivateKey, error) {
	if strings.EqualFold(strings.TrimSpace(alg), directory.SMIMEKeyAlgRSA2048) {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// ParsePrivateKeyPEM decodes a PKCS#8, SEC1 EC, or PKCS#1 RSA private key PEM.
func ParsePrivateKeyPEM(rawPEM string) (crypto.PrivateKey, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(rawPEM)))
	if block == nil || len(block.Bytes) == 0 {
		return nil, fmt.Errorf("smimelife: invalid private key PEM (trailing=%d)", len(rest))
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return ec, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func keyUsageExtension(mode string) pkix.Extension {
	// OID 2.5.29.15 encoded BIT STRING matching RFC 8823 section 3.3.
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case directory.SMIMEKeyUsageSign:
		return pkix.Extension{Id: []int{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x06, 0xc0}}
	case directory.SMIMEKeyUsageEncrypt:
		return pkix.Extension{Id: []int{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x03, 0x28}}
	default:
		return pkix.Extension{}
	}
}

// CertFingerprintSHA256 computes lowercase hex SHA-256 of cert.Raw.
func CertFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// ParseLeafCert parses a leaf certificate from PEM, DER, or a PKCS#7 CertsOnly bundle.
func ParseLeafCert(data []byte) (*x509.Certificate, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.Contains(trimmed, "BEGIN CERTIFICATE") {
		if blk, rest := pem.Decode([]byte(trimmed)); blk != nil && len(rest) >= 0 {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
	if c, err := x509.ParseCertificate(data); err == nil {
		return c, nil
	}
	p7Certs, err := parsePKCS7Certificates(decodePKCS7Candidate(data, trimmed))
	if err != nil {
		return nil, err
	}
	if len(p7Certs) == 0 {
		return nil, errors.New("smimelife: no certificate found in response")
	}
	return pickLeafCert(p7Certs), nil
}

func decodePKCS7Candidate(data []byte, trimmed string) []byte {
	if blk, rest := pem.Decode(data); blk != nil && len(rest) >= 0 {
		return blk.Bytes
	}
	if dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(trimmed, "\n", "")); err == nil && len(dec) > 0 {
		return dec
	}
	return data
}

func pickLeafCert(certs []*x509.Certificate) *x509.Certificate {
	for i := range certs {
		if !certs[i].IsCA {
			return certs[i]
		}
	}
	return certs[0]
}

// EncodeCertPEM encodes an X.509 certificate as PEM.
func EncodeCertPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}
