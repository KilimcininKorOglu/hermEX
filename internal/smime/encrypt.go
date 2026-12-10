package smime

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/smallstep/pkcs7"
)

const (
	// CipherAES256GCM selects RFC 8551 / RFC 5083 AuthEnvelopedData AES-256-GCM (default S/MIME 4.0).
	CipherAES256GCM = "aes-256-gcm"
	// CipherAES256CBC selects RFC 5751 EnvelopedData AES-256-CBC for legacy interoperability.
	CipherAES256CBC = "aes-256-cbc"
)

var cbcEncryptMu sync.Mutex

// Encrypt enciphers inner, a complete MIME entity, to the recipient
// certificates using the S/MIME 4.0 default cipher (AES-256-GCM AuthEnvelopedData).
func Encrypt(inner []byte, recipients []*x509.Certificate) ([]byte, error) {
	return EncryptWithCipher(inner, recipients, CipherAES256GCM)
}

// EncryptWithCipher enciphers inner using cipherName ("aes-256-gcm" or
// "aes-256-cbc"). Empty cipherName selects "aes-256-gcm".
func EncryptWithCipher(inner []byte, recipients []*x509.Certificate, cipherName string) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("smime: no recipient certificates")
	}
	var der []byte
	var err error
	switch strings.ToLower(strings.TrimSpace(cipherName)) {
	case "", CipherAES256GCM:
		der, err = encryptAuthEnvelopedGCM(inner, recipients)
	case CipherAES256CBC:
		der, err = encryptCBC(inner, recipients)
	default:
		return nil, fmt.Errorf("smime: unsupported content cipher %q", cipherName)
	}
	if err != nil {
		return nil, fmt.Errorf("smime: encrypt: %w", err)
	}
	return []byte("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"Content-Disposition: attachment; filename=\"smime.p7m\"\r\n" +
		"MIME-Version: 1.0\r\n\r\n" +
		base64Wrap(der) + "\r\n"), nil
}

func encryptCBC(inner []byte, recipients []*x509.Certificate) ([]byte, error) {
	cbcEncryptMu.Lock()
	defer cbcEncryptMu.Unlock()
	prev := pkcs7.ContentEncryptionAlgorithm
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	defer func() { pkcs7.ContentEncryptionAlgorithm = prev }()
	return pkcs7.Encrypt(inner, recipients)
}

// Decrypt recovers the inner MIME entity from an S/MIME 3.x/4.0
// application/pkcs7-mime enveloped-data or authEnveloped-data message.
func Decrypt(raw []byte, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	der, err := extractEncryptedPKCS7DER(raw)
	if err != nil {
		return nil, err
	}
	oid, oidOK := inspectCMSContentType(der)
	if oidOK && oid.Equal(oidCMSAuthEnvelopedData) {
		return decryptAuthEnvelopedDER(der, cert, key)
	}
	if oidOK && oid.Equal(oidCMSSignedData) {
		return nil, ErrNotEncrypted
	}
	return decryptStandardPKCS7(der, cert, key)
}

func extractEncryptedPKCS7DER(raw []byte) ([]byte, error) {
	raw = canonicalizeCRLF(raw)
	mt, _, err := topMediaType(raw)
	if err != nil {
		return nil, err
	}
	if !isPKCS7MimeType(mt) {
		return nil, ErrNotEncrypted
	}
	before, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok && len(before) == 0 {
		return nil, ErrUndecryptable
	}
	der, err := decodeBase64Body(body)
	if err != nil {
		return nil, ErrUndecryptable
	}
	return der, nil
}

func decryptStandardPKCS7(der []byte, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, ErrUndecryptable
	}
	content, err := decryptEnveloped(p7, cert, key)
	if err != nil {
		return nil, ErrUndecryptable
	}
	return content, nil
}

// ErrUndecryptable is the one answer Decrypt gives for any envelope it cannot
// open. A corrupted body, a key that is not the recipient's and bad CBC padding
// all read the same, because an error that told them apart would hand a sender
// who alters the ciphertext a padding oracle (RFC 5652 section 6.3) on the first
// caller that reported it.
var ErrUndecryptable = errors.New("smime: the enveloped content cannot be decrypted")

// errBadPadding reports enveloped content whose CBC padding does not fit it.
var errBadPadding = errors.New("smime: enveloped content padding is invalid")

// decryptEnveloped runs the library decryption. The library's unpad slices the
// content by the padding length the last plaintext byte states without checking
// it against the content length, so a sender who alters the last ciphertext block
// makes it panic. That panic is returned as errBadPadding; it is the only one
// this call is known to raise, and the message is unreadable either way.
func decryptEnveloped(p7 *pkcs7.PKCS7, cert *x509.Certificate, key crypto.PrivateKey) (content []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			content, err = nil, fmt.Errorf("%w: %v", errBadPadding, p)
		}
	}()
	return p7.Decrypt(cert, key)
}
