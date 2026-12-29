package sso

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- legacy SAML XMLDSig verification accepts xmldsig#sha1 per SAML 2.0 profiles
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"hash"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// GenerateSAMLSPKeyPair creates an RSA-2048 private key and self-signed X.509
// certificate for signing SAML requests and decrypting EncryptedAssertion payloads.
func GenerateSAMLSPKeyPair(entityID string) (certPEM, keyPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: capCN(entityID)},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	cBuf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kBuf := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return string(cBuf), string(kBuf), nil
}

func capCN(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "hermEX SAML SP"
	}
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

func parseSPKeyPair(certPEM, keyPEM string) (*x509.Certificate, *rsa.PrivateKey, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil, nil, errors.New("sso: SAML SP keypair not configured")
	}
	cb, _ := pem.Decode([]byte(certPEM))
	if cb == nil {
		return nil, nil, errors.New("sso: invalid SAML SP certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return nil, nil, errors.New("sso: invalid SAML SP private key PEM")
	}
	key, err := parseRSAPrivateKeyBytes(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func parseRSAPrivateKeyBytes(der []byte) (*rsa.PrivateKey, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("sso: SAML SP private key must be RSA")
	}
	return rsaKey, nil
}

func parseIdPCerts(certsPEM string) ([]*x509.Certificate, error) {
	rest := []byte(certsPEM)
	var certs []*x509.Certificate
	for len(bytes.TrimSpace(rest)) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("sso: no valid SAML IdP certificate configured")
	}
	return certs, nil
}

func formatCertDERAsPEM(b64 string) (string, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, b64)
	der, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return "", err
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func decryptEncryptedAssertion(encAssertion *etree.Element, priv *rsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("sso: cannot decrypt EncryptedAssertion without SP private key")
	}
	encData := findChildLocal(encAssertion, "EncryptedData")
	if encData == nil {
		return nil, errors.New("sso: EncryptedAssertion missing EncryptedData")
	}
	dataAlg := childAttrValue(encData, "EncryptionMethod", "Algorithm")
	cek, err := decryptEncryptedKey(encData, priv)
	if err != nil {
		return nil, err
	}
	cipherText, err := extractCipherValue(encData)
	if err != nil {
		return nil, err
	}
	plain, err := decryptSymmetricPayload(dataAlg, cek, cipherText)
	if err != nil {
		return nil, err
	}
	if hasForbiddenXMLProlog(plain) {
		return nil, errors.New("sso: decrypted SAML assertion contains forbidden DOCTYPE/ENTITY")
	}
	return plain, nil
}

func decryptEncryptedKey(encData *etree.Element, priv *rsa.PrivateKey) ([]byte, error) {
	encKey := findDescendantLocal(encData, "EncryptedKey")
	if encKey == nil {
		return nil, errors.New("sso: EncryptedData missing EncryptedKey")
	}
	keyMethod := findChildLocal(encKey, "EncryptionMethod")
	if keyMethod == nil {
		return nil, errors.New("sso: EncryptedKey missing EncryptionMethod")
	}
	alg := keyMethod.SelectAttrValue("Algorithm", "")
	keyCipher, err := extractCipherValue(encKey)
	if err != nil {
		return nil, err
	}
	return rsaDecryptCEK(alg, keyMethod, priv, keyCipher)
}

func rsaDecryptCEK(alg string, keyMethod *etree.Element, priv *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	switch alg {
	case "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep":
		h := oaepDigestHash(keyMethod)
		if h == nil {
			return nil, errors.New("sso: unsupported RSA-OAEP digest algorithm")
		}
		return rsa.DecryptOAEP(h, rand.Reader, priv, ciphertext, oaepParams(keyMethod))
	default:
		return nil, errors.New("sso: unsupported EncryptedKey algorithm (RSA-OAEP required)")
	}
}

func oaepDigestHash(keyMethod *etree.Element) hash.Hash {
	dig := childAttrValue(keyMethod, "DigestMethod", "Algorithm")
	switch dig {
	case "", "http://www.w3.org/2000/09/xmldsig#sha1":
		// #nosec G401 -- SHA-1 is standard in SAML xmlenc#rsa-oaep-mgf1p key transport
		return sha1.New()
	case "http://www.w3.org/2001/04/xmlenc#sha256":
		return sha256.New()
	case "http://www.w3.org/2001/04/xmlenc#sha512":
		return sha512.New()
	default:
		return nil
	}
}

func oaepParams(keyMethod *etree.Element) []byte {
	pEl := findChildLocal(keyMethod, "OAEPparams")
	if pEl == nil || strings.TrimSpace(pEl.Text()) == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pEl.Text()))
	if err != nil {
		return nil
	}
	return raw
}

func extractCipherValue(parent *etree.Element) ([]byte, error) {
	cd := findChildLocal(parent, "CipherData")
	if cd == nil {
		return nil, errors.New("sso: missing CipherData")
	}
	cv := findChildLocal(cd, "CipherValue")
	if cv == nil {
		return nil, errors.New("sso: missing CipherValue")
	}
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, cv.Text())
	return base64.StdEncoding.DecodeString(clean)
}

func decryptSymmetricPayload(alg string, key, data []byte) ([]byte, error) {
	switch alg {
	case "http://www.w3.org/2009/xmlenc11#aes128-gcm":
		return aesGCMDecrypt(key, 16, data)
	case "http://www.w3.org/2009/xmlenc11#aes192-gcm":
		return aesGCMDecrypt(key, 24, data)
	case "http://www.w3.org/2009/xmlenc11#aes256-gcm":
		return aesGCMDecrypt(key, 32, data)
	case "http://www.w3.org/2001/04/xmlenc#aes128-cbc":
		return aesCBCDecrypt(key, 16, data)
	case "http://www.w3.org/2001/04/xmlenc#aes192-cbc":
		return aesCBCDecrypt(key, 24, data)
	case "http://www.w3.org/2001/04/xmlenc#aes256-cbc":
		return aesCBCDecrypt(key, 32, data)
	default:
		return nil, errors.New("sso: unsupported EncryptedData cipher algorithm")
	}
}

func aesGCMDecrypt(key []byte, keyLen int, data []byte) ([]byte, error) {
	if len(key) != keyLen || len(data) < 12+16 {
		return nil, errors.New("sso: malformed AES-GCM payload")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := data[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, data[gcm.NonceSize():], nil)
}

func aesCBCDecrypt(key []byte, keyLen int, data []byte) ([]byte, error) {
	bs := aes.BlockSize
	if len(key) != keyLen || len(data) < bs*2 || len(data)%bs != 0 {
		return nil, errors.New("sso: malformed AES-CBC payload")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := data[:bs]
	out := make([]byte, len(data)-bs)
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, data[bs:])
	pad := int(out[len(out)-1])
	if pad < 1 || pad > bs || pad > len(out) {
		return nil, errors.New("sso: invalid XML-ENC CBC padding")
	}
	return out[:len(out)-pad], nil
}
