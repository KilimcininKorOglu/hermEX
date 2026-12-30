// Package tlsech generates RFC 9849 Encrypted Client Hello (ECH) keypairs,
// encodes ECHConfigList blobs compatible with Go crypto/tls, and formats or
// resolves RFC 9460 HTTPS (type 65) DNS records.
package tlsech

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// ECHVersionDraft13 is the RFC 9849 ECHConfig version code point.
	ECHVersionDraft13 uint16 = 0xfe0d
	// KEMX25519HKDFSHA256 is RFC 9180 DHKEM(X25519, HKDF-SHA256).
	KEMX25519HKDFSHA256 uint16 = 0x0020
	// KDFHKDFSHA256 is RFC 9180 HKDF-SHA256.
	KDFHKDFSHA256 uint16 = 0x0001
	// AEADAES128GCM is RFC 9180 AES-128-GCM.
	AEADAES128GCM uint16 = 0x0001
	// AEADChaCha20Poly1305 is RFC 9180 ChaCha20Poly1305.
	AEADChaCha20Poly1305 uint16 = 0x0003
	defaultMaxNameLen    uint8  = 64
)

// ErrInvalidPublicName indicates a malformed or empty ECH public_name hostname.
var ErrInvalidPublicName = errors.New("tlsech: invalid ECH public_name")

// GeneratedKey holds an RFC 9849 ECH keypair and its serialized ECHConfigList.
type GeneratedKey struct {
	ConfigID      uint8
	PublicName    string
	KEMID         uint16
	ConfigList    []byte
	ConfigListB64 string
	PrivateKey    []byte
	PrivateKeyB64 string
}

// ValidatePublicName ensures public_name is a valid ASCII DNS hostname without
// whitespace, wildcards, schemes, ports, or control characters.
func ValidatePublicName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if name == "" || len(name) > 253 {
		return "", ErrInvalidPublicName
	}
	if strings.ContainsAny(name, ":/\\*? \t\r\n") {
		return "", ErrInvalidPublicName
	}
	labels := strings.Split(name, ".")
	for i := range labels {
		if !validDNSLabel(labels[i]) {
			return "", ErrInvalidPublicName
		}
	}
	return name, nil
}

func isDNSLabelChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'
}

func validDNSLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		if !isDNSLabelChar(label[i]) {
			return false
		}
	}
	return true
}

// GenerateKey creates a new X25519 ECH keypair and RFC 9849 ECHConfigList.
func GenerateKey(configID uint8, publicName string) (GeneratedKey, error) {
	cleanName, err := ValidatePublicName(publicName)
	if err != nil {
		return GeneratedKey{}, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return GeneratedKey{}, fmt.Errorf("tlsech: generate X25519 key: %w", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes := priv.Bytes()
	cfgList := encodeECHConfigList(configID, pubBytes, cleanName)
	return GeneratedKey{
		ConfigID:      configID,
		PublicName:    cleanName,
		KEMID:         KEMX25519HKDFSHA256,
		ConfigList:    cfgList,
		ConfigListB64: base64.StdEncoding.EncodeToString(cfgList),
		PrivateKey:    privBytes,
		PrivateKeyB64: base64.StdEncoding.EncodeToString(privBytes),
	}, nil
}

func encodeECHConfigList(configID uint8, pubKey []byte, publicName string) []byte {
	var contents []byte
	contents = append(contents, configID)
	contents = binary.BigEndian.AppendUint16(contents, KEMX25519HKDFSHA256)
	contents = appendOpaque16(contents, pubKey)
	var suites []byte
	suites = binary.BigEndian.AppendUint16(suites, KDFHKDFSHA256)
	suites = binary.BigEndian.AppendUint16(suites, AEADAES128GCM)
	suites = binary.BigEndian.AppendUint16(suites, KDFHKDFSHA256)
	suites = binary.BigEndian.AppendUint16(suites, AEADChaCha20Poly1305)
	contents = appendOpaque16(contents, suites)
	contents = append(contents, defaultMaxNameLen)
	contents = appendOpaque8(contents, []byte(publicName))
	contents = binary.BigEndian.AppendUint16(contents, 0) // empty extensions

	var cfg []byte
	cfg = binary.BigEndian.AppendUint16(cfg, ECHVersionDraft13)
	cfg = appendOpaque16(cfg, contents)
	return appendOpaque16(nil, cfg)
}

func appendOpaque8(dst, data []byte) []byte {
	dst = append(dst, uint8(len(data)))
	return append(dst, data...)
}

func appendOpaque16(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

// BuildTLSKey decodes a stored base64 ECHConfigList and X25519 private key
// into a crypto/tls EncryptedClientHelloKey.
func BuildTLSKey(configListB64, privateKeyB64 string, sendAsRetry bool) (tls.EncryptedClientHelloKey, error) {
	cfgList, err := base64.StdEncoding.DecodeString(strings.TrimSpace(configListB64))
	if err != nil {
		return tls.EncryptedClientHelloKey{}, fmt.Errorf("tlsech: decode config list: %w", err)
	}
	cfg, err := unwrapSingleECHConfig(cfgList)
	if err != nil {
		return tls.EncryptedClientHelloKey{}, err
	}
	priv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKeyB64))
	if err != nil {
		return tls.EncryptedClientHelloKey{}, fmt.Errorf("tlsech: decode private key: %w", err)
	}
	if len(priv) != 32 {
		return tls.EncryptedClientHelloKey{}, errors.New("tlsech: invalid X25519 private key length")
	}
	return tls.EncryptedClientHelloKey{
		Config:      cfg,
		PrivateKey:  priv,
		SendAsRetry: sendAsRetry,
	}, nil
}

// unwrapSingleECHConfig extracts the single ECHConfig inside an ECHConfigList.
func unwrapSingleECHConfig(cfgList []byte) ([]byte, error) {
	if len(cfgList) < 6 {
		return nil, errors.New("tlsech: ECHConfigList truncated")
	}
	listLen := int(binary.BigEndian.Uint16(cfgList[:2]))
	if listLen != len(cfgList)-2 {
		return nil, errors.New("tlsech: ECHConfigList length mismatch")
	}
	inner := cfgList[2:]
	if len(inner) < 4 {
		return nil, errors.New("tlsech: ECHConfig truncated")
	}
	cfgLen := int(binary.BigEndian.Uint16(inner[2:4]))
	if 4+cfgLen > len(inner) {
		return nil, errors.New("tlsech: ECHConfig length mismatch")
	}
	return inner[:4+cfgLen], nil
}

// MergeConfigLists combines multiple single-config ECHConfigList blobs into
// one RFC 9849 ECHConfigList (used for retry configs or DNS publication).
func MergeConfigLists(lists []string) (string, error) {
	var body []byte
	for i := range lists {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lists[i]))
		if err != nil {
			return "", fmt.Errorf("tlsech: decode config list %d: %w", i, err)
		}
		cfg, err := unwrapSingleECHConfig(raw)
		if err != nil {
			return "", err
		}
		body = append(body, cfg...)
	}
	if len(body) == 0 {
		return "", nil
	}
	return base64.StdEncoding.EncodeToString(appendOpaque16(nil, body)), nil
}
