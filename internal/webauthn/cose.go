package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
)

// RFC 9053 COSE algorithm identifiers accepted by WebAuthn.
const (
	AlgES256 int64 = -7   // ECDSA w/ SHA-256 (P-256)
	AlgES384 int64 = -35  // ECDSA w/ SHA-384 (P-384)
	AlgES512 int64 = -36  // ECDSA w/ SHA-512 (P-521)
	AlgEdDSA int64 = -8   // EdDSA (Ed25519)
	AlgRS256 int64 = -257 // RSASSA-PKCS1-v1_5 w/ SHA-256
)

// RFC 9053 COSE key types and elliptic curves.
const (
	ktyOKP int64 = 1
	ktyEC2 int64 = 2
	ktyRSA int64 = 3

	crvP256    int64 = 1
	crvP384    int64 = 2
	crvP521    int64 = 3
	crvEd25519 int64 = 6

	coseKeyType int64 = 1
	coseKeyAlg  int64 = 3
	coseParam1  int64 = -1 // crv (EC2/OKP) or n (RSA)
	coseParam2  int64 = -2 // x (EC2/OKP) or e (RSA)
	coseParam3  int64 = -3 // y (EC2)

	minRSAModulusBits = 2048
)

// ErrUnsupportedCOSE indicates an unsupported or invalid COSE key or algorithm.
var ErrUnsupportedCOSE = errors.New("webauthn: unsupported or invalid COSE key")

// SupportedCOSEAlgorithms lists the algorithms advertised in registration options,
// ordered by preference.
var SupportedCOSEAlgorithms = []int64{AlgES256, AlgEdDSA, AlgRS256, AlgES384, AlgES512}

// PublicKey wraps a parsed COSE credential public key.
type PublicKey struct {
	Alg int64
	Raw []byte
	Key crypto.PublicKey
}

// ParseCOSEPublicKeyPrefix parses a COSE_Key map at the beginning of raw and
// returns the parsed key, the exact COSE_Key slice, and any trailing bytes.
func ParseCOSEPublicKeyPrefix(raw []byte) (PublicKey, []byte, error) {
	item, rest, err := DecodeCBORPrefix(raw)
	if err != nil {
		return PublicKey{}, nil, err
	}
	coseBytes := make([]byte, len(raw)-len(rest))
	copy(coseBytes, raw[:len(coseBytes)])
	key, err := parseCOSEMap(item, coseBytes)
	if err != nil {
		return PublicKey{}, nil, err
	}
	return key, rest, nil
}

// ParseCOSEPublicKey parses an exact COSE_Key CBOR payload.
func ParseCOSEPublicKey(raw []byte) (PublicKey, error) {
	key, rest, err := ParseCOSEPublicKeyPrefix(raw)
	if err != nil {
		return PublicKey{}, err
	}
	if len(rest) != 0 {
		return PublicKey{}, fmt.Errorf("%w: trailing bytes after COSE key", ErrUnsupportedCOSE)
	}
	return key, nil
}

func parseCOSEMap(item any, raw []byte) (PublicKey, error) {
	m, ok := item.(map[any]any)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: expected CBOR map", ErrUnsupportedCOSE)
	}
	kty, ok := mapInt(m, coseKeyType)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: missing kty", ErrUnsupportedCOSE)
	}
	alg, ok := mapInt(m, coseKeyAlg)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: missing alg", ErrUnsupportedCOSE)
	}
	switch kty {
	case ktyEC2:
		return parseEC2Key(m, alg, raw)
	case ktyOKP:
		return parseOKPKey(m, alg, raw)
	case ktyRSA:
		return parseRSAKey(m, alg, raw)
	default:
		return PublicKey{}, fmt.Errorf("%w: kty %d", ErrUnsupportedCOSE, kty)
	}
}

func parseEC2Key(m map[any]any, alg int64, raw []byte) (PublicKey, error) {
	crv, ok := mapInt(m, coseParam1)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: missing EC curve", ErrUnsupportedCOSE)
	}
	curve, coordLen, err := matchECCurve(alg, crv)
	if err != nil {
		return PublicKey{}, err
	}
	xBytes, okX := mapBytes(m, coseParam2)
	yBytes, okY := mapBytes(m, coseParam3)
	if !okX || !okY || len(xBytes) != coordLen || len(yBytes) != coordLen {
		return PublicKey{}, fmt.Errorf("%w: invalid EC coordinate length", ErrUnsupportedCOSE)
	}
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:1+coordLen], xBytes)
	copy(uncompressed[1+coordLen:], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: invalid EC point: %v", ErrUnsupportedCOSE, err)
	}
	return PublicKey{Alg: alg, Raw: raw, Key: pub}, nil
}

func matchECCurve(alg, crv int64) (elliptic.Curve, int, error) {
	switch {
	case alg == AlgES256 && crv == crvP256:
		return elliptic.P256(), 32, nil
	case alg == AlgES384 && crv == crvP384:
		return elliptic.P384(), 48, nil
	case alg == AlgES512 && crv == crvP521:
		return elliptic.P521(), 66, nil
	default:
		return nil, 0, fmt.Errorf("%w: alg %d / crv %d mismatch", ErrUnsupportedCOSE, alg, crv)
	}
}

func parseOKPKey(m map[any]any, alg int64, raw []byte) (PublicKey, error) {
	crv, ok := mapInt(m, coseParam1)
	if !ok || alg != AlgEdDSA || crv != crvEd25519 {
		return PublicKey{}, fmt.Errorf("%w: unsupported OKP key", ErrUnsupportedCOSE)
	}
	xBytes, okX := mapBytes(m, coseParam2)
	if !okX || len(xBytes) != ed25519.PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: invalid Ed25519 public key length", ErrUnsupportedCOSE)
	}
	return PublicKey{Alg: alg, Raw: raw, Key: ed25519.PublicKey(xBytes)}, nil
}

func parseRSAKey(m map[any]any, alg int64, raw []byte) (PublicKey, error) {
	if alg != AlgRS256 {
		return PublicKey{}, fmt.Errorf("%w: unsupported RSA algorithm %d", ErrUnsupportedCOSE, alg)
	}
	nBytes, eBytes, err := readRSAParams(m)
	if err != nil {
		return PublicKey{}, err
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAModulusBits {
		return PublicKey{}, fmt.Errorf("%w: RSA key smaller than %d bits", ErrUnsupportedCOSE, minRSAModulusBits)
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Bit(0) == 0 {
		return PublicKey{}, fmt.Errorf("%w: invalid RSA exponent", ErrUnsupportedCOSE)
	}
	return PublicKey{Alg: alg, Raw: raw, Key: &rsa.PublicKey{N: n, E: int(eBig.Int64())}}, nil
}

func readRSAParams(m map[any]any) ([]byte, []byte, error) {
	nBytes, okN := mapBytes(m, coseParam1)
	eBytes, okE := mapBytes(m, coseParam2)
	if !okN || !okE || len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, nil, fmt.Errorf("%w: invalid RSA parameters", ErrUnsupportedCOSE)
	}
	return nBytes, eBytes, nil
}

// Verify checks a WebAuthn signature over signedData (authenticatorData ||
// SHA256(clientDataJSON)).
func (p PublicKey) Verify(signedData, sig []byte) error {
	switch p.Alg {
	case AlgES256, AlgES384, AlgES512:
		return verifyECDSASig(p.Key, p.Alg, signedData, sig)
	case AlgEdDSA:
		return verifyEdDSASig(p.Key, signedData, sig)
	case AlgRS256:
		return verifyRSASig(p.Key, signedData, sig)
	default:
		return fmt.Errorf("%w: algorithm %d", ErrUnsupportedCOSE, p.Alg)
	}
}

func verifyECDSASig(key crypto.PublicKey, alg int64, signedData, sig []byte) error {
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: expected ECDSA key", ErrUnsupportedCOSE)
	}
	digest, err := hashForCOSE(alg, signedData)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(pub, digest, sig) {
		return errors.New("webauthn: ECDSA signature verification failed")
	}
	return nil
}

func verifyEdDSASig(key crypto.PublicKey, signedData, sig []byte) error {
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("%w: expected Ed25519 key", ErrUnsupportedCOSE)
	}
	if !ed25519.Verify(pub, signedData, sig) {
		return errors.New("webauthn: Ed25519 signature verification failed")
	}
	return nil
}

func verifyRSASig(key crypto.PublicKey, signedData, sig []byte) error {
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: expected RSA key", ErrUnsupportedCOSE)
	}
	sum := sha256.Sum256(signedData)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return fmt.Errorf("webauthn: RSA signature verification failed: %w", err)
	}
	return nil
}

func hashForCOSE(alg int64, data []byte) ([]byte, error) {
	switch alg {
	case AlgES256:
		sum := sha256.Sum256(data)
		return sum[:], nil
	case AlgES384:
		sum := sha512.Sum384(data)
		return sum[:], nil
	case AlgES512:
		sum := sha512.Sum512(data)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("%w: unsupported ECDSA alg %d", ErrUnsupportedCOSE, alg)
	}
}

func mapInt(m map[any]any, key int64) (int64, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return 0, false
	}
	return cborInt(v)
}

func mapBytes(m map[any]any, key int64) ([]byte, bool) {
	v, ok := cborMapInt(m, key)
	if !ok {
		return nil, false
	}
	bs, ok := v.([]byte)
	return bs, ok
}
