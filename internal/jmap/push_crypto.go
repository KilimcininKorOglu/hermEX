package jmap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const webPushRecordSize = uint32(4096)

func initVAPIDKey(secret string) (*ecdsa.PrivateKey, string) {
	var rawSeed [32]byte
	if secret != "" {
		prk, err := hkdf.Extract(sha256.New, []byte(secret), []byte("hermex-jmap-vapid-v1"))
		if err == nil {
			if derived, derr := hkdf.Expand(sha256.New, prk, "p256-signing-key", 32); derr == nil {
				copy(rawSeed[:], derived)
			}
		}
		if key, pub, ok := ecdsaKeyFromSeed(rawSeed[:]); ok {
			return key, pub
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, ""
	}
	return key, encodeECDSAPub(key)
}

func ecdsaKeyFromSeed(seed []byte) (*ecdsa.PrivateKey, string, bool) {
	curve := elliptic.P256()
	nMinusOne := new(big.Int).Sub(curve.Params().N, big.NewInt(1))
	d := new(big.Int).SetBytes(seed)
	d.Mod(d, nMinusOne)
	d.Add(d, big.NewInt(1))

	var dBuf [32]byte
	d.FillBytes(dBuf[:])
	key, err := ecdsa.ParseRawPrivateKey(curve, dBuf[:])
	if err != nil {
		return nil, "", false
	}
	pub := encodeECDSAPub(key)
	if pub == "" {
		return nil, "", false
	}
	return key, pub, true
}

func encodeECDSAPub(key *ecdsa.PrivateKey) string {
	if key == nil {
		return ""
	}
	raw, err := key.ECDH()
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw.PublicKey().Bytes())
}

func encryptWebPush(p256dhB64, authB64 string, payload []byte) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	asPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return encryptWebPushDeterministic(p256dhB64, authB64, payload, salt, asPriv)
}

func encryptWebPushDeterministic(
	p256dhB64, authB64 string,
	payload, salt []byte,
	asPriv *ecdh.PrivateKey,
) ([]byte, error) {
	if len(salt) != 16 {
		return nil, errors.New("jmap: webpush salt must be 16 bytes")
	}
	uaPubBytes, err := decodeB64Flexible(p256dhB64)
	if err != nil {
		return nil, err
	}
	authSecret, err := decodeB64Flexible(authB64)
	if err != nil || len(authSecret) != 16 {
		return nil, errors.New("jmap: invalid webpush auth secret")
	}
	uaPub, err := ecdh.P256().NewPublicKey(uaPubBytes)
	if err != nil {
		return nil, err
	}
	shared, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, err
	}
	asPubBytes := asPriv.PublicKey().Bytes()
	ikm, err := deriveWebPushIKM(shared, authSecret, uaPubBytes, asPubBytes)
	if err != nil {
		return nil, err
	}
	cek, nonce, err := deriveWebPushCEKAndNonce(ikm, salt)
	if err != nil {
		return nil, err
	}
	return sealAES128GCMRecord(cek, nonce, salt, asPubBytes, payload)
}

func deriveWebPushIKM(shared, authSecret, uaPubBytes, asPubBytes []byte) ([]byte, error) {
	prkKey, err := hkdf.Extract(sha256.New, shared, authSecret)
	if err != nil {
		return nil, err
	}
	info := make([]byte, 0, len("WebPush: info\x00")+len(uaPubBytes)+len(asPubBytes))
	info = append(info, []byte("WebPush: info\x00")...)
	info = append(info, uaPubBytes...)
	info = append(info, asPubBytes...)
	return hkdf.Expand(sha256.New, prkKey, string(info), 32)
}

func deriveWebPushCEKAndNonce(ikm, salt []byte) ([]byte, []byte, error) {
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, nil, err
	}
	return cek, nonce, nil
}

func sealAES128GCMRecord(cek, nonce, salt, keyID, payload []byte) ([]byte, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, len(payload)+1)
	copy(padded, payload)
	padded[len(payload)] = 0x02

	ct := gcm.Seal(nil, nonce, padded, nil)
	out := make([]byte, 0, 21+len(keyID)+len(ct))
	out = append(out, salt...)
	var rsBuf [4]byte
	binary.BigEndian.PutUint32(rsBuf[:], webPushRecordSize)
	out = append(out, rsBuf[:]...)
	// #nosec G115 -- RFC 8291 keyID length is validated <= 255
	out = append(out, byte(len(keyID)))
	out = append(out, keyID...)
	out = append(out, ct...)
	return out, nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(strings.TrimRight(s, "="))
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func (s *Server) buildVAPIDAuthHeader(pushURL string) string {
	s.mu.Lock()
	key := s.vapidKey
	pub := s.vapidPubB64
	s.mu.Unlock()
	if key == nil || pub == "" {
		return ""
	}
	u, err := url.Parse(pushURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	origin := u.Scheme + "://" + u.Host
	subHost := s.hostname
	if subHost == "" {
		subHost = "localhost"
	}
	hdrB, err := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256"})
	if err != nil {
		return ""
	}
	claimsB, err := json.Marshal(map[string]any{
		"aud": origin,
		"exp": time.Now().Add(12 * time.Hour).Unix(),
		"sub": "mailto:postmaster@" + subHost,
	})
	if err != nil {
		return ""
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(claimsB)
	digest := sha256.Sum256([]byte(signingInput))
	r, sigS, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return ""
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	sigS.FillBytes(sig[32:])
	jwtTok := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig[:])
	return "vapid t=" + jwtTok + ", k=" + pub
}
