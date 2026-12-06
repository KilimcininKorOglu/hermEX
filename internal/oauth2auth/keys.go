// Package oauth2auth implements hybrid OAuth 2.0 Bearer verification (external
// OIDC/JWKS/introspection providers and built-in signed JWTs) plus the built-in
// RFC 6749 Authorization Server with PKCE (RFC 7636) and RFC 8414 discovery.
package oauth2auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
)

type keyStore interface {
	ListOAuthSigningKeys() ([]directory.OAuthSigningKey, error)
	SaveOAuthSigningKey(k directory.OAuthSigningKey) error
}

type rsaKeyPair struct {
	kid  string
	priv *rsa.PrivateKey
	pub  *rsa.PublicKey
}

type keyManager struct {
	store keyStore
	mu    sync.RWMutex
	keys  map[string]rsaKeyPair
	cur   rsaKeyPair
}

func newKeyManager(store keyStore) *keyManager {
	return &keyManager{store: store, keys: make(map[string]rsaKeyPair)}
}

// currentKey loads signing keys from DB or generates and persists a 2048-bit
// RS256 key on first use.
func (m *keyManager) currentKey() (rsaKeyPair, error) {
	m.mu.RLock()
	if m.cur.priv != nil {
		cur := m.cur
		m.mu.RUnlock()
		return cur, nil
	}
	m.mu.RUnlock()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cur.priv != nil {
		return m.cur, nil
	}
	if err := m.loadLocked(); err == nil && m.cur.priv != nil {
		return m.cur, nil
	}
	return m.generateAndSaveLocked()
}

func (m *keyManager) lookupKey(kid string) (crypto.PublicKey, bool) {
	m.mu.RLock()
	kp, ok := m.keys[kid]
	m.mu.RUnlock()
	if ok && kp.pub != nil {
		return kp.pub, true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadLocked(); err != nil {
		return nil, false
	}
	kp, ok = m.keys[kid]
	if !ok || kp.pub == nil {
		return nil, false
	}
	return kp.pub, true
}

func (m *keyManager) loadLocked() error {
	rows, err := m.store.ListOAuthSigningKeys()
	if err != nil {
		return err
	}
	for _, row := range rows {
		priv, pub, parseErr := parsePEMPair(row.PrivatePEM, row.PublicPEM)
		if parseErr != nil {
			continue
		}
		kp := rsaKeyPair{kid: row.KID, priv: priv, pub: pub}
		m.keys[row.KID] = kp
		if row.Active && m.cur.priv == nil && priv != nil {
			m.cur = kp
		}
	}
	return nil
}

func (m *keyManager) generateAndSaveLocked() (rsaKeyPair, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return rsaKeyPair{}, err
	}
	privBytes := x509.MarshalPKCS1PrivateKey(priv)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return rsaKeyPair{}, err
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes}))
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))
	kidBytes := sha256.Sum256(pubBytes)
	kid := "hermex-" + hex.EncodeToString(kidBytes[:8])
	row := directory.OAuthSigningKey{
		KID:        kid,
		Alg:        "RS256",
		PrivatePEM: privPEM,
		PublicPEM:  pubPEM,
		Active:     true,
		CreatedAt:  time.Now().Unix(),
	}
	if err := m.store.SaveOAuthSigningKey(row); err != nil {
		return rsaKeyPair{}, err
	}
	kp := rsaKeyPair{kid: kid, priv: priv, pub: &priv.PublicKey}
	m.keys[kid] = kp
	m.cur = kp
	return kp, nil
}

// JWKS returns public JWK entries for all stored RS256 signing keys.
func (m *keyManager) JWKS() ([]JWK, error) {
	if _, err := m.currentKey(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]JWK, 0, len(m.keys))
	for _, kp := range m.keys {
		if kp.pub == nil {
			continue
		}
		out = append(out, JWK{
			Kty: "RSA",
			Use: "sig",
			Alg: "RS256",
			Kid: kp.kid,
			N:   base64.RawURLEncoding.EncodeToString(kp.pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(kp.pub.E)).Bytes()),
		})
	}
	return out, nil
}

func parsePEMPair(privPEM, pubPEM string) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	var priv *rsa.PrivateKey
	var pub *rsa.PublicKey
	if strings.TrimSpace(privPEM) != "" {
		blk, _ := pem.Decode([]byte(privPEM))
		if blk != nil {
			if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
				priv = k
				pub = &k.PublicKey
			}
		}
	}
	if pub == nil && strings.TrimSpace(pubPEM) != "" {
		blk, _ := pem.Decode([]byte(pubPEM))
		if blk != nil {
			if parsed, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
				if rk, ok := parsed.(*rsa.PublicKey); ok {
					pub = rk
				}
			}
		}
	}
	if pub == nil {
		return nil, nil, errors.New("oauth2auth: invalid RSA keypair PEM")
	}
	return priv, pub, nil
}
