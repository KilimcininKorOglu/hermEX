package objectstore

import (
	"encoding/json"
	"strings"

	"hermex/internal/mapi"
)

// OpenPGPIdentity holds a user's stored OpenPGP identity: either "server" mode
// (passphrase-protected armored private key encrypted under a server-derived
// per-mailbox secret alongside the armored public key) or "browser" mode
// (armored public key plus optional PBKDF2+AES-GCM client-sealed vault).
type OpenPGPIdentity struct {
	Mode       string `json:"mode,omitempty"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey,omitempty"`
	Vault      []byte `json:"vault,omitempty"`
	Revocation string `json:"revocation,omitempty"`
}

// SetOpenPGPIdentity stores the user's OpenPGP identity on the store root,
// replacing any previous identity.
func (s *Store) SetOpenPGPIdentity(id OpenPGPIdentity) error {
	blob, err := json.Marshal(id)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{{Tag: mapi.PrOpenPGPIdentity, Value: string(blob)}})
}

// GetOpenPGPIdentity returns the stored OpenPGP identity; ok is false when none
// has been configured.
func (s *Store) GetOpenPGPIdentity() (OpenPGPIdentity, bool, error) {
	props, err := s.GetStoreProperties(mapi.PrOpenPGPIdentity)
	if err != nil {
		return OpenPGPIdentity{}, false, err
	}
	v, present := props.Get(mapi.PrOpenPGPIdentity)
	if !present {
		return OpenPGPIdentity{}, false, nil
	}
	str, isStr := v.(string)
	if !isStr || str == "" {
		return OpenPGPIdentity{}, false, nil
	}
	var id OpenPGPIdentity
	if err := json.Unmarshal([]byte(str), &id); err != nil {
		return OpenPGPIdentity{}, false, err
	}
	id.Mode = normalizeOpenPGPMode(id)
	return id, true, nil
}

func normalizeOpenPGPMode(id OpenPGPIdentity) string {
	if id.Mode == "server" || id.Mode == "browser" {
		return id.Mode
	}
	if id.PrivateKey != "" {
		return "server"
	}
	return "browser"
}

// ClearOpenPGPIdentity removes the stored OpenPGP identity from the store root.
func (s *Store) ClearOpenPGPIdentity() error {
	return s.SetStoreProperties(mapi.PropertyValues{{Tag: mapi.PrOpenPGPIdentity, Value: ""}})
}

func (s *Store) openpgpKeyStore() (map[string]string, error) {
	props, err := s.GetStoreProperties(mapi.PrOpenPGPKeyStore)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	v, ok := props.Get(mapi.PrOpenPGPKeyStore)
	if !ok {
		return out, nil
	}
	str, isStr := v.(string)
	if !isStr || str == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(str), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) saveOpenPGPKeyStore(m map[string]string) error {
	blob, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{{Tag: mapi.PrOpenPGPKeyStore, Value: string(blob)}})
}

// ListOpenPGPKeys returns all stored recipient public keys keyed by lowercased address.
func (s *Store) ListOpenPGPKeys() (map[string]string, error) {
	return s.openpgpKeyStore()
}

// GetOpenPGPKey returns a stored recipient's ASCII-armored public key.
func (s *Store) GetOpenPGPKey(address string) (string, bool, error) {
	m, err := s.openpgpKeyStore()
	if err != nil {
		return "", false, err
	}
	key, ok := m[strings.ToLower(strings.TrimSpace(address))]
	return key, ok, nil
}

// SetOpenPGPKey stores (or replaces) a recipient's ASCII-armored public key
// under their normalized lowercased address.
func (s *Store) SetOpenPGPKey(address, armored string) error {
	m, err := s.openpgpKeyStore()
	if err != nil {
		return err
	}
	m[strings.ToLower(strings.TrimSpace(address))] = armored
	return s.saveOpenPGPKeyStore(m)
}

// DeleteOpenPGPKey removes a recipient's stored public key (a no-op if absent).
func (s *Store) DeleteOpenPGPKey(address string) error {
	m, err := s.openpgpKeyStore()
	if err != nil {
		return err
	}
	delete(m, strings.ToLower(strings.TrimSpace(address)))
	return s.saveOpenPGPKeyStore(m)
}
