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
	Mode             string `json:"mode,omitempty"`
	PublicKey        string `json:"publicKey"`
	PrivateKey       string `json:"privateKey,omitempty"`
	Vault            []byte `json:"vault,omitempty"`
	Revocation       string `json:"revocation,omitempty"`
	AutocryptEnabled *bool  `json:"autocryptEnabled,omitempty"`
	PreferEncrypt    string `json:"preferEncrypt,omitempty"`
}

// IsAutocryptEnabled reports whether Autocrypt headers should be emitted for
// this identity (defaults to true when unset, per Autocrypt Level 1.1).
func (id OpenPGPIdentity) IsAutocryptEnabled() bool {
	return id.AutocryptEnabled == nil || *id.AutocryptEnabled
}

// EffectivePreferEncrypt returns "mutual" when opted in, else "nopreference".
func (id OpenPGPIdentity) EffectivePreferEncrypt() string {
	if strings.EqualFold(strings.TrimSpace(id.PreferEncrypt), "mutual") {
		return "mutual"
	}
	return "nopreference"
}

// AutocryptPeerState stores per-peer Autocrypt Level 1.1 state separately from
// the user's explicit keyring (direct header fields and gossip fields stay distinct).
type AutocryptPeerState struct {
	Addr               string `json:"addr"`
	AutocryptTimestamp int64  `json:"autocryptTimestamp,omitempty"`
	LastSeen           int64  `json:"lastSeen,omitempty"`
	PublicKey          string `json:"publicKey,omitempty"`
	PreferEncrypt      string `json:"preferEncrypt,omitempty"`
	GossipTimestamp    int64  `json:"gossipTimestamp,omitempty"`
	GossipKey          string `json:"gossipKey,omitempty"`
}

// SetOpenPGPIdentity stores the user's OpenPGP identity on the store root,
// replacing any previous identity.
func (s *Store) SetOpenPGPIdentity(id OpenPGPIdentity) error {
	// #nosec G117 -- persists the user's OpenPGP identity into the mailbox store root, not an HTTP response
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

func (s *Store) autocryptPeerStore() (map[string]AutocryptPeerState, error) {
	props, err := s.GetStoreProperties(mapi.PrAutocryptPeers)
	if err != nil {
		return nil, err
	}
	out := map[string]AutocryptPeerState{}
	v, ok := props.Get(mapi.PrAutocryptPeers)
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

func (s *Store) saveAutocryptPeerStore(m map[string]AutocryptPeerState) error {
	blob, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.SetStoreProperties(mapi.PropertyValues{{Tag: mapi.PrAutocryptPeers, Value: string(blob)}})
}

// ListAutocryptPeers returns all stored Autocrypt Level 1.1 peer records keyed by lowercased address.
func (s *Store) ListAutocryptPeers() (map[string]AutocryptPeerState, error) {
	return s.autocryptPeerStore()
}

// GetAutocryptPeer returns the Autocrypt peer record for address.
func (s *Store) GetAutocryptPeer(address string) (AutocryptPeerState, bool, error) {
	m, err := s.autocryptPeerStore()
	if err != nil {
		return AutocryptPeerState{}, false, err
	}
	st, ok := m[strings.ToLower(strings.TrimSpace(address))]
	return st, ok, nil
}

// SetAutocryptPeer stores or replaces the Autocrypt peer record for st.Addr.
func (s *Store) SetAutocryptPeer(state AutocryptPeerState) error {
	addr := strings.ToLower(strings.TrimSpace(state.Addr))
	if addr == "" {
		return nil
	}
	state.Addr = addr
	m, err := s.autocryptPeerStore()
	if err != nil {
		return err
	}
	m[addr] = state
	return s.saveAutocryptPeerStore(m)
}

// DeleteAutocryptPeer removes an Autocrypt peer record (a no-op if absent).
func (s *Store) DeleteAutocryptPeer(address string) error {
	m, err := s.autocryptPeerStore()
	if err != nil {
		return err
	}
	delete(m, strings.ToLower(strings.TrimSpace(address)))
	return s.saveAutocryptPeerStore(m)
}
