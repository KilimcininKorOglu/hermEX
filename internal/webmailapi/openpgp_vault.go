package webmailapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"

	"hermex/internal/logging"
)

// The OpenPGP vault is a browser-mode identity sealed client-side under the
// user's password (PBKDF2-SHA256 + AES-256-GCM, WebCrypto). The server persists
// the ciphertext envelope in the mailbox store so the user can unlock their
// OpenPGP identity across browsers without ever sending the plaintext key.
const (
	openpgpVaultMaxCiphertext = 128 << 10 // 128 KiB covers RSA-4096 private keys + revocation
)

var errBadOpenPGPVault = errors.New("webmailapi: invalid OpenPGP key vault")

func validOpenPGPVault(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env vaultEnvelope
	if err := dec.Decode(&env); err != nil {
		return nil, errBadOpenPGPVault
	}
	if env.V != 1 || env.KDF != "PBKDF2-SHA256" || env.Iter < vaultMinIterations || env.Iter > vaultMaxIterations {
		return nil, errBadOpenPGPVault
	}
	if decodedLen(env.Salt) != 16 || decodedLen(env.IV) != 12 {
		return nil, errBadOpenPGPVault
	}
	if n := decodedLen(env.CT); n <= 0 || n > openpgpVaultMaxCiphertext {
		return nil, errBadOpenPGPVault
	}
	return json.Marshal(env)
}

// handleGetOpenPGPVault returns the caller's sealed OpenPGP key vault, or 404
// when none is stored on the server.
func (s *Server) handleGetOpenPGPVault(w http.ResponseWriter, r *http.Request) {
	st, c, ok := s.openStoreSession(w, r)
	if !ok {
		return
	}
	defer closeStore(st)
	w.Header().Set("Cache-Control", "no-store")
	id, found, err := st.GetOpenPGPIdentity()
	if err != nil {
		logError("openpgp-vault", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "mailbox unavailable"})
		return
	}
	if !found || len(id.Vault) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no stored key"})
		return
	}
	writeJSON(w, http.StatusOK, json.RawMessage(id.Vault))
}
