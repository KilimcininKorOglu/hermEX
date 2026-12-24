package webmailapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	pgplib "hermex/internal/openpgp"
)

type openpgpStatus struct {
	Signed         bool
	Encrypted      bool
	Verified       bool
	SignedBy       string
	KeyFingerprint string
	Inline         bool
}

func openpgpAtRestPassword(secret []byte, mailboxGUID mapi.GUID) string {
	return base64.RawURLEncoding.EncodeToString(
		macSHA256(secret, []byte("openpgp-key-at-rest-v1"), []byte(mailboxGUID.String())),
	)
}

func openpgpStorePassword(st *objectstore.Store, secret []byte) (string, error) {
	guid, err := st.StoreGUID()
	if err != nil {
		return "", err
	}
	return openpgpAtRestPassword(secret, guid), nil
}

func unlockOpenPGPIdentity(st *objectstore.Store, secret []byte) (*openpgp.Entity, bool) {
	id, ok, err := st.GetOpenPGPIdentity()
	if err != nil || !ok || id.Mode != "server" || id.PrivateKey == "" {
		return nil, false
	}
	password, err := openpgpStorePassword(st, secret)
	if err != nil {
		return nil, false
	}
	ent, info, err := pgplib.ParsePrivateKey(id.PrivateKey, password)
	if err != nil || info.Fingerprint == "" {
		return nil, false
	}
	return ent, true
}

func isOpenPGPServerMode(st *objectstore.Store) bool {
	id, ok, err := st.GetOpenPGPIdentity()
	return err == nil && ok && id.Mode == "server"
}

func (s *Server) collectEncryptKeys(st *objectstore.Store, recipients []string) ([]*openpgp.Entity, error) {
	keys := make([]*openpgp.Entity, 0, len(recipients)+1)
	seen := map[string]bool{}
	for _, addr := range recipients {
		armored, ok := s.resolveRecipientOpenPGPKey(st, addr)
		if !ok {
			return nil, fmt.Errorf("no OpenPGP public key found for %s", addr)
		}
		ent, info, err := pgplib.ParsePublicKey(armored)
		if err != nil || info.Revoked {
			return nil, fmt.Errorf("unusable OpenPGP public key for %s", addr)
		}
		if !seen[info.Fingerprint] {
			seen[info.Fingerprint] = true
			keys = append(keys, ent)
		}
	}
	if own, hasOwn := unlockOpenPGPIdentity(st, s.secret); hasOwn {
		info := pgplib.InspectEntity(own)
		if !seen[info.Fingerprint] {
			keys = append(keys, own)
		}
	}
	return keys, nil
}

func (s *Server) applyOpenPGP(mailbox string, raw []byte, recipients, gossipRecipients []string, sign, encrypt bool) ([]byte, error) {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return nil, errors.New("mailbox unavailable")
	}
	defer closeStore(st)
	identity, inner := splitForSmime(raw)
	if encrypt && len(gossipRecipients) >= 2 {
		inner = s.injectAutocryptGossipHeaders(st, inner, gossipRecipients)
	}
	if sign && encrypt {
		return s.applyOpenPGPSignAndEncrypt(st, identity, inner, recipients)
	}
	if sign {
		return s.applyOpenPGPSignOnly(st, identity, inner)
	}
	keys, err := s.collectEncryptKeys(st, recipients)
	if err != nil {
		return nil, err
	}
	enc, err := pgplib.Encrypt(inner, keys)
	if err != nil {
		return nil, err
	}
	return append(identity, enc...), nil
}

func (s *Server) applyOpenPGPSignOnly(st *objectstore.Store, identity, inner []byte) ([]byte, error) {
	signer, ok := unlockOpenPGPIdentity(st, s.secret)
	if !ok {
		return nil, errors.New("no server-side OpenPGP identity configured")
	}
	signed, err := pgplib.Sign(inner, signer)
	if err != nil {
		return nil, err
	}
	return append(identity, signed...), nil
}

func (s *Server) applyOpenPGPSignAndEncrypt(st *objectstore.Store, identity, inner []byte, recipients []string) ([]byte, error) {
	signer, ok := unlockOpenPGPIdentity(st, s.secret)
	if !ok {
		return nil, errors.New("no server-side OpenPGP identity configured")
	}
	keys, err := s.collectEncryptKeys(st, recipients)
	if err != nil {
		return nil, err
	}
	enc, err := pgplib.SignAndEncrypt(inner, signer, keys)
	if err != nil {
		return nil, err
	}
	return append(identity, enc...), nil
}

func (s *Server) verifyKeysForSender(st *objectstore.Store, from string) openpgp.EntityList {
	var list openpgp.EntityList
	if own, ok := unlockOpenPGPIdentity(st, s.secret); ok {
		list = append(list, own)
	}
	addr := strings.ToLower(strings.TrimSpace(from))
	if armored, ok := s.resolveRecipientOpenPGPKey(st, addr); ok {
		if ent, info, err := pgplib.ParsePublicKey(armored); err == nil && !info.Revoked {
			list = append(list, ent)
		}
	}
	return list
}

func (s *Server) openpgpOpen(st *objectstore.Store, raw []byte, from string) ([]byte, openpgpStatus) {
	verifyKeys := s.verifyKeysForSender(st, from)
	if pgplib.IsEncrypted(raw) || pgplib.IsInlineEncrypted(raw) {
		return s.openpgpDecryptAndVerify(st, raw, from, verifyKeys)
	}
	if pgplib.IsSigned(raw) || pgplib.IsInlineSigned(raw) {
		return raw, s.openpgpVerifyOnly(st, raw, from, verifyKeys)
	}
	return raw, openpgpStatus{}
}

func (s *Server) openpgpDecryptAndVerify(st *objectstore.Store, raw []byte, from string, verifyKeys openpgp.EntityList) ([]byte, openpgpStatus) {
	status := openpgpStatus{
		Encrypted: true,
		Inline:    pgplib.IsInlineEncrypted(raw),
	}
	ownKey, ok := unlockOpenPGPIdentity(st, s.secret)
	if !ok {
		return raw, status
	}
	dr, err := pgplib.Decrypt(raw, ownKey, verifyKeys)
	if err != nil {
		return raw, status
	}
	status.Signed = dr.Signed
	status.Inline = dr.Inline
	status.KeyFingerprint = dr.Fingerprint
	if dr.Signed {
		status.Verified = s.openpgpKeyTrustedFor(st, dr.Fingerprint, from)
		if len(dr.SignerEmails) > 0 {
			status.SignedBy = dr.SignerEmails[0]
		}
	}
	s.ingestDecryptedAutocryptGossip(st, raw, dr.Plaintext, time.Now().UTC())
	return dr.Plaintext, status
}

func (s *Server) openpgpVerifyOnly(st *objectstore.Store, raw []byte, from string, verifyKeys openpgp.EntityList) openpgpStatus {
	status := openpgpStatus{
		Signed: true,
		Inline: pgplib.IsInlineSigned(raw),
	}
	vr, err := pgplib.Verify(raw, verifyKeys)
	status.KeyFingerprint = vr.Fingerprint
	if err == nil && vr.Verified {
		status.Verified = s.openpgpKeyTrustedFor(st, vr.Fingerprint, from)
		if len(vr.SignerEmails) > 0 {
			status.SignedBy = vr.SignerEmails[0]
		}
	}
	return status
}
