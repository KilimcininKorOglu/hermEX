package webmailapi

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/smime"
)

// Server-mode S/MIME: when a user keeps their key on the server (Mode "server"),
// the server signs/encrypts outbound mail and decrypts/verifies inbound mail with
// it, the key encrypted at rest under a server-derived password. Browser-mode
// users do all of this in the browser and the server never holds their key.

// smimeStatus describes a received message's S/MIME state for the reader.
type smimeStatus struct {
	Signed    bool
	Encrypted bool
	Verified  bool
	SignedBy  string
}

// smimeP12Password derives the at-rest PKCS#12 password for one mailbox, so a
// server-mode key is never stored in plaintext. The mailbox's own store GUID goes
// into the derivation: without it every identity in the deployment shares one
// password, and a single container that leaks together with the server secret
// opens all of them.
func smimeP12Password(secret []byte, mailboxGUID mapi.GUID) string {
	return base64.RawURLEncoding.EncodeToString(macSHA256(secret, []byte("smime-p12-at-rest-v2"), []byte(mailboxGUID.String())))
}

// legacySmimeP12Password is the deployment-wide password identities uploaded
// before the per-mailbox derivation were stored under. It is only ever tried
// after the current one fails, and a container it opens is rewritten under the
// current one, so the migration happens on first use with nothing to run.
func legacySmimeP12Password(secret []byte) string {
	return base64.RawURLEncoding.EncodeToString(macSHA256(secret, []byte("smime-p12-at-rest-v1")))
}

// smimeStorePassword returns the at-rest password for the store's mailbox.
func smimeStorePassword(st *objectstore.Store, secret []byte) (string, error) {
	guid, err := st.StoreGUID()
	if err != nil {
		return "", err
	}
	return smimeP12Password(secret, guid), nil
}

// unlockSmimeIdentity returns a server-mode caller's stored key and certificate,
// or ok=false when the mode is not server or it cannot be decrypted.
func unlockSmimeIdentity(st *objectstore.Store, secret []byte) (crypto.PrivateKey, *x509.Certificate, bool) {
	id, ok, err := st.GetSmimeIdentity()
	if err != nil || !ok || id.Mode != "server" || len(id.P12) == 0 {
		return nil, nil, false
	}
	password, err := smimeStorePassword(st, secret)
	if err != nil {
		return nil, nil, false
	}
	if key, cert, err := smime.ParseIdentity(id.P12, password); err == nil {
		return key, cert, true
	}
	// An identity stored before the per-mailbox derivation still opens under the
	// old deployment-wide password. Rewrite it under the current one on the way
	// out, so it is migrated the first time its owner signs or reads a message.
	key, cert, err := smime.ParseIdentity(id.P12, legacySmimeP12Password(secret))
	if err != nil {
		return nil, nil, false
	}
	// The key is already open, so a failed migration does not refuse its owner;
	// it is recorded, and the next use tries the rewrite again.
	reP12, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err == nil {
		err = st.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "server", Cert: cert.Raw, P12: reP12})
	}
	if err != nil {
		logError("smime-migrate", err, logging.Fields{})
	}
	return key, cert, true
}

// isServerMode reports whether the store's owner keeps their S/MIME key server-side.
func isServerMode(st *objectstore.Store) bool {
	id, ok, err := st.GetSmimeIdentity()
	return err == nil && ok && id.Mode == "server"
}

// recipientCert resolves a recipient's published public certificate (any user's
// published cert is readable, as it is meant for encrypting to them).
func (s *Server) recipientCert(addr string) (*x509.Certificate, bool) {
	der, ok := s.publishedCert(addr)
	if !ok {
		return nil, false
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false
	}
	return cert, true
}

// applySmime signs and/or encrypts a built message for a server-mode sender. The
// identity headers are split off and re-attached around the S/MIME entity.
func (s *Server) applySmime(mailbox string, raw []byte, recipients []string, sign, encrypt bool) ([]byte, error) {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return nil, errors.New("mailbox unavailable")
	}
	defer closeStore(st)
	identity, inner := splitForSmime(raw)
	if sign {
		key, cert, ok := unlockSmimeIdentity(st, s.secret)
		if !ok {
			return nil, errors.New("no server-side S/MIME identity is set up")
		}
		signed, err := smime.Sign(inner, cert, key)
		if err != nil {
			return nil, fmt.Errorf("could not sign the message: %w", err)
		}
		if !encrypt {
			return append(identity, signed...), nil
		}
		inner = signed
	}
	certs := make([]*x509.Certificate, 0, len(recipients)+1)
	for _, addr := range recipients {
		cert, ok := s.recipientCert(strings.ToLower(strings.TrimSpace(addr)))
		if !ok {
			return nil, fmt.Errorf("no S/MIME certificate published for %s, so the message cannot be encrypted", addr)
		}
		certs = append(certs, cert)
	}
	// Encrypt to the sender's own certificate too, so the Sent copy stays readable.
	if _, ownCert, ok := unlockSmimeIdentity(st, s.secret); ok {
		certs = append(certs, ownCert)
	}
	env, err := smime.EncryptWithCipher(inner, certs, s.outboundSMIMECipher())
	if err != nil {
		return nil, fmt.Errorf("could not encrypt the message: %w", err)
	}
	return append(identity, env...), nil
}

func (s *Server) outboundSMIMECipher() string {
	if s != nil && s.SMIMECipher != nil {
		if c := strings.TrimSpace(s.SMIMECipher()); c != "" {
			return c
		}
	}
	return smime.CipherAES256GCM
}

// smimeOpen decrypts (with the server-mode reader's key) then verifies a received
// message, returning the inner content and its status. from is the message's own
// From address: the signature is attributed to it or to nobody.
func (s *Server) smimeOpen(st *objectstore.Store, raw []byte, from string) ([]byte, smimeStatus) {
	var status smimeStatus
	content := raw
	if smime.IsEncrypted(content) {
		status.Encrypted = true
		if key, cert, ok := unlockSmimeIdentity(st, s.secret); ok {
			if dec, err := smime.Decrypt(content, cert, key); err == nil {
				content = dec
			}
		}
	}
	if smime.IsSigned(content) {
		status.Signed = true
		status.Verified, status.SignedBy = s.smimeStatusFor(content, from)
		if smime.IsOpaqueSigned(content) {
			if sig, err := smime.Verify(content); err == nil && len(sig.Content) > 0 {
				content = sig.Content
			}
		}
	}
	return content, status
}

// splitForSmime divides an RFC 5322 message into its identity headers (stays on
// the outer message) and the inner MIME entity (signed or encrypted).
// MIME-Version is dropped from both: the S/MIME wrapper emits its own.
func splitForSmime(raw []byte) (identityHeaders, innerEntity []byte) {
	hdr, body, found := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !found {
		return raw, nil
	}
	var ident, content []byte
	for _, line := range splitHeaderLines(hdr) {
		name := strings.ToLower(headerName(line))
		switch {
		case name == "mime-version":
		case strings.HasPrefix(name, "content-"):
			content = append(append(content, line...), '\r', '\n')
		default:
			ident = append(append(ident, line...), '\r', '\n')
		}
	}
	content = append(append(content, '\r', '\n'), body...)
	return ident, content
}

// splitHeaderLines splits a CRLF header block into logical headers, keeping each
// folded continuation joined to its header line.
func splitHeaderLines(hdr []byte) [][]byte {
	lines := strings.Split(string(hdr), "\r\n")
	var out [][]byte
	for _, l := range lines {
		if l != "" && (l[0] == ' ' || l[0] == '\t') && len(out) > 0 {
			out[len(out)-1] = append(out[len(out)-1], append([]byte("\r\n"), l...)...)
			continue
		}
		out = append(out, []byte(l))
	}
	return out
}

// headerName returns the field name of a header line (the text before the colon).
func headerName(line []byte) string {
	name, _, found := bytes.Cut(line, []byte{':'})
	if !found {
		return ""
	}
	return string(bytes.TrimSpace(name))
}
