package openpgp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	stdmime "mime"
	"mime/quotedprintable"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

var (
	// ErrNotSigned indicates the message carries no OpenPGP signature.
	ErrNotSigned = errors.New("openpgp: not a signed message")
	// ErrNotEncrypted indicates the message is not OpenPGP-encrypted.
	ErrNotEncrypted = errors.New("openpgp: not an encrypted message")
	// ErrUndecryptable indicates ciphertext cannot be decrypted with available keys.
	ErrUndecryptable = errors.New("openpgp: message cannot be decrypted")
)

// VerifyResult reports the cryptographic result of verifying a signed message.
type VerifyResult struct {
	Verified     bool
	Inline       bool
	Fingerprint  string
	KeyID        string
	SignerEmails []string
	Content      []byte
}

// DecryptResult reports the result of decrypting an encrypted OpenPGP message
// and checking any combined or wrapped RFC 3156 signature.
type DecryptResult struct {
	Plaintext    []byte
	Inline       bool
	Signed       bool
	Verified     bool
	Fingerprint  string
	KeyID        string
	SignerEmails []string
}

func randomBoundary() (string, error) {
	var b [18]byte
	if n, err := rand.Read(b[:]); err != nil || n != len(b) {
		return "", errors.New("openpgp: boundary entropy failure")
	}
	return fmt.Sprintf("hermex-pgp-%x", b), nil
}

func canonicalizeCRLF(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
}

func cryptoConfig() *packet.Config {
	return &packet.Config{
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
	}
}

func headerValue(headerBlock []byte, name string) string {
	lines := strings.Split(string(headerBlock), "\r\n")
	want := strings.ToLower(name)
	for i := 0; i < len(lines); i++ {
		colon := strings.IndexByte(lines[i], ':')
		if colon < 0 || strings.ToLower(strings.TrimSpace(lines[i][:colon])) != want {
			continue
		}
		val := []string{lines[i][colon+1:]}
		for i+1 < len(lines) && len(lines[i+1]) > 0 && (lines[i+1][0] == ' ' || lines[i+1][0] == '\t') {
			i++
			val = append(val, lines[i])
		}
		return strings.TrimSpace(strings.Join(val, ""))
	}
	return ""
}

func topMediaType(raw []byte) (string, map[string]string, error) {
	headerBlock := raw
	if before, _, ok := bytes.Cut(raw, []byte("\r\n\r\n")); ok {
		headerBlock = before
	}
	ct := headerValue(headerBlock, "Content-Type")
	if ct == "" {
		return "", nil, errors.New("openpgp: missing Content-Type")
	}
	return stdmime.ParseMediaType(ct)
}

// IsSigned reports whether raw is an RFC 3156 PGP/MIME multipart/signed message.
func IsSigned(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	return err == nil && mt == "multipart/signed" &&
		strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-signature")
}

// IsEncrypted reports whether raw is an RFC 3156 PGP/MIME multipart/encrypted message.
func IsEncrypted(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	return err == nil && mt == "multipart/encrypted" &&
		strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-encrypted")
}

// IsInlineSigned reports whether raw contains an inline clearsigned PGP block
// outside an RFC 3156 PGP/MIME wrapper.
func IsInlineSigned(raw []byte) bool {
	if IsSigned(raw) || IsEncrypted(raw) {
		return false
	}
	text := extractInlineCandidate(raw)
	return bytes.Contains(text, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) &&
		bytes.Contains(text, []byte("-----BEGIN PGP SIGNATURE-----"))
}

// IsInlineEncrypted reports whether raw contains an inline armored PGP MESSAGE
// outside an RFC 3156 PGP/MIME wrapper.
func IsInlineEncrypted(raw []byte) bool {
	if IsSigned(raw) || IsEncrypted(raw) {
		return false
	}
	text := extractInlineCandidate(raw)
	return bytes.Contains(text, []byte("-----BEGIN PGP MESSAGE-----")) &&
		bytes.Contains(text, []byte("-----END PGP MESSAGE-----"))
}

// Sign wraps inner (complete MIME entity with CRLF) in an RFC 3156 section 5
// multipart/signed entity with an armored detached SHA-256 signature.
func Sign(inner []byte, signer *openpgp.Entity) ([]byte, error) {
	if signer == nil || signer.PrivateKey == nil || signer.PrivateKey.Encrypted {
		return nil, errors.New("openpgp: decrypted signing entity required")
	}
	content := canonicalizeCRLF(inner)
	var sigBuf bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sigBuf, signer, bytes.NewReader(content), cryptoConfig()); err != nil {
		return nil, fmt.Errorf("openpgp: detach sign: %w", err)
	}
	boundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	head := "Content-Type: multipart/signed; micalg=\"pgp-sha256\"; protocol=\"application/pgp-signature\"; boundary=\"" + boundary + "\"\r\n" +
		"MIME-Version: 1.0\r\n\r\n" +
		"This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n\r\n" +
		"--" + boundary + "\r\n"
	tail := "\r\n--" + boundary + "\r\n" +
		"Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n" +
		"Content-Description: OpenPGP digital signature\r\n" +
		"Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n" +
		string(canonicalizeCRLF(sigBuf.Bytes())) +
		"\r\n--" + boundary + "--\r\n"
	out := make([]byte, 0, len(head)+len(content)+len(tail))
	out = append(out, head...)
	out = append(out, content...)
	return append(out, tail...), nil
}

// Clearsign wraps body in an RFC 4880 Section 7 OpenPGP cleartext signature
// using SHA-256 and returns the armored document with CRLF line endings.
func Clearsign(body []byte, signer *openpgp.Entity) ([]byte, error) {
	if signer == nil || signer.PrivateKey == nil || signer.PrivateKey.Encrypted {
		return nil, errors.New("openpgp: decrypted signing entity required")
	}
	var buf bytes.Buffer
	w, err := clearsign.Encode(&buf, signer.PrivateKey, cryptoConfig())
	if err != nil {
		return nil, fmt.Errorf("openpgp: clearsign encode: %w", err)
	}
	if _, err := w.Write(canonicalizeCRLF(body)); err != nil {
		return nil, fmt.Errorf("openpgp: clearsign write: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("openpgp: clearsign close: %w", err)
	}
	return canonicalizeCRLF(buf.Bytes()), nil
}

// Encrypt enciphers inner into an RFC 3156 section 4 multipart/encrypted entity.
func Encrypt(inner []byte, recipients []*openpgp.Entity) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("openpgp: no recipient public keys")
	}
	plain := canonicalizeCRLF(inner)
	var armorBuf bytes.Buffer
	arm, err := armor.Encode(&armorBuf, openpgp.MessageType, nil)
	if err != nil {
		return nil, err
	}
	pt, err := openpgp.Encrypt(arm, recipients, nil, nil, cryptoConfig())
	if err != nil {
		return nil, fmt.Errorf("openpgp: encrypt: %w", err)
	}
	if _, err := pt.Write(plain); err != nil {
		return nil, err
	}
	if err := pt.Close(); err != nil {
		return nil, err
	}
	if err := arm.Close(); err != nil {
		return nil, err
	}
	boundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	msg := "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"" + boundary + "\"\r\n" +
		"MIME-Version: 1.0\r\n\r\n" +
		"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: application/pgp-encrypted\r\n" +
		"Content-Description: PGP/MIME version identification\r\n\r\n" +
		"Version: 1\r\n\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n" +
		"Content-Description: OpenPGP encrypted message\r\n" +
		"Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n" +
		string(canonicalizeCRLF(armorBuf.Bytes())) +
		"\r\n--" + boundary + "--\r\n"
	return []byte(msg), nil
}

// SignAndEncrypt signs inner first and then encrypts the signed MIME entity
// (RFC 3156 section 6.1).
func SignAndEncrypt(inner []byte, signer *openpgp.Entity, recipients []*openpgp.Entity) ([]byte, error) {
	signed, err := Sign(inner, signer)
	if err != nil {
		return nil, err
	}
	return Encrypt(signed, recipients)
}

// Verify checks either an RFC 3156 multipart/signed message or an inline
// clearsigned PGP message against keyring.
func Verify(raw []byte, keyring openpgp.EntityList) (VerifyResult, error) {
	norm := canonicalizeCRLF(raw)
	if IsSigned(norm) {
		return verifyMultipartSigned(norm, keyring)
	}
	if IsInlineSigned(raw) {
		return verifyInlineSigned(raw, keyring)
	}
	return VerifyResult{}, ErrNotSigned
}

func verifyMultipartSigned(raw []byte, keyring openpgp.EntityList) (VerifyResult, error) {
	mt, params, err := topMediaType(raw)
	if err != nil || mt != "multipart/signed" {
		return VerifyResult{}, ErrNotSigned
	}
	content, sigPart, err := splitMultipartTwo(raw, params["boundary"])
	if err != nil {
		return VerifyResult{}, err
	}
	sigBody := stripPartHeaders(sigPart)
	fp, keyID := extractDetachedIssuer(sigBody)
	signer, verErr := verifyDetachedSig(keyring, content, sigBody)
	if verErr != nil || signer == nil {
		return VerifyResult{Fingerprint: fp, KeyID: keyID, Content: content}, verErr
	}
	info := InspectEntity(signer)
	return VerifyResult{
		Verified:     true,
		Fingerprint:  info.Fingerprint,
		KeyID:        info.KeyID,
		SignerEmails: info.Emails,
		Content:      content,
	}, nil
}

func verifyDetachedSig(keyring openpgp.EntityList, content, sigBody []byte) (*openpgp.Entity, error) {
	if bytes.Contains(sigBody, []byte("-----BEGIN PGP")) {
		return openpgp.CheckArmoredDetachedSignature(keyring, bytes.NewReader(content), bytes.NewReader(sigBody), nil)
	}
	return openpgp.CheckDetachedSignature(keyring, bytes.NewReader(content), bytes.NewReader(sigBody), nil)
}

func decodeClearsignBlock(text []byte) (*clearsign.Block, error) {
	blk, rest := clearsign.Decode(text)
	if blk == nil {
		return nil, ErrNotSigned
	}
	if len(rest) > 0 && bytes.Equal(rest, text) {
		return nil, ErrNotSigned
	}
	return blk, nil
}

func verifyInlineSigned(raw []byte, keyring openpgp.EntityList) (VerifyResult, error) {
	text := extractInlineCandidate(raw)
	blk, err := decodeClearsignBlock(text)
	if err != nil {
		return VerifyResult{}, err
	}
	fp, keyID := issuerFromPacketReader(blk.ArmoredSignature.Body)
	// Re-decode so blk.ArmoredSignature.Body is unread for VerifySignature.
	blk, err = decodeClearsignBlock(text)
	if err != nil {
		return VerifyResult{}, err
	}
	signer, err := blk.VerifySignature(keyring, nil)
	if err != nil || signer == nil {
		return VerifyResult{Inline: true, Fingerprint: fp, KeyID: keyID, Content: blk.Plaintext}, err
	}
	info := InspectEntity(signer)
	return VerifyResult{
		Verified:     true,
		Inline:       true,
		Fingerprint:  info.Fingerprint,
		KeyID:        info.KeyID,
		SignerEmails: info.Emails,
		Content:      blk.Plaintext,
	}, nil
}

// Decrypt recovers plaintext from an RFC 3156 multipart/encrypted message or
// an inline PGP MESSAGE block using ownKey, and verifies any inner signature.
func Decrypt(raw []byte, ownKey *openpgp.Entity, verifyKeys openpgp.EntityList) (DecryptResult, error) {
	norm := canonicalizeCRLF(raw)
	if ownKey == nil {
		return DecryptResult{}, ErrUndecryptable
	}
	armored, inline, err := extractCipherArmor(norm, raw)
	if err != nil {
		return DecryptResult{}, err
	}
	block, err := armor.Decode(bytes.NewReader(armored))
	if err != nil {
		return DecryptResult{}, ErrUndecryptable
	}
	keyring := buildDecryptKeyring(ownKey, verifyKeys)
	md, err := openpgp.ReadMessage(block.Body, keyring, nil, nil)
	if err != nil {
		return DecryptResult{}, ErrUndecryptable
	}
	plain, err := io.ReadAll(md.UnverifiedBody)
	if err != nil || (md.IsSigned && md.SignatureError != nil && md.SignedBy != nil) {
		if err != nil {
			return DecryptResult{}, ErrUndecryptable
		}
	}
	res := DecryptResult{Plaintext: plain, Inline: inline}
	applyCombinedSigStatus(&res, md, verifyKeys)
	return res, nil
}

func buildDecryptKeyring(ownKey *openpgp.Entity, verifyKeys openpgp.EntityList) openpgp.EntityList {
	keyring := make(openpgp.EntityList, 0, 1+len(verifyKeys))
	keyring = append(keyring, ownKey)
	return append(keyring, verifyKeys...)
}

func applyCombinedSigStatus(res *DecryptResult, md *openpgp.MessageDetails, verifyKeys openpgp.EntityList) {
	if md.IsSigned {
		res.Signed = true
		if len(md.SignedByFingerprint) > 0 {
			res.Fingerprint = strings.ToUpper(hex.EncodeToString(md.SignedByFingerprint))
		}
		if md.SignedByKeyId != 0 {
			res.KeyID = fmt.Sprintf("%016X", md.SignedByKeyId)
		}
		if md.SignatureError == nil && md.SignedBy != nil && md.SignedBy.Entity != nil {
			info := InspectEntity(md.SignedBy.Entity)
			res.Verified = true
			res.Fingerprint = info.Fingerprint
			res.KeyID = info.KeyID
			res.SignerEmails = info.Emails
		}
		return
	}
	if IsSigned(res.Plaintext) {
		res.Signed = true
		ver, err := Verify(res.Plaintext, verifyKeys)
		res.Fingerprint = ver.Fingerprint
		res.KeyID = ver.KeyID
		if err == nil && ver.Verified {
			res.Verified = true
			res.SignerEmails = ver.SignerEmails
		}
	}
}

func extractCipherArmor(norm, raw []byte) ([]byte, bool, error) {
	if IsEncrypted(norm) {
		_, params, err := topMediaType(norm)
		if err != nil {
			return nil, false, ErrUndecryptable
		}
		_, encPart, err := splitMultipartTwo(norm, params["boundary"])
		if err != nil {
			return nil, false, ErrUndecryptable
		}
		body := stripPartHeaders(encPart)
		return trimToArmorBlock(body, "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----"), false, nil
	}
	if IsInlineEncrypted(raw) {
		cand := extractInlineCandidate(raw)
		blk := trimToArmorBlock(cand, "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----")
		if len(blk) == 0 {
			return nil, true, ErrUndecryptable
		}
		return blk, true, nil
	}
	return nil, false, ErrNotEncrypted
}

func trimToArmorBlock(data []byte, beginMarker, endMarker string) []byte {
	start := bytes.Index(data, []byte(beginMarker))
	if start < 0 {
		return nil
	}
	end := bytes.Index(data[start:], []byte(endMarker))
	if end < 0 {
		return nil
	}
	return data[start : start+end+len(endMarker)]
}

func splitMultipartTwo(raw []byte, boundary string) (part1, part2 []byte, err error) {
	if boundary == "" {
		return nil, nil, errors.New("openpgp: missing boundary")
	}
	delim := []byte("--" + boundary)
	open := bytes.Index(raw, delim)
	if open < 0 {
		return nil, nil, errors.New("openpgp: opening boundary not found")
	}
	nl := bytes.Index(raw[open:], []byte("\r\n"))
	if nl < 0 {
		return nil, nil, errors.New("openpgp: malformed first part")
	}
	p1Start := open + nl + 2
	sep := append([]byte("\r\n"), delim...)
	next := bytes.Index(raw[p1Start:], sep)
	if next < 0 {
		return nil, nil, errors.New("openpgp: second boundary not found")
	}
	p1 := raw[p1Start : p1Start+next]
	after := raw[p1Start+next+len(sep):]
	if !bytes.HasPrefix(after, []byte("\r\n")) {
		return nil, nil, errors.New("openpgp: malformed second boundary")
	}
	p2Start := after[2:]
	closeIdx := bytes.Index(p2Start, append(sep, []byte("--")...))
	if closeIdx < 0 {
		closeIdx = bytes.Index(p2Start, sep)
	}
	if closeIdx < 0 {
		return nil, nil, errors.New("openpgp: closing boundary not found")
	}
	return p1, p2Start[:closeIdx], nil
}

func stripPartHeaders(part []byte) []byte {
	if _, body, ok := bytes.Cut(part, []byte("\r\n\r\n")); ok {
		return body
	}
	return part
}

func extractDetachedIssuer(sigBody []byte) (fp, keyID string) {
	if bytes.Contains(sigBody, []byte("-----BEGIN PGP")) {
		blk, err := armor.Decode(bytes.NewReader(sigBody))
		if err != nil {
			return "", ""
		}
		return issuerFromPacketReader(blk.Body)
	}
	return issuerFromPacketReader(bytes.NewReader(sigBody))
}

func issuerFromPacketReader(r io.Reader) (fp, keyID string) {
	p, err := packet.NewReader(r).Next()
	if err != nil {
		return "", ""
	}
	sig, ok := p.(*packet.Signature)
	if !ok {
		return "", ""
	}
	if len(sig.IssuerFingerprint) > 0 {
		fp = strings.ToUpper(hex.EncodeToString(sig.IssuerFingerprint))
	}
	if sig.IssuerKeyId != nil {
		keyID = fmt.Sprintf("%016X", *sig.IssuerKeyId)
	}
	return fp, keyID
}

// extractInlineCandidate extracts readable body bytes from either a plain text
// RFC 5322 message or its first text/plain body section when framed as MIME.
func extractInlineCandidate(raw []byte) []byte {
	norm := canonicalizeCRLF(raw)
	if !bytes.Contains(norm, []byte("-----BEGIN PGP ")) {
		return nil
	}
	if bytes.HasPrefix(norm, []byte("-----BEGIN PGP ")) {
		return norm
	}
	mt, _, err := topMediaType(norm)
	if err == nil && strings.HasPrefix(mt, "text/") {
		return decodeEntityTransfer(norm)
	}
	_, body, ok := bytes.Cut(norm, []byte("\r\n\r\n"))
	if !ok {
		return norm
	}
	return decodeInlineFallback(norm, body)
}

func decodeEntityTransfer(entity []byte) []byte {
	head, body, ok := bytes.Cut(entity, []byte("\r\n\r\n"))
	if !ok {
		return entity
	}
	cte := strings.ToLower(strings.TrimSpace(headerValue(head, "Content-Transfer-Encoding")))
	if cte == "quoted-printable" {
		dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		if err == nil {
			return dec
		}
	}
	return body
}

func decodeInlineFallback(norm, body []byte) []byte {
	if bytes.Contains(body, []byte("-----BEGIN PGP ")) {
		return body
	}
	dec, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(norm)))
	if err == nil && bytes.Contains(dec, []byte("-----BEGIN PGP ")) {
		return dec
	}
	return norm
}
