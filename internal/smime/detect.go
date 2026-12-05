package smime

import "strings"

// mediaType returns the top-level media type of a MIME message, canonicalizing
// line endings first so a message framed with bare LF (as some agents emit) is
// still classified. It returns "" when there is no parseable Content-Type.
func mediaType(raw []byte) string {
	mt, _, err := topMediaType(canonicalizeCRLF(raw))
	if err != nil {
		return ""
	}
	return mt
}

// IsSigned reports whether raw is an RFC 5751 S/MIME multipart/signed message
// (explicitly excluding OpenPGP multipart/signed messages).
func IsSigned(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	if err != nil || mt != "multipart/signed" {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(params["protocol"]))
	return proto == "" || proto == "application/pkcs7-signature" || proto == "application/x-pkcs7-signature"
}

// IsOpenPGPSigned reports whether raw is an RFC 3156 OpenPGP/MIME signed
// message: multipart/signed with the application/pgp-signature protocol.
func IsOpenPGPSigned(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	return err == nil && mt == "multipart/signed" &&
		strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-signature")
}

// IsEncrypted reports whether raw is an RFC 5751 application/pkcs7-mime message
// (typically enveloped-data; the legacy application/x-pkcs7-mime spelling is
// included).
func IsEncrypted(raw []byte) bool {
	mt := mediaType(raw)
	return mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime"
}

// IsOpenPGPEncrypted reports whether raw is an OpenPGP/MIME encrypted message
// (RFC 3156 section 4): multipart/encrypted with the application/pgp-encrypted
// protocol.
func IsOpenPGPEncrypted(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	return err == nil && mt == "multipart/encrypted" &&
		strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-encrypted")
}

// IsSMIME reports whether raw is a signed or encrypted message, S/MIME or
// OpenPGP. These are the messages whose original bytes must be preserved
// verbatim, because re-synthesizing the MIME tree would invalidate the
// signature or mangle the envelope.
func IsSMIME(raw []byte) bool {
	return IsSigned(raw) || IsOpenPGPSigned(raw) || IsEncrypted(raw) || IsOpenPGPEncrypted(raw)
}
