package smime

import (
	"bytes"
	"strings"
)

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

func isPKCS7MimeType(mt string) bool {
	return mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime"
}

// IsOpaqueSigned reports whether raw is an application/pkcs7-mime message whose
// CMS payload is SignedData (RFC 5751 / 8551 opaque signature).
func IsOpaqueSigned(raw []byte) bool {
	canon := canonicalizeCRLF(raw)
	mt, params, err := topMediaType(canon)
	if err != nil || !isPKCS7MimeType(mt) {
		return false
	}
	stype := strings.ToLower(strings.TrimSpace(params["smime-type"]))
	if stype != "" {
		return stype == "signed-data"
	}
	before, body, ok := bytes.Cut(canon, []byte("\r\n\r\n"))
	if !ok && len(before) == 0 {
		return false
	}
	der, derr := decodeBase64Body(body)
	if derr != nil {
		return false
	}
	oid, oidOK := inspectCMSContentType(der)
	return oidOK && oid.Equal(oidCMSSignedData)
}

// IsSigned reports whether raw is an RFC 5751 S/MIME multipart/signed message or
// an opaque application/pkcs7-mime signed-data message (excluding OpenPGP).
func IsSigned(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	if err != nil {
		return false
	}
	if mt == "multipart/signed" {
		proto := strings.ToLower(strings.TrimSpace(params["protocol"]))
		return proto == "" || proto == "application/pkcs7-signature" || proto == "application/x-pkcs7-signature"
	}
	return IsOpaqueSigned(raw)
}

// IsOpenPGPSigned reports whether raw is an RFC 3156 OpenPGP/MIME signed
// message: multipart/signed with the application/pgp-signature protocol.
func IsOpenPGPSigned(raw []byte) bool {
	mt, params, err := topMediaType(canonicalizeCRLF(raw))
	return err == nil && mt == "multipart/signed" &&
		strings.EqualFold(strings.TrimSpace(params["protocol"]), "application/pgp-signature")
}

// IsEncrypted reports whether raw is an RFC 5751/8551 application/pkcs7-mime
// enveloped-data or authEnveloped-data message (excluding opaque signed-data).
func IsEncrypted(raw []byte) bool {
	mt := mediaType(raw)
	return isPKCS7MimeType(mt) && !IsOpaqueSigned(raw)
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
