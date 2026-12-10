package smime

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
)

var (
	oidCMSData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidCMSSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCMSAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
	oidRSAEncryption        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAOAEP              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1                 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}
	oidSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidAES128GCM            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}
	oidAES192GCM            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 26}
	oidAES256GCM            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}
)

const (
	gcmDefaultNonceLen = 12
	gcmDefaultTagLen   = 16
	aes256KeyLen       = 32
)

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsIssuerAndSerial struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

type cmsKeyTransRecipientInfo struct {
	Version                int
	Rid                    asn1.RawValue
	KeyEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedKey           []byte
}

type cmsEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"optional,tag:0"`
}

type cmsGCMParameters struct {
	Nonce  []byte
	ICVLen int `asn1:"optional,default:12"`
}

type cmsOAEPParams struct {
	HashFunc    pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	MaskGenFunc pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
	PSourceFunc pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:2"`
}

func inspectCMSContentType(der []byte) (asn1.ObjectIdentifier, bool) {
	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) > 0 || len(ci.ContentType) == 0 {
		return nil, false
	}
	return ci.ContentType, true
}

func encryptAuthEnvelopedGCM(plaintext []byte, recipients []*x509.Certificate) ([]byte, error) {
	cek := make([]byte, aes256KeyLen)
	nonce := make([]byte, gcmDefaultNonceLen)
	if err := fillRandom(cek); err != nil {
		return nil, err
	}
	if err := fillRandom(nonce); err != nil {
		return nil, err
	}
	ciphertext, tag, err := sealAESGCM(cek, nonce, gcmDefaultTagLen, plaintext, nil)
	if err != nil {
		return nil, err
	}
	recipsDER, err := buildRecipientInfos(cek, recipients)
	if err != nil {
		return nil, err
	}
	gcmParamDER, err := asn1.Marshal(cmsGCMParameters{Nonce: nonce, ICVLen: gcmDefaultTagLen})
	if err != nil {
		return nil, err
	}
	authEncDER, err := buildAuthEnvelopedSequence(recipsDER, gcmParamDER, ciphertext, tag)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authEncDER},
	})
}

func fillRandom(dst []byte) error {
	n, err := rand.Read(dst)
	if err != nil {
		return err
	}
	if n != len(dst) {
		return errors.New("smime: short random read")
	}
	return nil
}

func sealAESGCM(key, nonce []byte, tagLen int, plaintext, aad []byte) (ct, tag []byte, err error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithTagSize(blk, tagLen)
	if err != nil {
		return nil, nil, err
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)
	split := len(sealed) - tagLen
	return sealed[:split], sealed[split:], nil
}

func buildRecipientInfos(cek []byte, recipients []*x509.Certificate) ([]byte, error) {
	var body []byte
	for _, cert := range recipients {
		ktri, err := buildKeyTransRecipient(cek, cert)
		if err != nil {
			return nil, err
		}
		raw, err := asn1.Marshal(ktri)
		if err != nil {
			return nil, err
		}
		body = append(body, raw...)
	}
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: body})
}

func buildKeyTransRecipient(cek []byte, cert *x509.Certificate) (cmsKeyTransRecipientInfo, error) {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return cmsKeyTransRecipientInfo{}, errors.New("smime: recipient certificate does not hold an RSA public key")
	}
	wrapped, alg, err := encryptCEKOAEPSHA256(pub, cek)
	if err != nil {
		return cmsKeyTransRecipientInfo{}, err
	}
	ias := cmsIssuerAndSerial{
		IssuerName:   asn1.RawValue{FullBytes: cert.RawIssuer},
		SerialNumber: cert.SerialNumber,
	}
	iasDER, err := asn1.Marshal(ias)
	if err != nil {
		return cmsKeyTransRecipientInfo{}, err
	}
	return cmsKeyTransRecipientInfo{
		Version:                0,
		Rid:                    asn1.RawValue{FullBytes: iasDER},
		KeyEncryptionAlgorithm: alg,
		EncryptedKey:           wrapped,
	}, nil
}

func encryptCEKOAEPSHA256(pub *rsa.PublicKey, cek []byte) ([]byte, pkix.AlgorithmIdentifier, error) {
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, cek, nil)
	if err != nil {
		return nil, pkix.AlgorithmIdentifier{}, err
	}
	sha256Alg := pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}
	sha256DER, err := asn1.Marshal(sha256Alg)
	if err != nil {
		return nil, pkix.AlgorithmIdentifier{}, err
	}
	mgfAlg := pkix.AlgorithmIdentifier{
		Algorithm:  oidMGF1,
		Parameters: asn1.RawValue{FullBytes: sha256DER},
	}
	params := cmsOAEPParams{
		HashFunc:    sha256Alg,
		MaskGenFunc: mgfAlg,
		PSourceFunc: pkix.AlgorithmIdentifier{Algorithm: oidPSpecified, Parameters: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: []byte{}}},
	}
	paramsDER, err := asn1.Marshal(params)
	if err != nil {
		return nil, pkix.AlgorithmIdentifier{}, err
	}
	return ct, pkix.AlgorithmIdentifier{Algorithm: oidRSAOAEP, Parameters: asn1.RawValue{FullBytes: paramsDER}}, nil
}

func buildAuthEnvelopedSequence(recipsDER, gcmParamDER, ciphertext, tag []byte) ([]byte, error) {
	verDER, err := asn1.Marshal(0)
	if err != nil {
		return nil, err
	}
	eci := cmsEncryptedContentInfo{
		ContentType: oidCMSData,
		ContentEncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256GCM,
			Parameters: asn1.RawValue{FullBytes: gcmParamDER},
		},
		EncryptedContent: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ciphertext},
	}
	eciDER, err := asn1.Marshal(eci)
	if err != nil {
		return nil, err
	}
	macDER, err := asn1.Marshal(tag)
	if err != nil {
		return nil, err
	}
	var seq []byte
	seq = append(seq, verDER...)
	seq = append(seq, recipsDER...)
	seq = append(seq, eciDER...)
	seq = append(seq, macDER...)
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: seq})
}

func decryptAuthEnvelopedDER(der []byte, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, ErrUndecryptable
	}
	parsed, err := unmarshalAuthEnvelopedContent(der)
	if err != nil {
		return nil, ErrUndecryptable
	}
	cek, err := unwrapRecipientCEK(parsed.recipientInfos, cert, key)
	if err != nil {
		return nil, ErrUndecryptable
	}
	return decryptAuthEnvelopedPayload(cek, parsed)
}

func unmarshalAuthEnvelopedContent(der []byte) (authEnvelopedFields, error) {
	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil || len(rest) > 0 || !ci.ContentType.Equal(oidCMSAuthEnvelopedData) {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	return parseAuthEnvelopedFields(ci.Content.Bytes)
}

func decryptAuthEnvelopedPayload(cek []byte, parsed authEnvelopedFields) ([]byte, error) {
	keyLen, nonce, icvLen, err := extractGCMConfig(parsed.encContentInfo.ContentEncryptionAlgorithm)
	if err != nil || len(cek) != keyLen || len(parsed.mac) != icvLen {
		return nil, ErrUndecryptable
	}
	return openAESGCM(cek, nonce, parsed.encContentInfo.EncryptedContent.Bytes, parsed.mac, parsed.aad)
}

type authEnvelopedFields struct {
	recipientInfos asn1.RawValue
	encContentInfo cmsEncryptedContentInfo
	aad            []byte
	mac            []byte
}

func parseAuthEnvelopedFields(raw []byte) (authEnvelopedFields, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &seq); err != nil || len(rest) > 0 || seq.Tag != asn1.TagSequence {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	cur := seq.Bytes
	var ver int
	var err error
	if cur, err = asn1.Unmarshal(cur, &ver); err != nil {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	cur = skipOptionalContextTag(cur, 0)
	var recips asn1.RawValue
	if cur, err = asn1.Unmarshal(cur, &recips); err != nil || recips.Tag != asn1.TagSet {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	var eci cmsEncryptedContentInfo
	if cur, err = asn1.Unmarshal(cur, &eci); err != nil {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	cur, aad, err := parseOptionalAuthAttrsAAD(cur)
	if err != nil {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	mac, err := unmarshalAuthEnvelopedMAC(cur)
	if err != nil {
		return authEnvelopedFields{}, ErrUndecryptable
	}
	return authEnvelopedFields{recipientInfos: recips, encContentInfo: eci, aad: aad, mac: mac}, nil
}

func unmarshalAuthEnvelopedMAC(cur []byte) ([]byte, error) {
	var mac []byte
	rest, err := asn1.Unmarshal(cur, &mac)
	if err != nil {
		return nil, ErrUndecryptable
	}
	if len(rest) > 0 && len(skipOptionalContextTag(rest, 2)) > 0 {
		return nil, ErrUndecryptable
	}
	return mac, nil
}

func skipOptionalContextTag(cur []byte, tag int) []byte {
	var next asn1.RawValue
	if rest, err := asn1.Unmarshal(cur, &next); err == nil && next.Class == asn1.ClassContextSpecific && next.Tag == tag {
		return rest
	}
	return cur
}

func parseOptionalAuthAttrsAAD(cur []byte) ([]byte, []byte, error) {
	var next asn1.RawValue
	rest, err := asn1.Unmarshal(cur, &next)
	if err != nil {
		return nil, nil, err
	}
	if next.Class != asn1.ClassContextSpecific || next.Tag != 1 {
		return cur, nil, nil
	}
	// RFC 5083 §2.2: AAD encodes authAttrs with Universal SET OF tag (0x31).
	aad, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: next.Bytes})
	if err != nil {
		return nil, nil, err
	}
	return rest, aad, nil
}

func unwrapRecipientCEK(recipsSet asn1.RawValue, cert *x509.Certificate, key crypto.PrivateKey) ([]byte, error) {
	dec, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, ErrUndecryptable
	}
	cur := recipsSet.Bytes
	for len(cur) > 0 {
		var el asn1.RawValue
		var err error
		cur, err = asn1.Unmarshal(cur, &el)
		if err != nil {
			return nil, ErrUndecryptable
		}
		if el.Class != asn1.ClassUniversal || el.Tag != asn1.TagSequence {
			continue
		}
		var ktri cmsKeyTransRecipientInfo
		rest, err := asn1.Unmarshal(el.FullBytes, &ktri)
		if err != nil || len(rest) > 0 {
			continue
		}
		if !recipientMatchesCert(ktri.Rid, cert) {
			continue
		}
		if cek, err := decryptKeyTrans(dec, ktri); err == nil {
			return cek, nil
		}
	}
	return nil, ErrUndecryptable
}

func recipientMatchesCert(rid asn1.RawValue, cert *x509.Certificate) bool {
	if rid.Class == asn1.ClassContextSpecific && rid.Tag == 0 {
		return len(cert.SubjectKeyId) > 0 && bytes.Equal(rid.Bytes, cert.SubjectKeyId)
	}
	var ias cmsIssuerAndSerial
	if rest, err := asn1.Unmarshal(rid.FullBytes, &ias); err != nil || len(rest) > 0 || ias.SerialNumber == nil {
		return false
	}
	return bytes.Equal(ias.IssuerName.FullBytes, cert.RawIssuer) && ias.SerialNumber.Cmp(cert.SerialNumber) == 0
}

func decryptKeyTrans(dec crypto.Decrypter, ktri cmsKeyTransRecipientInfo) ([]byte, error) {
	alg := ktri.KeyEncryptionAlgorithm.Algorithm
	if alg.Equal(oidRSAEncryption) {
		return dec.Decrypt(rand.Reader, ktri.EncryptedKey, nil)
	}
	if alg.Equal(oidRSAOAEP) {
		h := oaepHashFromParams(ktri.KeyEncryptionAlgorithm.Parameters.FullBytes)
		return dec.Decrypt(rand.Reader, ktri.EncryptedKey, &rsa.OAEPOptions{Hash: h})
	}
	return nil, ErrUndecryptable
}

func oaepHashFromParams(raw []byte) crypto.Hash {
	if len(raw) == 0 {
		return crypto.SHA1
	}
	var params cmsOAEPParams
	if rest, err := asn1.Unmarshal(raw, &params); err != nil || len(rest) > 0 || len(params.HashFunc.Algorithm) == 0 {
		return crypto.SHA1
	}
	switch {
	case params.HashFunc.Algorithm.Equal(oidSHA256):
		return crypto.SHA256
	case params.HashFunc.Algorithm.Equal(oidSHA384):
		return crypto.SHA384
	case params.HashFunc.Algorithm.Equal(oidSHA512):
		return crypto.SHA512
	default:
		return crypto.SHA1
	}
}

func extractGCMConfig(alg pkix.AlgorithmIdentifier) (keyLen int, nonce []byte, icvLen int, err error) {
	switch {
	case alg.Algorithm.Equal(oidAES128GCM):
		keyLen = 16
	case alg.Algorithm.Equal(oidAES192GCM):
		keyLen = 24
	case alg.Algorithm.Equal(oidAES256GCM):
		keyLen = 32
	default:
		return 0, nil, 0, ErrUndecryptable
	}
	var gp cmsGCMParameters
	if rest, err := asn1.Unmarshal(alg.Parameters.FullBytes, &gp); err != nil || len(rest) > 0 || len(gp.Nonce) == 0 {
		return 0, nil, 0, ErrUndecryptable
	}
	icvLen = gp.ICVLen
	if icvLen == 0 {
		icvLen = 12
	}
	if icvLen < 12 || icvLen > 16 {
		return 0, nil, 0, ErrUndecryptable
	}
	return keyLen, gp.Nonce, icvLen, nil
}

func openAESGCM(cek, nonce, ciphertext, mac, aad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(cek)
	if err != nil {
		return nil, ErrUndecryptable
	}
	aead, err := cipher.NewGCMWithTagSize(blk, len(mac))
	if err != nil {
		return nil, ErrUndecryptable
	}
	combined := make([]byte, len(ciphertext)+len(mac))
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], mac)
	plain, err := aead.Open(nil, nonce, combined, aad)
	if err != nil {
		return nil, ErrUndecryptable
	}
	return plain, nil
}
