package activesync

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/wbxml"
)

// ResolveRecipients certificate status and retrieval modes ([MS-ASCMD] 2.2.3.22,
// 2.2.3.101, 2.2.3.177.12).
const (
	rrCertRetrievalNone = 1
	rrCertRetrievalFull = 2
	rrCertRetrievalMini = 3

	rrCertStatusOK    = 1
	rrCertStatusNone  = 7
	rrCertStatusLimit = 8

	rrMaxCertificatesLimit = 9999
)

// smimeCertDirectory is the optional directory capability providing managed
// S/MIME certificates when a mailbox's own store holds no SmimeIdentity.
type smimeCertDirectory interface {
	GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error)
}

type certOpts struct {
	retrieval int
	maxCerts  int
	hasMax    bool
	invalid   bool
}

func (o certOpts) want() bool {
	return o.retrieval == rrCertRetrievalFull || o.retrieval == rrCertRetrievalMini
}

func parseCertOpts(options *wbxml.Node) certOpts {
	o := certOpts{retrieval: rrCertRetrievalNone}
	if options == nil {
		return o
	}
	if rn := options.Child(wbxml.RRCertificateRetrieval); rn != nil {
		n, err := strconv.Atoi(strings.TrimSpace(rn.Text))
		if err != nil || n < rrCertRetrievalNone || n > rrCertRetrievalMini {
			o.invalid = true
			return o
		}
		o.retrieval = n
	}
	if mn := options.Child(wbxml.RRMaxCertificates); mn != nil {
		n, err := strconv.ParseUint(strings.TrimSpace(mn.Text), 10, 16)
		if err != nil || n > rrMaxCertificatesLimit {
			o.invalid = true
			return o
		}
		o.maxCerts = int(n)
		o.hasMax = true
	}
	return o
}

func certificatesNode(bridge *podbridge.Client, accounts directory.Accounts, m resolvedRecipient, copt certOpts, certsReturned *int, fail storeFail) *wbxml.Node {
	if !copt.want() {
		return nil
	}
	if m.contact {
		return certStatusNode(rrCertStatusNone, 0)
	}
	cert := lookupValidSMIMECert(bridge, accounts, m.entry, fail)
	if cert == nil {
		return certStatusNode(rrCertStatusNone, 0)
	}
	if copt.hasMax && *certsReturned >= copt.maxCerts {
		return certStatusNode(rrCertStatusLimit, 1)
	}
	*certsReturned++
	tag, payload := wbxml.RRCertificate, cert.Raw
	if copt.retrieval == rrCertRetrievalMini {
		tag = wbxml.RRMiniCertificate
		payload = buildMiniCert(cert)
	}
	return wbxml.Elem(wbxml.RRCertificates,
		wbxml.Str(wbxml.RRStatus, strconv.Itoa(rrCertStatusOK)),
		wbxml.Str(wbxml.RRCertificateCount, "1"),
		wbxml.Str(tag, base64.StdEncoding.EncodeToString(payload)),
	)
}

func certStatusNode(status, count int) *wbxml.Node {
	return wbxml.Elem(wbxml.RRCertificates,
		wbxml.Str(wbxml.RRStatus, strconv.Itoa(status)),
		wbxml.Str(wbxml.RRCertificateCount, strconv.Itoa(count)),
	)
}

func lookupValidSMIMECert(bridge *podbridge.Client, accounts directory.Accounts, e directory.GALEntry, fail storeFail) *x509.Certificate {
	der := recipientSMIMECertDER(bridge, accounts, e, fail)
	if len(der) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil
	}
	return cert
}

func recipientSMIMECertDER(bridge *podbridge.Client, accounts directory.Accounts, e directory.GALEntry, fail storeFail) []byte {
	if der, handled := remoteSMIMECertDER(bridge, e, fail); handled {
		return der
	}
	if der := localStoreSMIMECertDER(e.StorePath, fail); len(der) > 0 {
		return der
	}
	return directorySMIMECertDER(accounts, e.Address, fail)
}

func remoteSMIMECertDER(bridge *podbridge.Client, e directory.GALEntry, fail storeFail) ([]byte, bool) {
	if bridge == nil || e.Address == "" {
		return nil, false
	}
	nodeID, remote := bridge.ResolveUserRemote(e.Address)
	if !remote && e.Homeserver != 0 && !bridge.IsLocalNode(e.Homeserver) {
		nodeID, remote = e.Homeserver, true
	}
	if !remote {
		return nil, false
	}
	der, err := bridge.GetSmimeCert(context.Background(), nodeID, e.Address)
	if err != nil {
		fail("cert", err)
		return nil, true
	}
	return der, true
}

func localStoreSMIMECertDER(storePath string, fail storeFail) []byte {
	if storePath == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(storePath)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil
	}
	if err != nil {
		fail("cert", err)
		return nil
	}
	defer closeOrFail(st, "cert", fail)
	id, ok, err := st.GetSmimeIdentity()
	if err != nil {
		fail("cert", err)
		return nil
	}
	if !ok || len(id.Cert) == 0 {
		return nil
	}
	return id.Cert
}

func directorySMIMECertDER(accounts directory.Accounts, addr string, fail storeFail) []byte {
	dir, ok := accounts.(smimeCertDirectory)
	if !ok || addr == "" {
		return nil
	}
	rec, found, err := dir.GetSMIMEUserCertByUsername(addr)
	if err != nil {
		fail("cert-dir", err)
		return nil
	}
	if !found {
		return nil
	}
	return decodeActiveCertPEM(rec)
}

func decodeActiveCertPEM(rec directory.SMIMEUserCert) []byte {
	if rec.CertPEM == "" || (rec.Status != "" && rec.Status != "active") {
		return nil
	}
	block, rest := pem.Decode([]byte(rec.CertPEM))
	if block == nil || len(block.Bytes) == 0 {
		return nil
	}
	if tail := strings.TrimSpace(string(rest)); tail != "" && !strings.HasPrefix(tail, "-----BEGIN CERTIFICATE-----") {
		return nil
	}
	return block.Bytes
}

type miniCertValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type miniCert struct {
	Version      int
	SerialNumber *big.Int
	Issuer       asn1.RawValue
	Validity     miniCertValidity
	Subject      asn1.RawValue
	SubjectKey   asn1.RawValue
}

// buildMiniCert packs the essential X.509 identity, validity, and public key
// fields into a compact DER BLOB without signatures or extensions.
func buildMiniCert(cert *x509.Certificate) []byte {
	mc := miniCert{
		Version:      cert.Version,
		SerialNumber: cert.SerialNumber,
		Issuer:       asn1.RawValue{FullBytes: cert.RawIssuer},
		Validity:     miniCertValidity{NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC()},
		Subject:      asn1.RawValue{FullBytes: cert.RawSubject},
		SubjectKey:   asn1.RawValue{FullBytes: cert.RawSubjectPublicKeyInfo},
	}
	der, err := asn1.Marshal(mc)
	if err != nil {
		return cert.Raw
	}
	return der
}
