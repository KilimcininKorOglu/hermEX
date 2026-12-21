package activesync

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

type certGALAccounts struct {
	directory.StaticAccounts
	certs map[string]directory.SMIMEUserCert
}

func (c certGALAccounts) GetSMIMEUserCertByUsername(username string) (directory.SMIMEUserCert, bool, error) {
	rec, ok := c.certs[username]
	return rec, ok, nil
}

func makeTestSMIMECertDER(t *testing.T, cn string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, "generate key", err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	mustNoErr(t, "create cert", err)
	return der
}

func certResolveReq(queries []string, retrieval, maxCerts string) *wbxml.Node {
	var opts []*wbxml.Node
	if retrieval != "" {
		opts = append(opts, wbxml.Str(wbxml.RRCertificateRetrieval, retrieval))
	}
	if maxCerts != "" {
		opts = append(opts, wbxml.Str(wbxml.RRMaxCertificates, maxCerts))
	}
	children := make([]*wbxml.Node, 0, len(queries)+1)
	for _, q := range queries {
		children = append(children, wbxml.Str(wbxml.RRTo, q))
	}
	children = append(children, wbxml.Elem(wbxml.RROptions, opts...))
	return wbxml.Elem(wbxml.RRResolveRecipients, children...)
}

// TestResolveRecipientsCertificatesFullMiniFallbackAndLimits covers full DER
// (mode 2), mini-certificate (mode 3), directory SMIMEUserCert fallback, expired
// cert rejection (Status 7), MaxCertificates cap (Status 8), ambiguous queries,
// and invalid options (Status 5) ([MS-ASCMD] 2.2.3.22, 2.2.3.101, 2.2.3.177.12).
func TestResolveRecipientsCertificatesFullMiniFallbackAndLimits(t *testing.T) {
	dirA := filepath.Join(t.TempDir(), "alice")
	dirB := filepath.Join(t.TempDir(), "bob")
	dirC := filepath.Join(t.TempDir(), "carol")
	for _, d := range []string{dirA, dirB, dirC} {
		st, err := objectstore.Open(d)
		mustNoErr(t, "open store", err)
		mustNoErr(t, "close store", st.Close())
	}
	validDER := makeTestSMIMECertDER(t, "alice@hermex.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	stA, err := objectstore.OpenExisting(dirA)
	mustNoErr(t, "open alice", err)
	mustNoErr(t, "set alice smime", stA.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "browser", Cert: validDER}))
	mustNoErr(t, "close alice", stA.Close())

	bobDER := makeTestSMIMECertDER(t, "bob@hermex.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	bobPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bobDER}))
	expiredDER := makeTestSMIMECertDER(t, "carol@hermex.test", time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	stC, err := objectstore.OpenExisting(dirC)
	mustNoErr(t, "open carol", err)
	mustNoErr(t, "set carol expired", stC.SetSmimeIdentity(objectstore.SmimeIdentity{Mode: "browser", Cert: expiredDER}))
	mustNoErr(t, "close carol", stC.Close())

	accs := certGALAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:            {Password: testPass, MailboxPath: dirA},
			"bob@hermex.test":   {Password: "pw", MailboxPath: dirB},
			"carol@hermex.test": {Password: "pw", MailboxPath: dirC},
		},
		certs: map[string]directory.SMIMEUserCert{
			"bob@hermex.test": {Username: "bob@hermex.test", Status: "active", CertPEM: bobPEM},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	// Mode 2: full DER cert from store, fallback from directory, expired rejected.
	_, root := postCommand(t, ts, "ResolveRecipients", certResolveReq([]string{"alice@hermex.test", "bob@hermex.test", "carol@hermex.test"}, "2", ""))
	aliceCert := responseFor(root, "alice@hermex.test").Child(wbxml.RRRecipient).Child(wbxml.RRCertificates)
	wantEq(t, "alice cert status", aliceCert.ChildText(wbxml.RRStatus), "1")
	wantEq(t, "alice cert DER", aliceCert.ChildText(wbxml.RRCertificate), base64.StdEncoding.EncodeToString(validDER))
	bobCert := responseFor(root, "bob@hermex.test").Child(wbxml.RRRecipient).Child(wbxml.RRCertificates)
	wantEq(t, "bob fallback status", bobCert.ChildText(wbxml.RRStatus), "1")
	wantEq(t, "bob cert DER", bobCert.ChildText(wbxml.RRCertificate), base64.StdEncoding.EncodeToString(bobDER))
	carolCert := responseFor(root, "carol@hermex.test").Child(wbxml.RRRecipient).Child(wbxml.RRCertificates)
	wantEq(t, "carol expired status", carolCert.ChildText(wbxml.RRStatus), "7")

	// Mode 3: mini certificate strictly smaller than full DER.
	_, rootMini := postCommand(t, ts, "ResolveRecipients", certResolveReq([]string{"alice@hermex.test"}, "3", ""))
	miniNode := responseFor(rootMini, "alice@hermex.test").Child(wbxml.RRRecipient).Child(wbxml.RRCertificates)
	wantEq(t, "mini status", miniNode.ChildText(wbxml.RRStatus), "1")
	miniRaw, err := base64.StdEncoding.DecodeString(miniNode.ChildText(wbxml.RRMiniCertificate))
	mustNoErr(t, "decode mini", err)
	if len(miniRaw) == 0 || len(miniRaw) >= len(validDER) {
		t.Fatalf("mini cert len=%d, full len=%d", len(miniRaw), len(validDER))
	}

	// MaxCertificates=1 limits second recipient with Status 8 and CertificateCount=1.
	_, rootCap := postCommand(t, ts, "ResolveRecipients", certResolveReq([]string{"alice@hermex.test", "bob@hermex.test"}, "2", "1"))
	bobCap := responseFor(rootCap, "bob@hermex.test").Child(wbxml.RRRecipient).Child(wbxml.RRCertificates)
	wantEq(t, "cap status", bobCap.ChildText(wbxml.RRStatus), "8")
	wantEq(t, "cap count", bobCap.ChildText(wbxml.RRCertificateCount), "1")

	// Ambiguous query omits Certificates.
	_, rootAmb := postCommand(t, ts, "ResolveRecipients", certResolveReq([]string{"hermex.test"}, "2", ""))
	if rec := responseFor(rootAmb, "hermex.test").Child(wbxml.RRRecipient); rec == nil || rec.Child(wbxml.RRCertificates) != nil {
		t.Fatalf("ambiguous query must omit Certificates: %+v", rec)
	}

	// Invalid CertificateRetrieval returns overall Status 5.
	_, rootBad := postCommand(t, ts, "ResolveRecipients", certResolveReq([]string{"alice@hermex.test"}, "9", ""))
	wantEq(t, "invalid retrieval status", rootBad.ChildText(wbxml.RRStatus), "5")
}
