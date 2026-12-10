package dane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// issue makes a certificate (self-signed when parent is nil, else signed by
// parent) carrying dnsName as a SAN, returning the parsed cert and its key.
func issue(t *testing.T, cn, dnsName string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if dnsName != "" {
		tmpl.DNSNames = []string{dnsName}
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// issueLeaf is issue for a caller that needs only the certificate: it checks the
// returned key is the one the certificate carries, so the key is consumed rather
// than dropped and a helper that paired a cert with the wrong key fails here.
func issueLeaf(t *testing.T, cn, dnsName string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	cert, key := issue(t, cn, dnsName, isCA, parent, parentKey)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		t.Fatalf("certificate %q does not carry the generated key", cn)
	}
	return cert
}

func sha256d(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
func sha512d(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// TestMatchDANEEE proves DANE-EE(3) authenticates the leaf by digest with NO
// name check (the defining property: a TLSA match binds the key directly, so the
// SAN is irrelevant), and that a wrong digest does not match.
func TestMatchDANEEE(t *testing.T) {
	leaf := issueLeaf(t, "mx.example.com", "mx.example.com", false, nil, nil)

	// selector=full-cert, SHA-256.
	eeCert := Record{Usage: usageDANEEE, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d(leaf.Raw)}
	if err := Match([]Record{eeCert}, []*x509.Certificate{leaf}, "mx.example.com"); err != nil {
		t.Errorf("DANE-EE full-cert SHA-256 should match: %v", err)
	}
	// selector=SPKI, SHA-512.
	eeSPKI := Record{Usage: usageDANEEE, Selector: selectorSPKI, MatchingType: matchSHA512, Data: sha512d(leaf.RawSubjectPublicKeyInfo)}
	if err := Match([]Record{eeSPKI}, []*x509.Certificate{leaf}, "mx.example.com"); err != nil {
		t.Errorf("DANE-EE SPKI SHA-512 should match: %v", err)
	}
	// DANE-EE skips the name check: a mismatched host still authenticates.
	if err := Match([]Record{eeCert}, []*x509.Certificate{leaf}, "totally-other.example.net"); err != nil {
		t.Errorf("DANE-EE must NOT name-check, but a mismatched host failed: %v", err)
	}
	// A wrong digest must not match.
	bad := Record{Usage: usageDANEEE, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d([]byte("not the cert"))}
	if err := Match([]Record{bad}, []*x509.Certificate{leaf}, "mx.example.com"); err == nil {
		t.Error("a non-matching DANE-EE digest must fail authentication")
	}
}

// TestMatchDANETA proves DANE-TA(2) authenticates by matching a trust anchor in
// the presented chain AND verifying the leaf chains to it AND a name check binds
// the leaf to the SMTP hostname (so a TA match alone, with a wrong name, fails).
func TestMatchDANETA(t *testing.T) {
	ca, caKey := issue(t, "Example CA", "", true, nil, nil)
	leaf := issueLeaf(t, "mx.example.com", "mx.example.com", false, ca, caKey)
	chain := []*x509.Certificate{leaf, ca}

	taRec := Record{Usage: usageDANETA, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d(ca.Raw)}

	// Correct hostname: the leaf chains to the matched TA and the name binds.
	if err := Match([]Record{taRec}, chain, "mx.example.com"); err != nil {
		t.Errorf("DANE-TA should authenticate the chained leaf: %v", err)
	}
	// Wrong hostname: the TA still matches but the name check MUST reject (else a
	// CA-signed cert for any name would authenticate this server).
	if err := Match([]Record{taRec}, chain, "evil.example.com"); err == nil {
		t.Error("DANE-TA must name-check the leaf; a mismatched host must fail")
	}
	// The matched anchor must have issued the leaf: a peer that sends the domain's
	// published CA beside a leaf signed by its own CA, with the right name, fails
	// (RFC 7671 section 5.2.2).
	rogue, rogueKey := issue(t, "Rogue CA", "", true, nil, nil)
	forged := issueLeaf(t, "mx.example.com", "mx.example.com", false, rogue, rogueKey)
	if err := Match([]Record{taRec}, []*x509.Certificate{forged, ca}, "mx.example.com"); err == nil {
		t.Error("a leaf not issued by the matched trust anchor authenticated")
	}
	// A TA record whose digest matches nothing in the chain fails.
	noMatch := Record{Usage: usageDANETA, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d([]byte("unknown CA"))}
	if err := Match([]Record{noMatch}, chain, "mx.example.com"); err == nil {
		t.Error("a DANE-TA record matching no chain certificate must fail")
	}
}

// TestMatchUnusableRecords proves records outside the supported usage/selector/
// matching-type set are ignored, so a set containing only unusable records does
// not authenticate (the caller treats that as no-DANE, not a pass).
func TestMatchUnusableRecords(t *testing.T) {
	leaf := issueLeaf(t, "mx.example.com", "mx.example.com", false, nil, nil)
	unusable := []Record{
		{Usage: 0, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d(leaf.Raw)}, // PKIX-TA
		{Usage: 1, Selector: selectorCert, MatchingType: matchSHA256, Data: sha256d(leaf.Raw)}, // PKIX-EE
		{Usage: usageDANEEE, Selector: selectorCert, MatchingType: 0, Data: leaf.Raw},          // Full(0) matching type
		{Usage: usageDANEEE, Selector: 2, MatchingType: matchSHA256, Data: sha256d(leaf.Raw)},  // unknown selector
	}
	if err := Match(unusable, []*x509.Certificate{leaf}, "mx.example.com"); err == nil {
		t.Error("a record set of only unusable associations must not authenticate")
	}
}

// TestRecordUsable pins the usability filter that LookupTLSA applies before a
// record is ever trusted.
func TestRecordUsable(t *testing.T) {
	cases := []struct {
		rec  Record
		want bool
	}{
		{Record{Usage: usageDANEEE, Selector: selectorCert, MatchingType: matchSHA256}, true},
		{Record{Usage: usageDANETA, Selector: selectorSPKI, MatchingType: matchSHA512}, true},
		{Record{Usage: 0, Selector: selectorCert, MatchingType: matchSHA256}, false}, // PKIX usage
		{Record{Usage: usageDANEEE, Selector: 2, MatchingType: matchSHA256}, false},  // bad selector
		{Record{Usage: usageDANEEE, Selector: selectorCert, MatchingType: 0}, false}, // Full match type
	}
	for _, c := range cases {
		if got := c.rec.usable(); got != c.want {
			t.Errorf("usable(%+v) = %v, want %v", c.rec, got, c.want)
		}
	}
}

// TestMatchEmptyChain proves an empty certificate chain is a hard failure, never
// a silent pass.
func TestMatchEmptyChain(t *testing.T) {
	rec := Record{Usage: usageDANEEE, Selector: selectorCert, MatchingType: matchSHA256, Data: []byte{0x00}}
	if err := Match([]Record{rec}, nil, "mx.example.com"); err == nil {
		t.Error("an empty certificate chain must fail authentication")
	}
}

// TestResolverAddr proves a bare host gets the default DNS port while an explicit
// host:port is left intact.
func TestResolverAddr(t *testing.T) {
	if got := (&Resolver{Addr: "127.0.0.1"}).addr(); got != "127.0.0.1:53" {
		t.Errorf("bare host addr = %q, want 127.0.0.1:53", got)
	}
	if got := (&Resolver{Addr: "10.0.0.1:5353"}).addr(); got != "10.0.0.1:5353" {
		t.Errorf("host:port addr = %q, want 10.0.0.1:5353", got)
	}
}

// servfailResolver starts a UDP DNS stub that answers every query with SERVFAIL,
// the response a validating resolver gives for a bogus (DNSSEC-invalid) RRset,
// and returns a Resolver pointed at it.
func servfailResolver(t *testing.T) *Resolver {
	t.Helper()
	return stubDNS(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		return m
	})
}

// stubDNS serves answer on a loopback UDP port and returns a Resolver pointed at
// it. A reply the stub could not send, a serve loop that ended in error, or a
// shutdown that failed fails the test at cleanup, so a lookup result never rests
// on a stub that silently stopped answering.
func stubDNS(t *testing.T, answer func(*dns.Msg) *dns.Msg) *Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var writeErr error
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if err := w.WriteMsg(answer(r)); err != nil {
				mu.Lock()
				writeErr = errors.Join(writeErr, err)
				mu.Unlock()
			}
		})}
	served := make(chan error, 1)
	go func() { served <- srv.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-served:
		t.Fatalf("dns stub did not start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("dns stub did not start within 5s")
	}
	t.Cleanup(func() {
		if err := srv.Shutdown(); err != nil {
			t.Errorf("dns stub shutdown: %v", err)
		}
		if err := <-served; err != nil {
			t.Errorf("dns stub serve: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if writeErr != nil {
			t.Errorf("dns stub reply: %v", writeErr)
		}
	})
	return &Resolver{Addr: pc.LocalAddr().String()}
}

// tlsaResolver starts a UDP DNS stub that answers every query with one usable
// DANE-EE TLSA record, setting the AD bit only when secure, and returns a Resolver
// pointed at it.
func tlsaResolver(t *testing.T, secure bool) *Resolver {
	t.Helper()
	return tlsaResolverWithUsage(t, secure, usageDANEEE)
}

// tlsaResolverWithUsage is tlsaResolver answering with a record of the given
// certificate usage, so a test can serve a record this package cannot use.
func tlsaResolverWithUsage(t *testing.T, secure bool, usage uint8) *Resolver {
	t.Helper()
	return stubDNS(t, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		m.AuthenticatedData = secure
		m.Answer = []dns.RR{&dns.TLSA{
			Hdr:   dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 300},
			Usage: usage, Selector: 1, MatchingType: 1,
			Certificate: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}}
		return m
	})
}

// TestLookupTLSATrustsOnlyAValidatedAnswer is the downgrade-and-forgery boundary
// of RFC 7672 section 2.2: a TLSA RRset that is not DNSSEC-validated (no AD bit)
// may be forged by anyone on the path, so it must not make DANE apply, while the
// same record validated must.
func TestLookupTLSATrustsOnlyAValidatedAnswer(t *testing.T) {
	recs, applies, err := tlsaResolver(t, false).LookupTLSA("mx.example", 25)
	if err != nil || applies || len(recs) != 0 {
		t.Errorf("insecure answer = %d records, applies %v, err %v; want none, false, nil", len(recs), applies, err)
	}
	recs, applies, err = tlsaResolver(t, true).LookupTLSA("mx.example", 25)
	if err != nil || !applies || len(recs) != 1 {
		t.Errorf("validated answer = %d records, applies %v, err %v; want 1, true, nil", len(recs), applies, err)
	}
}

// TestLookupTLSASecureButUnusableStillMandatesTLS serves a validated RRset whose
// only record is PKIX-EE, which SMTP DANE cannot use. RFC 7672 section 2.2: a
// secure non-empty RRset with all records unusable still means any connection
// MUST be made via TLS, only without authentication, so the answer must not read
// as "no DANE" and let delivery fall back to cleartext.
func TestLookupTLSASecureButUnusableStillMandatesTLS(t *testing.T) {
	recs, mandatory, err := tlsaResolverWithUsage(t, true, 1).LookupTLSA("mx.example", 25)
	if err != nil || !mandatory || len(recs) != 0 {
		t.Errorf("secure unusable answer = %d records, TLS mandatory %v, err %v; want none, true, nil", len(recs), mandatory, err)
	}
	recs, mandatory, err = tlsaResolverWithUsage(t, false, 1).LookupTLSA("mx.example", 25)
	if err != nil || mandatory || len(recs) != 0 {
		t.Errorf("insecure unusable answer = %d records, TLS mandatory %v, err %v; want none, false, nil", len(recs), mandatory, err)
	}
}

// TestLookupTLSABogus proves a SERVFAIL answer surfaces as ErrBogus, the typed
// signal a caller relies on to defer delivery and report a TLS-RPT
// dnssec-invalid result rather than silently downgrade to cleartext.
func TestLookupTLSABogus(t *testing.T) {
	recs, applies, err := servfailResolver(t).LookupTLSA("mx.example", 25)
	if !errors.Is(err, ErrBogus) {
		t.Fatalf("LookupTLSA on SERVFAIL = %v, want it to wrap ErrBogus", err)
	}
	if len(recs) != 0 || applies {
		t.Errorf("a bogus answer returned %d records, applies %v; want none and false", len(recs), applies)
	}
}

func TestComputeTLSA311AndParse(t *testing.T) {
	cert, key := issue(t, "mail.example.test", "mail.example.test", false, nil, nil)
	if cert == nil || key == nil {
		t.Fatal("issue returned nil cert or key")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	gotCert, err := ComputeTLSA311(cert)
	if err != nil {
		t.Fatalf("ComputeTLSA311 error = %v", err)
	}
	gotPEM, err := ComputeTLSA311FromPEM(pemBytes)
	if err != nil {
		t.Fatalf("ComputeTLSA311FromPEM error = %v", err)
	}
	if gotCert != gotPEM {
		t.Fatalf("cert %q != PEM %q", gotCert, gotPEM)
	}
	rec, usable := ParseTLSARecordText(gotCert)
	if !usable {
		t.Fatalf("ParseTLSARecordText(%q) usable = false", gotCert)
	}
	if err := Match([]Record{rec}, []*x509.Certificate{cert}, "mail.example.test"); err != nil {
		t.Fatalf("Match failed against computed TLSA: %v", err)
	}
}

func TestLookupTLSAStatusWithAD(t *testing.T) {
	secResolver := tlsaResolver(t, true)
	recs, ad, err := LookupTLSAStatus(context.Background(), secResolver.Addr, "_25._tcp.mail.example")
	if err != nil || !ad || len(recs) != 1 {
		t.Fatalf("secure LookupTLSAStatus = recs=%v ad=%v err=%v", recs, ad, err)
	}
	insecResolver := tlsaResolver(t, false)
	recs, ad, err = LookupTLSAStatus(context.Background(), insecResolver.Addr, "mail.example")
	if err != nil || ad || len(recs) != 1 {
		t.Fatalf("insecure LookupTLSAStatus = recs=%v ad=%v err=%v", recs, ad, err)
	}
	bogus := servfailResolver(t)
	bogusRecs, bogusAD, err := LookupTLSAStatus(context.Background(), bogus.Addr, "mail.example")
	if !errors.Is(err, ErrBogus) || len(bogusRecs) != 0 || bogusAD {
		t.Fatalf("bogus LookupTLSAStatus = recs=%v ad=%v err=%v, want empty, false, ErrBogus", bogusRecs, bogusAD, err)
	}
}
