package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"hermex/internal/dane"
	"hermex/internal/mtasts"
	hsmtp "hermex/internal/smtp"
	"hermex/internal/tlsrpt"
	"hermex/internal/tlstest"
)

func record(t *testing.T, sp *Spool, day time.Time, domain, policyType, mx, result string) {
	t.Helper()
	if err := sp.RecordTLS(day, domain, policyType, mx, result); err != nil {
		t.Fatalf("RecordTLS: %v", err)
	}
}

// findPolicy returns the report policy for an mx host, failing if absent.
func findPolicy(t *testing.T, rep *tlsrpt.Report, mx string) tlsrpt.PolicyResult {
	t.Helper()
	for _, p := range rep.Policies {
		if p.Policy.MXHost == mx {
			return p
		}
	}
	t.Fatalf("report has no policy for mx %q: %+v", mx, rep.Policies)
	return tlsrpt.PolicyResult{}
}

// TestTLSReportAggregates proves the daily report sums recorded sessions per
// (policy-type, mail exchanger): repeated outcomes accumulate, a success and a
// failure to the same MX land in one policy with split counts and a failure
// detail, a second MX is a second policy, and the covered UTC day is rendered as
// the inclusive full-day range RFC 8460 §4.4 requires.
func TestTLSReportAggregates(t *testing.T) {
	sp := openSpool(t)
	day := time.Date(2026, 6, 27, 9, 30, 0, 0, time.UTC)

	record(t, sp, day, "remote.example", tlsrpt.PolicyTypeTLSA, "mx1.remote.example", "")
	record(t, sp, day, "remote.example", tlsrpt.PolicyTypeTLSA, "mx1.remote.example", "")
	record(t, sp, day, "remote.example", tlsrpt.PolicyTypeTLSA, "mx1.remote.example", tlsrpt.ResultCertificateExpired)
	record(t, sp, day, "remote.example", tlsrpt.PolicyTypeSTS, "mx2.remote.example", "")

	rep, err := sp.TLSReport(day, "remote.example", "hermEX", "tls@hermex.test", "rep-1")
	mustNoErr(t, err, "build the report")
	if rep == nil {
		t.Fatal("report is nil, want recorded sessions")
	}
	wantEq(t, rep.OrganizationName, "hermEX", "report organization")
	wantEq(t, rep.ContactInfo, "tls@hermex.test", "report contact")
	wantEq(t, rep.ReportID, "rep-1", "report id")
	wantTrue(t, rep.DateRange.Start.Equal(time.Date(2026, 6, 27, 0, 0, 0, 0, time.UTC)),
		"date-range start is midnight UTC of the covered day")
	wantTrue(t, rep.DateRange.End.Equal(time.Date(2026, 6, 27, 23, 59, 59, 0, time.UTC)),
		"date-range end is 23:59:59 UTC")
	if len(rep.Policies) != 2 {
		t.Fatalf("report has %d policies, want 2", len(rep.Policies))
	}

	mx1 := findPolicy(t, rep, "mx1.remote.example")
	wantEq(t, mx1.Policy.PolicyType, tlsrpt.PolicyTypeTLSA, "mx1 policy type")
	wantEq(t, mx1.Summary.TotalSuccessful, 2, "mx1 successful sessions")
	wantEq(t, mx1.Summary.TotalFailure, 1, "mx1 failed sessions")
	if len(mx1.FailureDetails) != 1 {
		t.Fatalf("mx1 has %d failure details, want 1", len(mx1.FailureDetails))
	}
	wantEq(t, mx1.FailureDetails[0].ResultType, tlsrpt.ResultCertificateExpired, "mx1 failure result type")
	wantEq(t, mx1.FailureDetails[0].FailedSessionCount, 1, "mx1 failed session count")
	wantEq(t, mx1.FailureDetails[0].ReceivingMXHostname, "mx1.remote.example", "mx1 failure host")

	mx2 := findPolicy(t, rep, "mx2.remote.example")
	wantEq(t, mx2.Summary.TotalSuccessful, 1, "mx2 successful sessions")
	wantEq(t, mx2.Summary.TotalFailure, 0, "mx2 failed sessions")
	wantEq(t, len(mx2.FailureDetails), 0, "mx2 failure details")
}

// TestTLSReportEmpty proves a day or domain with no recorded sessions yields a
// nil report, so the caller skips an empty submission rather than send a report
// with no data.
func TestTLSReportEmpty(t *testing.T) {
	sp := openSpool(t)
	day := time.Date(2026, 6, 27, 0, 0, 0, 0, time.UTC)
	record(t, sp, day, "other.example", tlsrpt.PolicyTypeSTS, "mx.other.example", "")

	rep, err := sp.TLSReport(day, "remote.example", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep != nil {
		t.Errorf("report for a domain with no sessions = %+v, want nil", rep)
	}
}

// TestTLSReportDurableAcrossReopen proves the counters survive a spool reopen, so
// a full UTC day aggregates across MTA restarts rather than resetting.
func TestTLSReportDurableAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/relay.sqlite3"
	day := time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC)

	sp, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	record(t, sp, day, "remote.example", tlsrpt.PolicyTypeSTS, "mx.remote.example", "")
	mustNoErr(t, sp.Close(), "close the spool")

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closeT(t, reopened, "reopened spool")
	rep, err := reopened.TLSReport(day, "remote.example", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport after reopen: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 || rep.Policies[0].Summary.TotalSuccessful != 1 {
		t.Errorf("report after reopen = %+v, want one session preserved", rep)
	}
}

// startTLSSink is startSink with a self-signed certificate, so the server
// advertises and accepts STARTTLS (TLSConfig non-nil).
func startTLSSink(t *testing.T) (*recordingBackend, string) {
	t.Helper()
	be := &recordingBackend{}
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &hsmtp.Server{Backend: be, Hostname: "sink.test", TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	serveUntilCleanup(t, ln, func() error { return srv.Serve(ln) })
	return be, ln.Addr().String()
}

// TestWorkerRecordsTLSSuccess proves a real STARTTLS delivery records one
// successful session for the recipient domain through the worker's reporter, so
// the recorder is wired into send() and the success path counts. Opportunistic
// TLS (no policy) accepts any certificate, so the self-signed sink authenticates
// and the session is a no-policy-found success.
func TestWorkerRecordsTLSSuccess(t *testing.T) {
	be, addr := startTLSSink(t)
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		HeloName:    "mx.test",
		Router:      func(string) ([]string, error) { return []string{"sink"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
	}
	if sent, err := w.ProcessDue(context.Background(), now); err != nil || sent != 1 {
		t.Fatalf("process: sent=%d err=%v", sent, err)
	}
	wantEq(t, len(be.recorded()), 1, "messages the sink received")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeNoPolicy {
		t.Errorf("policy-type = %q, want no-policy-found", p.Policy.PolicyType)
	}
	if p.Summary.TotalSuccessful != 1 || p.Summary.TotalFailure != 0 {
		t.Errorf("summary = %+v, want 1 success 0 failure", p.Summary)
	}
}

// TestWorkerRecordsStartTLSNotSupported proves that when an MTA-STS enforce policy
// requires TLS but the listed MX offers no STARTTLS, the refused delivery records
// a starttls-not-supported failure under the sts policy type, the negotiation
// failure TLS-RPT exists to surface.
func TestWorkerRecordsStartTLSNotSupported(t *testing.T) {
	be, addr := startSink(t) // plain sink: no STARTTLS
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"sink"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
		Policy: func(string) (*mtasts.Policy, error) {
			return &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"sink"}}, nil
		},
	}
	wantEq(t, mustProcess(t, w, now), 0, "recipients sent in the clear under an enforce policy")
	wantEq(t, len(be.recorded()), 0, "messages the sink received in the clear")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeSTS {
		t.Errorf("policy-type = %q, want sts", p.Policy.PolicyType)
	}
	if p.Summary.TotalFailure != 1 || len(p.FailureDetails) != 1 ||
		p.FailureDetails[0].ResultType != tlsrpt.ResultStartTLSNotSupported {
		t.Errorf("expected one starttls-not-supported failure, got %+v", p)
	}
}

// TestWorkerTestingModePlaintextRecordsStartTLSNotSupportedAndDelivers proves
// that when a domain publishes an MTA-STS policy in testing mode and its mail
// exchanger does not offer STARTTLS, delivery is NOT refused (RFC 8461 §3.2);
// instead it delivers in the clear and records a starttls-not-supported failure
// under the sts policy type in TLS-RPT (RFC 8460).
func TestWorkerTestingModePlaintextRecordsStartTLSNotSupportedAndDelivers(t *testing.T) {
	be, addr := startSink(t)
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"localhost"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
		Policy: func(string) (*mtasts.Policy, error) {
			return &mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"localhost"}}, nil
		},
	}
	wantEq(t, mustProcess(t, w, now), 1, "recipients delivered in testing mode despite no STARTTLS")
	wantEq(t, len(be.recorded()), 1, "messages the sink received in the clear")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeSTS {
		t.Errorf("policy-type = %q, want sts", p.Policy.PolicyType)
	}
	if p.Summary.TotalFailure != 1 || len(p.FailureDetails) != 1 ||
		p.FailureDetails[0].ResultType != tlsrpt.ResultStartTLSNotSupported {
		t.Errorf("expected one starttls-not-supported failure in testing mode, got %+v", p)
	}
}

// TestWorkerTestingModeRecordsCertFailureAndDelivers proves that when a domain
// publishes an MTA-STS policy in testing mode and its mail exchanger offers an
// untrusted certificate, delivery is not blocked (delivers over opportunistic
// TLS), and the certificate validation failure is recorded under sts in TLS-RPT.
func TestWorkerTestingModeRecordsCertFailureAndDelivers(t *testing.T) {
	be, addr := startTLSSink(t)
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"localhost"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
		Policy: func(string) (*mtasts.Policy, error) {
			return &mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"localhost"}}, nil
		},
	}
	wantEq(t, mustProcess(t, w, now), 1, "recipients delivered in testing mode with self-signed certificate")
	wantEq(t, len(be.recorded()), 1, "messages the sink received over TLS")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeSTS {
		t.Errorf("policy-type = %q, want sts", p.Policy.PolicyType)
	}
	if p.Summary.TotalFailure != 1 || len(p.FailureDetails) != 1 ||
		p.FailureDetails[0].ResultType != tlsrpt.ResultCertificateNotTrusted {
		t.Errorf("expected one certificate-not-trusted failure in testing mode, got %+v", p)
	}
}

// startLocalTLSSink spawns an hsmtp.Server with a localhost-valid certificate.
func startLocalTLSSink(t *testing.T, be *recordingBackend) (*x509.CertPool, string) {
	t.Helper()
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &hsmtp.Server{Backend: be, Hostname: "localhost", TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	serveUntilCleanup(t, ln, func() error { return srv.Serve(ln) })
	return roots, ln.Addr().String()
}

// TestWorkerTestingModeRecordsSuccess proves that when an MTA-STS testing mode
// domain offers a valid certificate for a matching MX, the successful session
// is recorded under sts in TLS-RPT.
func TestWorkerTestingModeRecordsSuccess(t *testing.T) {
	be := &recordingBackend{}
	roots, addr := startLocalTLSSink(t, be)

	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"localhost"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
		RootCAs:     roots,
		Policy: func(string) (*mtasts.Policy, error) {
			return &mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"localhost"}}, nil
		},
	}
	wantEq(t, mustProcess(t, w, now), 1, "recipients delivered in testing mode with valid cert")
	wantEq(t, len(be.recorded()), 1, "messages the sink received")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeSTS {
		t.Errorf("policy-type = %q, want sts", p.Policy.PolicyType)
	}
	if p.Summary.TotalSuccessful != 1 || p.Summary.TotalFailure != 0 {
		t.Errorf("summary = %+v, want 1 success 0 failure in testing mode", p.Summary)
	}
}

// TestWorkerOpportunisticPlaintextRecordsStartTLSNotSupported proves RFC 8460 §4.3.1:
// a cleartext delivery with no MTA-STS/DANE policy and no STARTTLS still delivers
// in the clear and records starttls-not-supported under no-policy-found so a domain
// publishing _smtp._tls before enabling MTA-STS/DANE sees missing STARTTLS.
func TestWorkerOpportunisticPlaintextRecordsStartTLSNotSupported(t *testing.T) {
	be, addr := startSink(t) // plain sink: no STARTTLS
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"sink"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		TLSReporter: sp,
	}
	if sent, err := w.ProcessDue(context.Background(), now); err != nil || sent != 1 {
		t.Fatalf("process: sent=%d err=%v", sent, err)
	}
	wantEq(t, len(be.recorded()), 1, "messages the sink received")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	assertSingleTLSPolicyFailure(t, rep, tlsrpt.PolicyTypeNoPolicy, tlsrpt.ResultStartTLSNotSupported)
}

func assertSingleTLSPolicyFailure(t *testing.T, rep *tlsrpt.Report, wantPolicy, wantResult string) {
	t.Helper()
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one %s policy", rep, wantPolicy)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != wantPolicy {
		t.Errorf("policy-type = %q, want %s", p.Policy.PolicyType, wantPolicy)
	}
	if p.Summary.TotalFailure != 1 || len(p.FailureDetails) != 1 ||
		p.FailureDetails[0].ResultType != wantResult {
		t.Errorf("expected one %s failure, got %+v", wantResult, p)
	}
}

// servfailDNS starts a UDP DNS stub answering every query with SERVFAIL (the
// response a validating resolver gives for a bogus, DNSSEC-invalid RRset) and
// returns its address, so a dane.Resolver pointed at it reports ErrBogus.
func servfailDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startDNSStub(t, pc, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		return m
	})
}

// startDNSStub serves answer on pc until the test ends. It waits until the
// server runs, so the cleanup shutdown always stops a started server, and fails
// the test on a reply it could not write or a server that did not stop cleanly.
func startDNSStub(t *testing.T, pc net.PacketConn, answer func(*dns.Msg) *dns.Msg) string {
	t.Helper()
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			if err := w.WriteMsg(answer(r)); err != nil {
				t.Errorf("DNS stub reply: %v", err)
			}
		})}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		mustNoErr(t, srv.Shutdown(), "shut the DNS stub down")
		mustNoErr(t, <-done, "DNS stub serve")
	})
	return pc.LocalAddr().String()
}

// secureUnusableTLSA starts a UDP DNS stub answering every query with a validated
// (AD bit) TLSA RRset whose only record is PKIX-EE, a usage SMTP DANE cannot use,
// and returns its address.
func secureUnusableTLSA(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startDNSStub(t, pc, func(r *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(r)
		m.AuthenticatedData = true
		m.Answer = []dns.RR{&dns.TLSA{
			Hdr:   dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 300},
			Usage: 1, Selector: 1, MatchingType: 1,
			Certificate: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}}
		return m
	})
}

// TestWorkerRefusesCleartextUnderUnusableTLSA delivers to a host whose validated
// TLSA RRset holds only unusable records and which offers no STARTTLS. RFC 7672
// section 2.2: such a connection MUST be made via TLS, so the message must stay
// queued rather than go out in the clear.
func TestWorkerRefusesCleartextUnderUnusableTLSA(t *testing.T) {
	be, addr := startSink(t) // plain sink: no STARTTLS
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"sink"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		DANE:        &dane.Resolver{Addr: secureUnusableTLSA(t)},
		TLSReporter: sp,
	}
	if sent, err := w.ProcessDue(context.Background(), now); err != nil || sent != 0 {
		t.Fatalf("process: sent=%d err=%v, want the message kept back", sent, err)
	}
	wantEq(t, len(be.recorded()), 0, "messages the sink received in the clear")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 || rep.Policies[0].Policy.PolicyType != tlsrpt.PolicyTypeTLSA ||
		len(rep.Policies[0].FailureDetails) != 1 ||
		rep.Policies[0].FailureDetails[0].ResultType != tlsrpt.ResultStartTLSNotSupported {
		t.Errorf("report = %+v, want one tlsa starttls-not-supported failure", rep)
	}
}

// TestWorkerRecordsDNSSECInvalid proves a bogus (DNSSEC-invalid) TLSA lookup for
// the destination records a dnssec-invalid failure under the tlsa policy type and
// defers delivery, so a DANE security failure surfaces in the daily TLS-RPT
// report rather than passing silently. A transient lookup error, by contrast, is
// not reportable (RFC 8460 4.3.4); only the bogus signal is recorded.
func TestWorkerRecordsDNSSECInvalid(t *testing.T) {
	be, addr := startSink(t) // plain sink: delivery fails at the TLSA lookup, before STARTTLS
	sp := openSpool(t)
	now := time.Now()
	if err := sp.Enqueue("a@local", []string{"bob@remote"}, []byte("hi\r\n"), now); err != nil {
		t.Fatal(err)
	}
	w := &Worker{
		Spool:       sp,
		Router:      func(string) ([]string, error) { return []string{"sink"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", addr) },
		DANE:        &dane.Resolver{Addr: servfailDNS(t)},
		TLSReporter: sp,
	}
	wantEq(t, mustProcess(t, w, now), 0, "recipients sent after a bogus TLSA lookup")
	wantEq(t, len(be.recorded()), 0, "messages the sink received after a bogus TLSA lookup")
	rep, err := sp.TLSReport(now, "remote", "org", "c", "id")
	if err != nil {
		t.Fatalf("TLSReport: %v", err)
	}
	if rep == nil || len(rep.Policies) != 1 {
		t.Fatalf("report = %+v, want one policy", rep)
	}
	p := rep.Policies[0]
	if p.Policy.PolicyType != tlsrpt.PolicyTypeTLSA {
		t.Errorf("policy-type = %q, want tlsa", p.Policy.PolicyType)
	}
	if p.Summary.TotalFailure != 1 || len(p.FailureDetails) != 1 ||
		p.FailureDetails[0].ResultType != tlsrpt.ResultDNSSECInvalid {
		t.Errorf("expected one dnssec-invalid failure, got %+v", p)
	}
}
