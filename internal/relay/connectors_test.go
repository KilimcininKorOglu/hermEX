package relay

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/tlstest"
)

func loadTLSTestPair(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	certFile, keyFile, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(sum[:])
}

func startFakeTLSRelay(t *testing.T, cert tls.Certificate, accept bool) (host string, port int, gotData chan bool) {
	t.Helper()
	gotData = make(chan bool, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() {
		if cErr := ln.Close(); cErr != nil {
			t.Logf("close ln: %v", cErr)
		}
	})
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			raw, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go serveFakeSMTPConn(raw, tc, accept, gotData)
		}
	}()
	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi port: %v", err)
	}
	return h, p, gotData
}

func fakeSMTPReply(line string, accept bool, gotData chan bool) (string, bool) {
	if len(line) < 4 {
		return "250 OK", false
	}
	switch line[:4] {
	case "EHLO", "HELO":
		return "250 fake.partner.test", false
	case "DATA":
		if !accept {
			return "550 denied", false
		}
		gotData <- true
		return "354 go ahead", false
	case "QUIT":
		return "221 bye", true
	default:
		return "250 OK", false
	}
}

func serveFakeSMTPConn(raw net.Conn, tc *tls.Config, accept bool, gotData chan bool) {
	defer func() {
		if cErr := raw.Close(); cErr != nil {
			return
		}
	}()
	tlsConn := tls.Server(raw, tc)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	writeSMTP := func(s string) bool {
		_, wErr := tlsConn.Write([]byte(s + "\r\n"))
		return wErr == nil
	}
	if !writeSMTP("220 fake.partner.test ESMTP") {
		return
	}
	buf := make([]byte, 4096)
	for {
		n, err := tlsConn.Read(buf)
		if err != nil || n == 0 {
			return
		}
		reply, quit := fakeSMTPReply(string(buf[:n]), accept, gotData)
		if !writeSMTP(reply) || quit {
			return
		}
	}
}

func TestRelayOutboundPartnerConnectorPinning(t *testing.T) {
	cert, goodFP := loadTLSTestPair(t)
	host, port, gotData := startFakeTLSRelay(t, cert, true)
	w := &Worker{
		HeloName: "mail.alpha.test",
		GatewayDialer: func(addr string) (net.Conn, error) {
			return net.DialTimeout("tcp", addr, 2*time.Second)
		},
	}
	w.SetGateways(&Gateway{Host: "127.0.0.1", Port: 1, ImplicitTLS: true}, nil)
	badConn := directory.SMTPConnector{
		Name: "bad-pin", ConnectorType: directory.ConnectorOutboundPartner, Enabled: true, Priority: 1,
		MatchDomains: []string{"*.partner.test"}, SmarthostHost: host, SmarthostPort: port,
		SmarthostEncrypt: directory.GatewayImplicitTLS, RequireTLS: true, RequireCert: true,
		CertFingerprints: []string{"0000000000000000000000000000000000000000000000000000000000000000"},
	}
	w.SetConnectors([]directory.SMTPConnector{badConn})
	item := Item{From: "alice@alpha.test", Recipient: "bob@sub.partner.test", Body: []byte("Subject: hi\r\n\r\nhello\r\n")}
	if _, err := w.deliverWithOutcome(item); !errors.Is(err, directory.ErrSMTPConnectorCertRejected) {
		t.Fatalf("bad fingerprint err = %v, want ErrSMTPConnectorCertRejected", err)
	}
	select {
	case <-gotData:
		t.Fatal("message transmitted despite invalid pinned certificate")
	default:
	}

	goodConn := badConn
	goodConn.CertFingerprints = []string{goodFP}
	w.SetConnectors([]directory.SMTPConnector{goodConn})
	out, err := w.deliverWithOutcome(item)
	if err != nil {
		t.Fatalf("valid pinned connector deliver failed: %v", err)
	}
	if out.tlsPolicy != "connector" || out.host != host {
		t.Fatalf("unexpected outcome: %+v", out)
	}
}
