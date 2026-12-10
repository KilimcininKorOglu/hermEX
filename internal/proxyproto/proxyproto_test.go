package proxyproto

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func mustListen(t *testing.T, cfg Config) (net.Listener, string) {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := WrapListener(raw, cfg)
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("close listener: %v", cerr)
		}
	})
	return ln, ln.Addr().String()
}

func mustV2Len(t *testing.T, n int) [2]byte {
	t.Helper()
	if n < 0 || n > 65535 {
		t.Fatalf("invalid v2 length %d", n)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
	return lenBuf
}

func buildV2TCP4Header(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, extraTLVs []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write(v2Signature)
	b.WriteByte(0x21) // version 2, PROXY
	b.WriteByte(0x11) // AF_INET + STREAM
	lenBuf := mustV2Len(t, 12+len(extraTLVs))
	b.Write(lenBuf[:])
	b.Write(net.ParseIP(srcIP).To4())
	b.Write(net.ParseIP(dstIP).To4())
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], srcPort)
	b.Write(p[:])
	binary.BigEndian.PutUint16(p[:], dstPort)
	b.Write(p[:])
	b.Write(extraTLVs)
	return b.Bytes()
}

func buildV2LocalHeader() []byte {
	var b bytes.Buffer
	b.Write(v2Signature)
	b.WriteByte(0x20) // version 2, LOCAL
	b.WriteByte(0x00) // AF_UNSPEC
	b.Write([]byte{0x00, 0x00})
	return b.Bytes()
}

func buildV2TCP6Header(srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	var b bytes.Buffer
	b.Write(v2Signature)
	b.WriteByte(0x21)
	b.WriteByte(0x21) // AF_INET6 + STREAM
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], 36)
	b.Write(lenBuf[:])
	b.Write(net.ParseIP(srcIP).To16())
	b.Write(net.ParseIP(dstIP).To16())
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], srcPort)
	b.Write(p[:])
	binary.BigEndian.PutUint16(p[:], dstPort)
	b.Write(p[:])
	return b.Bytes()
}

func TestParseTrustedProxies(t *testing.T) {
	nets, err := ParseTrustedProxies([]string{"127.0.0.1", "10.20.0.0/16", "::1"})
	if err != nil || len(nets) != 3 {
		t.Fatalf("ParseTrustedProxies = (%v, %v)", nets, err)
	}
	if _, err := ParseTrustedProxies([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected invalid IP error")
	}
}

func TestProxyV1AndV2Parsing(t *testing.T) {
	nets, err := ParseTrustedProxies([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ln, addr := mustListen(t, Config{Mode: ModeRequired, TrustedProxies: nets})

	cases := []struct {
		name       string
		header     []byte
		payload    string
		wantRemote string
	}{
		{
			name:       "v1 TCP4",
			header:     []byte("PROXY TCP4 203.0.113.5 198.51.100.2 54321 25\r\n"),
			payload:    "EHLO client\r\n",
			wantRemote: "203.0.113.5:54321",
		},
		{
			name:       "v1 TCP6",
			header:     []byte("PROXY TCP6 2001:db8::10 2001:db8::20 12345 443\r\n"),
			payload:    "GET / HTTP/1.1\r\n",
			wantRemote: "[2001:db8::10]:12345",
		},
		{
			name:       "v2 TCP4 with TLV",
			header:     buildV2TCP4Header(t, "198.51.100.77", "192.0.2.10", 4444, 993, []byte{0x02, 0x00, 0x01, 0x00}),
			payload:    "A1 CAPABILITY\r\n",
			wantRemote: "198.51.100.77:4444",
		},
		{
			name:       "v2 TCP6",
			header:     buildV2TCP6Header("2001:db8::99", "2001:db8::1", 60000, 143),
			payload:    "NOOP\r\n",
			wantRemote: "[2001:db8::99]:60000",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runHeaderCase(t, ln, addr, tc.header, tc.payload, tc.wantRemote)
		})
	}
}

func runHeaderCase(t *testing.T, ln net.Listener, addr string, header []byte, payload, wantRemote string) {
	t.Helper()
	done := acceptOneAsync(ln)
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuiet(client)
	if n, err := client.Write(append(header, []byte(payload)...)); err != nil || n == 0 {
		t.Fatalf("write failed (%d, %v)", n, err)
	}
	srv := <-done
	defer closeQuiet(srv)
	assertProxyRemoteAddr(t, srv.RemoteAddr().String(), wantRemote)
	buf := make([]byte, len(payload))
	if n, err := io.ReadFull(srv, buf); err != nil || n != len(payload) || string(buf) != payload {
		t.Errorf("payload = %q (%v), want %q", buf, err, payload)
	}
}

func acceptOneAsync(ln net.Listener) <-chan net.Conn {
	done := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			done <- c
		}
	}()
	return done
}

func assertProxyRemoteAddr(t *testing.T, got, wantRemote string) {
	t.Helper()
	if wantRemote != "" {
		if got != wantRemote {
			t.Errorf("RemoteAddr = %q, want %q", got, wantRemote)
		}
		return
	}
	host, port, err := net.SplitHostPort(got)
	if err != nil || host != "127.0.0.1" || port == "" {
		t.Errorf("expected original loopback RemoteAddr, got %q (%v)", got, err)
	}
}

func TestUnknownAndLocalKeepSocketAddrs(t *testing.T) {
	nets, err := ParseTrustedProxies([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ln, addr := mustListen(t, Config{Mode: ModeRequired, TrustedProxies: nets})
	runHeaderCase(t, ln, addr, []byte("PROXY UNKNOWN ignored\r\n"), "EHLO unknown\r\n", "")
	runHeaderCase(t, ln, addr, buildV2LocalHeader(), "NOOP\r\n", "")
}

func TestRequiredRejectsUntrustedAndMalformed(t *testing.T) {
	untrustedNets, err := ParseTrustedProxies([]string{"10.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ln, addr := mustListen(t, Config{
		Mode:              ModeRequired,
		TrustedProxies:    untrustedNets,
		ReadHeaderTimeout: 200 * time.Millisecond,
	})
	accepted := make(chan struct{}, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			closeQuiet(c)
			accepted <- struct{}{}
		}
	}()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuiet(c)
	if _, err := c.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.2 54321 25\r\nEHLO\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if err := c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, rerr := c.Read(buf)
	if n != 0 || rerr == nil {
		t.Fatalf("expected closed connection for untrusted peer, got n=%d err=%v", n, rerr)
	}
	select {
	case <-accepted:
		t.Fatal("untrusted connection should not reach Accept()")
	default:
	}
}

func TestOptionalAcceptsDirectPayloadFromTrustedHost(t *testing.T) {
	nets, err := ParseTrustedProxies([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	ln, addr := mustListen(t, Config{
		Mode:            ModeOptional,
		TrustedProxies:  nets,
		OptionalTimeout: 150 * time.Millisecond,
	})
	runOptionalRead(t, ln, addr, "GET /healthz HTTP/1.1\r\n")
}

func TestOptionalUntrustedBypassesImmediately(t *testing.T) {
	nets, err := ParseTrustedProxies([]string{"10.9.9.9/32"})
	if err != nil {
		t.Fatal(err)
	}
	ln, addr := mustListen(t, Config{
		Mode:            ModeOptional,
		TrustedProxies:  nets,
		OptionalTimeout: 2 * time.Second,
	})
	done := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			done <- c
		}
	}()
	start := time.Now()
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuiet(client)
	srv := <-done
	defer closeQuiet(srv)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("untrusted optional accept took %v, expected immediate accept", elapsed)
	}
}

func runOptionalRead(t *testing.T, ln net.Listener, addr, msg string) {
	t.Helper()
	done := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			done <- c
		}
	}()
	client, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuiet(client)
	if _, err := client.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	srv := <-done
	defer closeQuiet(srv)
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != msg {
		t.Fatalf("read = %q (%v), want %q", buf, err, msg)
	}
}
