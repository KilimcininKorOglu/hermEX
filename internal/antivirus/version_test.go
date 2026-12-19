package antivirus

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestScannerVersionAndParseRevision(t *testing.T) {
	sc := &Scanner{
		network: "tcp",
		address: "mock",
		timeout: 2 * time.Second,
		dial: func(string, string, time.Duration) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				buf := make([]byte, 32)
				n, rErr := c1.Read(buf)
				if rErr == nil && string(buf[:n]) == "zVERSION\x00" {
					reply := "ClamAV 1.4.2/27481/Thu Dec 19 04:20:00 2026\x00"
					nw, wErr := io.WriteString(c1, reply)
					if wErr != nil || nw != len(reply) {
						return
					}
				}
				if cErr := c1.Close(); cErr != nil {
					return
				}
			}()
			return c2, nil
		},
	}
	ver, err := sc.Version()
	if err != nil || ver != "ClamAV 1.4.2/27481/Thu Dec 19 04:20:00 2026" {
		t.Fatalf("Version() = (%q, %v)", ver, err)
	}
	if rev := ParseSignatureRevision(ver); rev != "27481" {
		t.Fatalf("ParseSignatureRevision(%q) = %q, want 27481", ver, rev)
	}
	if rev := ParseSignatureRevision("custom-engine"); !strings.EqualFold(rev, "custom-engine") {
		t.Fatalf("ParseSignatureRevision fallback = %q", rev)
	}
}
