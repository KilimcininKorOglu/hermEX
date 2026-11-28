package avtest

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

// TestClamdCleanAndInfected proves that a clamd stub answers clean and infected
// streams with the exact ClamAV INSTREAM reply lines.
func TestClamdCleanAndInfected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply string
	}{
		{"Clean", Clean},
		{"Infected", Infected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := Clamd(t, tc.reply)
			rawAddr := strings.TrimPrefix(addr, "tcp://")
			conn, err := net.Dial("tcp", rawAddr)
			if err != nil {
				t.Fatalf("dial clamd: %v", err)
			}
			defer func() {
				if cerr := conn.Close(); cerr != nil {
					t.Errorf("close client connection: %v", cerr)
				}
			}()

			writeInstreamPayload(t, conn, []byte("test-payload"))

			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("read verdict: %v", err)
			}
			if string(got) != tc.reply {
				t.Fatalf("verdict = %q, want %q", got, tc.reply)
			}
		})
	}
}

// TestServeHostileCommand proves that serve refuses a command that does not begin
// with the expected zINSTREAM null-terminated signature.
func TestServeHostileCommand(t *testing.T) {
	client, server := net.Pipe()
	defer func() {
		if err := client.Close(); err != nil {
			t.Errorf("close client pipe: %v", err)
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serve(server, Clean)
	}()

	if _, err := client.Write([]byte("zPING\x00\x00\x00\x00\x00")); err != nil {
		t.Fatalf("write invalid command: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}

	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "want \"zINSTREAM\\x00\"") {
		t.Fatalf("serve error = %v, want invalid command error", err)
	}
}

// TestServeTruncatedStream proves that a stream closed before the zero-length
// terminator is rejected with an error.
func TestServeTruncatedStream(t *testing.T) {
	client, server := net.Pipe()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serve(server, Clean)
	}()

	if _, err := client.Write([]byte(instream)); err != nil {
		t.Fatalf("write instream: %v", err)
	}

	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 64)
	if _, err := client.Write(hdr[:]); err != nil {
		t.Fatalf("write chunk hdr: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close client: %v", err)
	}

	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "read chunk") {
		t.Fatalf("serve error = %v, want truncated chunk error", err)
	}
}

func writeInstreamPayload(t *testing.T, w io.Writer, payload []byte) {
	t.Helper()
	if _, err := io.WriteString(w, instream); err != nil {
		t.Fatalf("write instream: %v", err)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		t.Fatalf("write chunk hdr: %v", err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatalf("write chunk payload: %v", err)
	}
	binary.BigEndian.PutUint32(hdr[:], 0)
	if _, err := w.Write(hdr[:]); err != nil {
		t.Fatalf("write terminator: %v", err)
	}
}
