package antivirus

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Version queries clamd with zVERSION\x00 and returns the trimmed banner string
// (for example "ClamAV 1.4.2/27481/Thu Dec 19 04:20:00 2026").
func (s *Scanner) Version() (ver string, err error) {
	conn, err := s.dial(s.network, s.address, s.timeout)
	if err != nil {
		return "", fmt.Errorf("antivirus: dial clamd: %w", err)
	}
	defer func() {
		if cerr := conn.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("antivirus: close clamd connection: %w", cerr))
		}
	}()
	if s.timeout > 0 {
		if err := conn.SetDeadline(time.Now().Add(s.timeout)); err != nil {
			return "", fmt.Errorf("antivirus: set clamd deadline: %w", err)
		}
	}
	cmd := "zVERSION\x00"
	nw, err := io.WriteString(conn, cmd)
	if err != nil {
		return "", fmt.Errorf("antivirus: write VERSION to clamd: %w", err)
	}
	if nw != len(cmd) {
		return "", fmt.Errorf("antivirus: short write to clamd: %d/%d", nw, len(cmd))
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("antivirus: read clamd VERSION reply: %w", err)
	}
	ver = strings.TrimRight(string(reply), "\x00\r\n ")
	if ver == "" {
		return "", errors.New("antivirus: empty clamd VERSION reply")
	}
	return ver, nil
}

// ParseSignatureRevision extracts the database signature revision number from a
// clamd VERSION reply ("ClamAV <engine>/<revision>/<date>").
func ParseSignatureRevision(version string) string {
	trimmed := strings.TrimSpace(version)
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		return strings.TrimSpace(parts[1])
	}
	return trimmed
}
