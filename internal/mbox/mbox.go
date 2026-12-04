// Package mbox implements streaming RFC 4155 (application/mbox) reading and
// writing with reversible MBOXRD From-line escaping and objectstore helpers.
package mbox

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// DefaultMaxMessageBytes bounds a single message read from an mbox stream (64 MiB).
const DefaultMaxMessageBytes int64 = 64 << 20

// ErrMessageTooLarge is returned when a message exceeds MaxMessageBytes.
var ErrMessageTooLarge = errors.New("mbox: message exceeds maximum allowed size")

// ErrInvalidFormat is returned when non-empty input does not start with an RFC 4155 From separator.
var ErrInvalidFormat = errors.New("mbox: expected RFC 4155 'From ' separator line")

// Message holds one extracted RFC 5322 message and its envelope metadata.
type Message struct {
	Raw    []byte
	Sender string
	Date   time.Time
}

// Reader streams messages sequentially from an RFC 4155 mbox source.
type Reader struct {
	br      *bufio.Reader
	maxMsg  int64
	pending string
	hasPend bool
	started bool
}

// NewReader creates a streaming mbox reader enforcing a per-message cap.
func NewReader(r io.Reader, maxMsgBytes int64) *Reader {
	if maxMsgBytes <= 0 {
		maxMsgBytes = DefaultMaxMessageBytes
	}
	return &Reader{
		br:     bufio.NewReaderSize(r, 64*1024),
		maxMsg: maxMsgBytes,
	}
}

func (r *Reader) readNextLine() (string, error) {
	if r.hasPend {
		line := r.pending
		r.pending = ""
		r.hasPend = false
		return line, nil
	}
	line, err := r.br.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	if err == io.EOF && line == "" {
		return "", io.EOF
	}
	if int64(len(line)) > r.maxMsg {
		return "", ErrMessageTooLarge
	}
	return line, nil
}

func (r *Reader) findFirstSeparator() (string, error) {
	for {
		line, err := r.readNextLine()
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "From ") {
			r.started = true
			return trimmed, nil
		}
		if !r.started {
			return "", ErrInvalidFormat
		}
	}
}

// Next returns the next message in the mbox stream, or (nil, nil) at EOF.
func (r *Reader) Next() (*Message, error) {
	sep, err := r.findFirstSeparator()
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sender, date := parseFromLine(sep)
	raw, err := r.readMessageBody()
	if err != nil {
		return nil, err
	}
	return &Message{Raw: raw, Sender: sender, Date: date}, nil
}

func (r *Reader) readMessageBody() ([]byte, error) {
	var out bytes.Buffer
	prevBlank := false
	for {
		line, err := r.readNextLine()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if prevBlank && strings.HasPrefix(trimmed, "From ") {
			r.pending = line
			r.hasPend = true
			break
		}
		prevBlank = trimmed == ""
		if err := appendMboxLine(&out, trimmed, r.maxMsg); err != nil {
			return nil, err
		}
	}
	return trimTrailingBlankCRLF(out.Bytes()), nil
}

func appendMboxLine(out *bytes.Buffer, trimmed string, maxMsg int64) error {
	unescaped := unescapeMBOXRD(trimmed)
	if int64(out.Len()+len(unescaped)+2) > maxMsg {
		return ErrMessageTooLarge
	}
	if _, err := out.WriteString(unescaped); err != nil {
		return err
	}
	_, err := out.WriteString("\r\n")
	return err
}

func trimTrailingBlankCRLF(b []byte) []byte {
	return bytes.TrimSuffix(b, []byte("\r\n\r\n"))
}

func unescapeMBOXRD(line string) string {
	stripped := strings.TrimLeft(line, ">")
	if len(stripped) < len(line) && strings.HasPrefix(stripped, "From ") {
		return line[1:]
	}
	return line
}

func parseFromLine(line string) (string, time.Time) {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "From "))
	if rest == "" {
		return "MAILER-DAEMON", time.Now().UTC()
	}
	sp := strings.IndexAny(rest, " \t")
	if sp < 0 {
		return rest, time.Now().UTC()
	}
	sender := rest[:sp]
	tsRaw := strings.TrimSpace(rest[sp+1:])
	if ts, ok := parseMboxTime(tsRaw); ok {
		return sender, ts
	}
	return sender, time.Now().UTC()
}

var mboxDateLayouts = []string{
	time.ANSIC,
	time.UnixDate,
	time.RFC1123Z,
	time.RFC1123,
	time.RFC822Z,
	time.RFC822,
	time.RFC3339,
	"Mon Jan 2 15:04:05 2006 -0700",
}

func parseMboxTime(raw string) (time.Time, bool) {
	for _, layout := range mboxDateLayouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// Writer formats RFC 5322 messages into an RFC 4155 MBOXRD stream.
type Writer struct {
	bw *bufio.Writer
}

// NewWriter wraps w as a buffered MBOXRD writer.
func NewWriter(w io.Writer) *Writer {
	return &Writer{bw: bufio.NewWriterSize(w, 64*1024)}
}

// WriteMessage writes a single RFC 5322 message preceded by a From separator line.
func (w *Writer) WriteMessage(raw []byte, date time.Time, sender string) error {
	if date.IsZero() {
		date = time.Now().UTC()
	}
	hdr := fmt.Sprintf("From %s %s\n", sanitizeMboxSender(sender), date.UTC().Format(time.ANSIC))
	if _, err := w.bw.WriteString(hdr); err != nil {
		return err
	}
	if err := w.writeEscapedBody(raw); err != nil {
		return err
	}
	if _, err := w.bw.WriteString("\n"); err != nil {
		return err
	}
	return w.bw.Flush()
}

func (w *Writer) writeEscapedBody(raw []byte) error {
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	normalized = bytes.TrimSuffix(normalized, []byte("\n"))
	lines := bytes.Split(normalized, []byte("\n"))
	for _, line := range lines {
		s := string(line)
		if isFromEscapable(s) {
			if err := w.bw.WriteByte('>'); err != nil {
				return err
			}
		}
		if _, err := w.bw.WriteString(s + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func isFromEscapable(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, ">"), "From ")
}

func sanitizeMboxSender(sender string) string {
	s := strings.TrimSpace(sender)
	s = strings.Trim(s, "<>")
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "MAILER-DAEMON"
	}
	return s
}
