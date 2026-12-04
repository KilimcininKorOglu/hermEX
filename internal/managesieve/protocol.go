package managesieve

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"hermex/internal/netline"
)

const (
	defaultMaxLineBytes = 8192
	maxCommandArgs      = 4
)

var (
	errLineTooLong    = errors.New("managesieve: command line too long")
	errLiteralTooBig  = errors.New("managesieve: literal exceeds maximum size")
	errSyntax         = errors.New("managesieve: syntax error")
	errUnexpectedCRLF = errors.New("managesieve: unexpected end of command")
)

type parsedCommand struct {
	name string
	args []string
}

func readCommand(br *bufio.Reader, maxLine int, maxLit int64) (parsedCommand, error) {
	if maxLine <= 0 {
		maxLine = defaultMaxLineBytes
	}
	line, err := netline.ReadLine(br, maxLine)
	if errors.Is(err, netline.ErrTooLong) {
		return parsedCommand{}, errLineTooLong
	}
	if err != nil {
		return parsedCommand{}, err
	}
	cmd, rest := splitFirstWord(line)
	if cmd == "" {
		return parsedCommand{}, errSyntax
	}
	args, err := readArgs(br, rest, maxLine, maxLit)
	if err != nil {
		return parsedCommand{}, err
	}
	return parsedCommand{name: strings.ToUpper(cmd), args: args}, nil
}

func readArgs(br *bufio.Reader, rest string, maxLine int, maxLit int64) ([]string, error) {
	var args []string
	cur := strings.TrimSpace(rest)
	for cur != "" {
		if len(args) >= maxCommandArgs {
			return nil, errSyntax
		}
		val, next, isLit, litLen, err := nextToken(cur)
		if err != nil {
			return nil, err
		}
		if isLit {
			lit, after, err := readLiteralArg(br, litLen, maxLine, maxLit)
			if err != nil {
				return nil, err
			}
			args = append(args, lit)
			cur = strings.TrimSpace(after)
			continue
		}
		args = append(args, val)
		cur = strings.TrimSpace(next)
	}
	return args, nil
}

func nextToken(s string) (val, next string, isLit bool, litLen int64, err error) {
	if s[0] == '"' {
		val, next, err := parseQuoted(s)
		return val, next, false, 0, err
	}
	if s[0] == '{' {
		n, rest, err := parseLiteralHeader(s)
		return "", rest, true, n, err
	}
	w, rem := splitFirstWord(s)
	return w, rem, false, 0, nil
}

func readLiteralArg(br *bufio.Reader, n int64, maxLine int, maxLit int64) (string, string, error) {
	if n < 0 || (maxLit > 0 && n > maxLit) {
		return "", "", errLiteralTooBig
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", "", errUnexpectedCRLF
		}
	}
	tail, err := netline.ReadLine(br, maxLine)
	if errors.Is(err, netline.ErrTooLong) {
		return "", "", errLineTooLong
	}
	if err != nil {
		return "", "", err
	}
	return string(buf), tail, nil
}

func readStringLine(br *bufio.Reader, maxLine int, maxLit int64) (string, error) {
	line, err := netline.ReadLine(br, maxLine)
	if errors.Is(err, netline.ErrTooLong) {
		return "", errLineTooLong
	}
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", errSyntax
	}
	val, rem, isLit, litLen, err := nextToken(trimmed)
	if err != nil {
		return "", err
	}
	if isLit {
		lit, after, err := readLiteralArg(br, litLen, maxLine, maxLit)
		if err != nil || strings.TrimSpace(after) != "" {
			return "", errSyntax
		}
		return lit, nil
	}
	if strings.TrimSpace(rem) != "" {
		return "", errSyntax
	}
	return val, nil
}

func splitFirstWord(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", ""
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func parseQuoted(s string) (string, string, error) {
	var out []byte
	for i := 1; i < len(s); i++ {
		if s[i] == '"' {
			return string(out), s[i+1:], nil
		}
		if s[i] == '\\' {
			i++
			if i >= len(s) {
				return "", "", errSyntax
			}
		}
		out = append(out, s[i])
	}
	return "", "", errSyntax
}

func parseLiteralHeader(s string) (int64, string, error) {
	if !strings.HasSuffix(s, "+}") && !strings.HasSuffix(s, "}") {
		return 0, "", errSyntax
	}
	end := strings.IndexByte(s, '}')
	if end < 0 || strings.TrimSpace(s[end+1:]) != "" {
		return 0, "", errSyntax
	}
	inner := s[1:end]
	inner = strings.TrimSuffix(inner, "+")
	n, err := strconv.ParseInt(inner, 10, 64)
	if err != nil || n < 0 {
		return 0, "", errSyntax
	}
	return n, "", nil
}

func quoteMS(s string) string {
	var out []byte
	out = append(out, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' {
			c = ' '
		}
		if c == '"' || c == '\\' {
			out = append(out, '\\')
		}
		out = append(out, c)
	}
	out = append(out, '"')
	return string(out)
}

func writeMS(bw *bufio.Writer, werr *error, s string) {
	if *werr != nil {
		return
	}
	if _, err := bw.WriteString(s); err != nil {
		*werr = err
	}
}

func writeStatus(bw *bufio.Writer, werr *error, kind, code, msg string) {
	line := kind
	if code != "" {
		line += " (" + code + ")"
	}
	if msg != "" {
		line += " " + quoteMS(msg)
	}
	writeMS(bw, werr, line+"\r\n")
}

func writeCapLine(bw *bufio.Writer, werr *error, name string, values ...string) {
	var parts []string
	parts = append(parts, quoteMS(name))
	for i := range values {
		parts = append(parts, quoteMS(values[i]))
	}
	writeMS(bw, werr, strings.Join(parts, " ")+"\r\n")
}

func writeLiteralResponse(bw *bufio.Writer, werr *error, s string) {
	writeMS(bw, werr, fmt.Sprintf("{%d}\r\n%s\r\n", len(s), s))
}
