package signature

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"io"
	"net/mail"
	"regexp"
	"slices"
	"strings"
)

// MaxMergeCSVBytes bounds uploaded CSV content size for Mail Merge.
const MaxMergeCSVBytes = 2 << 20

var reMergeVar = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}|\{([a-zA-Z0-9_.-]+)\}`)

// MergeRow is one validated Mail Merge recipient and its template variables.
type MergeRow struct {
	Email string            `json:"email"`
	Vars  map[string]string `json:"vars"`
}

// MergeRowError records a skipped or malformed CSV row.
type MergeRowError struct {
	Row    int    `json:"row"`
	Reason string `json:"reason"`
}

// ParsedCSV holds normalized headers, deduplicated valid recipients, and row errors.
type ParsedCSV struct {
	Headers    []string        `json:"headers"`
	EmailCol   string          `json:"email_col"`
	Recipients []MergeRow      `json:"recipients"`
	Errors     []MergeRowError `json:"errors,omitempty"`
}

// ParseMergeCSV parses RFC 4180 CSV bytes, detects the email column, validates
// addresses, rejects CR/LF header injection, and deduplicates recipients.
func ParseMergeCSV(raw []byte, maxRows int) (ParsedCSV, error) {
	if len(raw) == 0 {
		return ParsedCSV{}, errors.New("signature: empty csv payload")
	}
	if len(raw) > MaxMergeCSVBytes {
		return ParsedCSV{}, fmt.Errorf("signature: csv exceeds %d bytes", MaxMergeCSVBytes)
	}
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	r := csv.NewReader(bytes.NewReader(trimmed))
	r.FieldsPerRecord = -1
	hdr, err := r.Read()
	if err != nil {
		return ParsedCSV{}, fmt.Errorf("signature: invalid csv header: %w", err)
	}
	headers, emailIdx := normalizeCSVHeaders(hdr)
	if emailIdx < 0 {
		return ParsedCSV{}, errors.New("signature: csv must contain an email column")
	}
	return readMergeCSVRows(r, headers, emailIdx, maxRows)
}

func normalizeCSVHeaders(raw []string) ([]string, int) {
	headers := make([]string, len(raw))
	emailIdx := -1
	for i := range raw {
		h := strings.ToLower(strings.TrimSpace(raw[i]))
		h = strings.ReplaceAll(h, " ", "_")
		headers[i] = h
		if emailIdx < 0 && isEmailHeader(h) {
			emailIdx = i
		}
	}
	return headers, emailIdx
}

func isEmailHeader(h string) bool {
	switch h {
	case "email", "e-mail", "mail", "eposta", "e-posta", "email_address":
		return true
	default:
		return false
	}
}

func readMergeCSVRows(r *csv.Reader, headers []string, emailIdx, maxRows int) (ParsedCSV, error) {
	out := ParsedCSV{Headers: headers, EmailCol: headers[emailIdx]}
	seen := make(map[string]bool)
	rowNum := 1
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		rowNum++
		if err != nil {
			out.Errors = append(out.Errors, MergeRowError{Row: rowNum, Reason: "malformed csv row"})
			continue
		}
		if maxRows > 0 && len(out.Recipients) >= maxRows {
			return ParsedCSV{}, fmt.Errorf("signature: csv exceeds maximum of %d recipients", maxRows)
		}
		appendMergeRow(&out, seen, headers, emailIdx, rowNum, rec)
	}
	return out, nil
}

func appendMergeRow(out *ParsedCSV, seen map[string]bool, headers []string, emailIdx, rowNum int, rec []string) {
	if emailIdx >= len(rec) {
		out.Errors = append(out.Errors, MergeRowError{Row: rowNum, Reason: "missing email column"})
		return
	}
	rawEmail := strings.TrimSpace(rec[emailIdx])
	addr, ok := validateSingleEmail(rawEmail)
	if !ok {
		out.Errors = append(out.Errors, MergeRowError{Row: rowNum, Reason: "invalid email address"})
		return
	}
	if seen[addr] {
		out.Errors = append(out.Errors, MergeRowError{Row: rowNum, Reason: "duplicate recipient"})
		return
	}
	seen[addr] = true
	vars := make(map[string]string, len(headers)+1)
	for i := range headers {
		if i < len(rec) && headers[i] != "" {
			vars[headers[i]] = strings.TrimSpace(rec[i])
		}
	}
	vars["email"] = addr
	out.Recipients = append(out.Recipients, MergeRow{Email: addr, Vars: vars})
}

func validateSingleEmail(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return "", false
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil || parsed.Address == "" || !strings.Contains(parsed.Address, "@") {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address)), true
}

// RenderMergeMessage substitutes {{var}} and {var} placeholders in subject and
// body templates, escaping HTML values when isHTML is true and reporting any
// placeholder keys missing from vars.
func RenderMergeMessage(subjectTpl, bodyTpl string, isHTML bool, vars map[string]string) (subject, body string, missing []string) {
	normVars := normalizeVarsMap(vars)
	seenMissing := make(map[string]bool)
	subject = replaceMergeVars(subjectTpl, normVars, false, seenMissing)
	subject = sanitizeHeaderVal(subject)
	body = replaceMergeVars(bodyTpl, normVars, isHTML, seenMissing)
	for k := range seenMissing {
		missing = append(missing, k)
	}
	slices.Sort(missing)
	return subject, body, missing
}

func normalizeVarsMap(vars map[string]string) map[string]string {
	out := make(map[string]string, len(vars))
	for k, v := range vars {
		out[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return out
}

func replaceMergeVars(tpl string, vars map[string]string, escapeHTML bool, missing map[string]bool) string {
	return reMergeVar.ReplaceAllStringFunc(tpl, func(token string) string {
		m := reMergeVar.FindStringSubmatch(token)
		key := m[1]
		if key == "" {
			key = m[2]
		}
		low := strings.ToLower(strings.TrimSpace(key))
		val, ok := vars[low]
		if !ok {
			missing[low] = true
			return ""
		}
		if escapeHTML {
			return html.EscapeString(val)
		}
		return val
	})
}
