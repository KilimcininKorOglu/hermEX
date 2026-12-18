package siem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

const (
	// privateEnterpriseSDID uses IANA's documentation Private Enterprise Number (RFC 5612).
	privateEnterpriseSDID = "hermex@32473"
	utf8BOM               = "\xef\xbb\xbf"
)

func syslogSeverity(ev directory.AuditEvent) int {
	switch ev.Outcome {
	case directory.AuditOutcomeFailure:
		return 3 // Error
	case directory.AuditOutcomeDenied:
		return 4 // Warning
	}
	if isHighSensitivityAudit(ev) {
		return 5 // Notice
	}
	return 6 // Informational
}

func cefSeverity(ev directory.AuditEvent) int {
	switch ev.Outcome {
	case directory.AuditOutcomeFailure:
		return 8
	case directory.AuditOutcomeDenied:
		return 6
	}
	if isHighSensitivityAudit(ev) {
		return 5
	}
	return 3
}

func isHighSensitivityAudit(ev directory.AuditEvent) bool {
	if ev.Category == "compliance" || ev.Category == "role" || ev.Category == "audit" {
		return true
	}
	return strings.HasPrefix(ev.Action, "ediscovery") ||
		strings.HasPrefix(ev.Action, "dlp.") ||
		strings.HasPrefix(ev.Action, "litigation_hold") ||
		strings.HasPrefix(ev.Action, "av_quarantine")
}

func sanitizeSyslogToken(raw string, maxLen int, fallback string) string {
	var b strings.Builder
	for i := range len(raw) {
		ch := raw[i]
		if ch >= 33 && ch <= 126 {
			b.WriteByte(ch)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func escapeSDParamValue(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`, "\r", " ", "\n", " ")
	return r.Replace(raw)
}

func sanitizeSingleLine(raw string, maxLen int) string {
	clean := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(raw))
	if maxLen > 0 && len(clean) > maxLen {
		return clean[:maxLen]
	}
	return clean
}

// FormatRFC5424 renders one AuditEvent as an RFC 5424 syslog message with structured data and UTF-8 BOM.
func FormatRFC5424(ev directory.AuditEvent, host, appName string, facility int) string {
	hdr := buildRFC5424Header(ev, host, appName, facility)
	sd := buildRFC5424StructuredData(ev)
	msg := fmt.Sprintf("action=%s outcome=%s actor=%s target=%s details=%s",
		ev.Action, ev.Outcome, ev.Actor, ev.Target, sanitizeSingleLine(ev.DetailsJSON, 1024))
	return hdr + " " + sd + " " + utf8BOM + msg
}

func buildRFC5424Header(ev directory.AuditEvent, host, appName string, facility int) string {
	if facility < 0 || facility > 23 {
		facility = directory.DefaultSIEMFacility
	}
	pri := facility*8 + syslogSeverity(ev)
	ts := time.Unix(ev.OccurredAt, 0).UTC().Format(time.RFC3339)
	h := sanitizeSyslogToken(host, 255, "-")
	app := sanitizeSyslogToken(appName, 48, directory.DefaultSIEMAppName)
	proc := sanitizeSyslogToken(ev.Source, 128, "-")
	msgID := sanitizeSyslogToken(ev.Action, 32, "-")
	return fmt.Sprintf("<%d>1 %s %s %s %s %s", pri, ts, h, app, proc, msgID)
}

func buildRFC5424StructuredData(ev directory.AuditEvent) string {
	pairs := [][2]string{
		{"id", strconv.FormatInt(ev.ID, 10)},
		{"source", ev.Source},
		{"category", ev.Category},
		{"action", ev.Action},
		{"outcome", ev.Outcome},
		{"actor", ev.Actor},
		{"actorType", ev.ActorType},
		{"targetType", ev.TargetType},
		{"target", ev.Target},
		{"ip", ev.RemoteIP},
		{"corr", ev.CorrelationID},
		{"orgId", strconv.FormatInt(ev.OrgID, 10)},
		{"domainId", strconv.FormatInt(ev.DomainID, 10)},
		{"chainId", strconv.Itoa(ev.ChainID)},
		{"hash", ev.EventHash},
	}
	var b strings.Builder
	b.WriteString("[")
	b.WriteString(privateEnterpriseSDID)
	for i := range pairs {
		if pairs[i][1] == "" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(pairs[i][0])
		b.WriteString(`="`)
		b.WriteString(escapeSDParamValue(pairs[i][1]))
		b.WriteByte('"')
	}
	b.WriteByte(']')
	return b.String()
}

func escapeCEFHeader(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ")
	return r.Replace(strings.TrimSpace(raw))
}

func escapeCEFExt(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", " ", "\n", `\n`)
	return r.Replace(strings.TrimSpace(raw))
}

// FormatCEF renders one AuditEvent in ArcSight Common Event Format (CEF:0).
func FormatCEF(ev directory.AuditEvent) string {
	sigID := escapeCEFHeader(ev.Action)
	if sigID == "" {
		sigID = "audit.event"
	}
	name := escapeCEFHeader(ev.Category + ":" + ev.Action)
	sev := cefSeverity(ev)
	ext := buildCEFExtensions(ev)
	return fmt.Sprintf("CEF:0|hermEX|hermEX|1.0|%s|%s|%d|%s", sigID, name, sev, ext)
}

func buildCEFExtensions(ev directory.AuditEvent) string {
	pairs := [][2]string{
		{"rt", strconv.FormatInt(ev.OccurredAt*1000, 10)},
		{"externalId", strconv.FormatInt(ev.ID, 10)},
		{"cat", ev.Category},
		{"act", ev.Action},
		{"outcome", ev.Outcome},
		{"suser", ev.Actor},
		{"suid", strconv.FormatInt(ev.ActorUserID, 10)},
		{"src", ev.RemoteIP},
		{"cs1", ev.Target},
		{"cs1Label", "target"},
		{"cs2", ev.Source},
		{"cs2Label", "source"},
		{"cs3", ev.CorrelationID},
		{"cs3Label", "correlationId"},
		{"msg", sanitizeSingleLine(ev.DetailsJSON, 1024)},
	}
	var parts []string
	for i := range pairs {
		if pairs[i][1] == "" {
			continue
		}
		parts = append(parts, pairs[i][0]+"="+escapeCEFExt(pairs[i][1]))
	}
	return strings.Join(parts, " ")
}

func escapeLEEFHeader(raw string) string {
	r := strings.NewReplacer(`|`, `\|`, "\t", " ", "\r", " ", "\n", " ")
	return r.Replace(strings.TrimSpace(raw))
}

func escapeLEEFValue(raw string) string {
	r := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ")
	return r.Replace(strings.TrimSpace(raw))
}

// FormatLEEF renders one AuditEvent in IBM QRadar LEEF 2.0 format (tab-delimited attributes).
func FormatLEEF(ev directory.AuditEvent) string {
	evID := escapeLEEFHeader(ev.Action)
	if evID == "" {
		evID = "audit.event"
	}
	pairs := [][2]string{
		{"devTime", strconv.FormatInt(ev.OccurredAt, 10)},
		{"devTimeFormat", "epoch"},
		{"eventSeqId", strconv.FormatInt(ev.ID, 10)},
		{"cat", ev.Category},
		{"sev", strconv.Itoa(cefSeverity(ev))},
		{"action", ev.Action},
		{"outcome", ev.Outcome},
		{"usrName", ev.Actor},
		{"src", ev.RemoteIP},
		{"resource", ev.Target},
		{"source", ev.Source},
		{"correlationId", ev.CorrelationID},
		{"details", sanitizeSingleLine(ev.DetailsJSON, 1024)},
	}
	var attrs []string
	for i := range pairs {
		if pairs[i][1] == "" {
			continue
		}
		attrs = append(attrs, pairs[i][0]+"="+escapeLEEFValue(pairs[i][1]))
	}
	return fmt.Sprintf("LEEF:2.0|hermEX|hermEX|1.0|%s|\t|%s", evID, strings.Join(attrs, "\t"))
}

// RenderAuditCEF encodes a slice of audit events as newline-separated CEF:0 lines.
func RenderAuditCEF(items []directory.AuditEvent) []byte {
	var buf bytes.Buffer
	for i := range items {
		buf.WriteString(FormatCEF(items[i]))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// RenderAuditLEEF encodes a slice of audit events as newline-separated LEEF:2.0 lines.
func RenderAuditLEEF(items []directory.AuditEvent) []byte {
	var buf bytes.Buffer
	for i := range items {
		buf.WriteString(FormatLEEF(items[i]))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// FormatSyslogWireMessage formats an AuditEvent for Syslog TLS delivery in RFC 5424, CEF, or LEEF format.
func FormatSyslogWireMessage(sink directory.SIEMSink, ev directory.AuditEvent, host string) string {
	switch sink.Format {
	case directory.SIEMFormatCEF:
		return buildRFC5424Header(ev, host, sink.AppName, sink.Facility) + " - " + FormatCEF(ev)
	case directory.SIEMFormatLEEF:
		return buildRFC5424Header(ev, host, sink.AppName, sink.Facility) + " - " + FormatLEEF(ev)
	default:
		return FormatRFC5424(ev, host, sink.AppName, sink.Facility)
	}
}

// FrameSyslogMessage wraps a syslog message using RFC 5425 §4.3 octet-counting or RFC 6587 §3.4.2 newline framing.
func FrameSyslogMessage(msg, framing string) []byte {
	if framing == directory.SIEMFramingNewline {
		clean := strings.NewReplacer("\r", " ", "\n", " ").Replace(msg)
		return []byte(clean + "\n")
	}
	return fmt.Appendf(nil, "%d %s", len(msg), msg)
}

// FormatSplunkHECEvent marshals one AuditEvent into a Splunk HTTP Event Collector JSON line.
func FormatSplunkHECEvent(sink directory.SIEMSink, ev directory.AuditEvent, host string) ([]byte, error) {
	var eventBody any = ev
	switch sink.Format {
	case directory.SIEMFormatCEF:
		eventBody = FormatCEF(ev)
	case directory.SIEMFormatLEEF:
		eventBody = FormatLEEF(ev)
	case directory.SIEMFormatRFC5424:
		eventBody = FormatRFC5424(ev, host, sink.AppName, sink.Facility)
	}
	payload := map[string]any{
		"time":       ev.OccurredAt,
		"host":       sanitizeSyslogToken(host, 255, "hermex"),
		"source":     sink.HECSource,
		"sourcetype": sink.HECSourcetype,
		"event":      eventBody,
	}
	if sink.HECIndex != "" {
		payload["index"] = sink.HECIndex
	}
	return json.Marshal(payload)
}
