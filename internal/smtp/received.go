package smtp

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// buildReceived formats the RFC 5321 §4.4 trace header stamped at DATA time,
// matching the reference MDA form: "from <helo> (<rdns> [<ip>]) by <host> with
// <SMTP|SMTPS>; <date>". The protocol keyword is SMTP, with an S suffix when the
// link is TLS (RFC 3848); the reference does not distinguish EHLO or record AUTH in
// this token. rdns is the reverse-resolved name of the client address (reported as
// "unknown" when it did not resolve); an IPv6 client address carries the "IPv6:"
// address-literal tag. The header is CRLF-terminated and folds onto continuation
// lines, matching the dot-decoded body it is prepended to. helo is recorded
// verbatim when it is a printable name; an empty value, or one carrying a space
// or control byte, is reported as "unknown".
func buildReceived(helo, remoteAddr, rdns, hostname string, tls bool, now time.Time) string {
	return buildReceivedWithPriority(helo, remoteAddr, rdns, hostname, tls, 0, false, now)
}

// buildReceivedWithPriority formats the RFC 5321 §4.4 trace header and appends
// the RFC 6710 §7 PRIORITY clause when prioritySet is true.
func buildReceivedWithPriority(helo, remoteAddr, rdns, hostname string, tls bool, priority int, prioritySet bool, now time.Time) string {
	return buildReceivedWithExtras(helo, remoteAddr, rdns, hostname, tls, priority, prioritySet, nil, now)
}

// buildReceivedWithExtras formats the RFC 5321 §4.4 trace header with optional
// RFC 6710 PRIORITY and RFC 3865 §2.6 SOLICIT trace comment.
func buildReceivedWithExtras(helo, remoteAddr, rdns, hostname string, tls bool, priority int, prioritySet bool, solicit []string, now time.Time) string {
	with := "SMTP"
	if tls {
		with = "SMTPS"
	}
	ipTag := formatReceivedIP(remoteAddr)
	from := sanitizeTraceName(helo)
	rev := sanitizeTraceName(rdns)
	priClause := formatPriorityClause(priority, prioritySet)
	solClause := formatSolicitClause(solicit)
	date := now.Format("Mon, 02 Jan 2006 15:04:05 -0700")
	return fmt.Sprintf("Received: from %s (%s [%s])\r\n\tby %s with %s%s%s;\r\n\t%s\r\n",
		from, rev, ipTag, hostname, with, priClause, solClause, date)
}

func formatSolicitClause(solicit []string) string {
	if len(solicit) == 0 {
		return ""
	}
	return " (SOLICIT=" + strings.Join(solicit, ",") + ")"
}

func formatReceivedIP(remoteAddr string) string {
	ip := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = host
	}
	if strings.Contains(ip, ":") {
		return "IPv6:" + ip
	}
	return ip
}

func sanitizeTraceName(v string) string {
	if v == "" || !printableName(v) {
		return "unknown"
	}
	return v
}

func formatPriorityClause(priority int, set bool) string {
	if !set || priority < -9 || priority > 9 {
		return ""
	}
	return fmt.Sprintf(" PRIORITY %d", priority)
}

// lookupRDNS reverse-resolves the client address to a hostname for the Received
// header's from-clause, the way the reference records the connection's resolved
// domain. The lookup is bounded by a short timeout and degrades to "" (reported as
// "unknown") on failure, so a slow or missing PTR record cannot stall delivery.
func lookupRDNS(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, host)
	if err != nil || len(names) == 0 {
		return ""
	}
	name := strings.TrimSuffix(names[0], ".")
	if !printableName(name) {
		return ""
	}
	return name
}

// printableName reports whether s is usable inside a header value. A host name is
// printable ASCII with no spaces; a byte outside that range means the record is
// not a host name, and one of them (CR or LF) would end the header line.
func printableName(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}
