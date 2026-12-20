package mta

import (
	"bufio"
	"bytes"
	"net/textproto"
	"strings"
	"sync/atomic"

	"hermex/internal/logging"
	"hermex/internal/relay"
)

// PriorityDirectory supplies per-domain default RFC 6710 MT-PRIORITY values.
type PriorityDirectory interface {
	DomainDefaultRelayPriority(domain string) (int, bool, error)
}

type priorityConfig struct {
	dir    PriorityDirectory
	logger *logging.Logger
}

var prioCtx atomic.Pointer[priorityConfig]

// EnablePriorityLanes installs the package-level domain priority resolver used
// when queueing outbound messages into relay priority lanes.
func EnablePriorityLanes(dir PriorityDirectory, logger *logging.Logger) {
	if dir == nil {
		prioCtx.Store(nil)
		return
	}
	prioCtx.Store(&priorityConfig{dir: dir, logger: logger})
}

// ResolveOutboundPriority determines the RFC 6710 MT-PRIORITY value (-9..9) for
// an outbound message using the precedence:
// transport rule > domain default > AUTH client parameter > message headers.
// Unauthenticated clients cannot raise priority above 0, but negative values are
// preserved (RFC 6710 §4.1).
func ResolveOutboundPriority(sender string, authed bool, clientPrio int, clientSet bool, rulePrio *int, raw []byte) int {
	if rulePrio != nil {
		return relay.ClampPriority(*rulePrio)
	}
	if dp, ok := lookupDomainRelayPriority(sender); ok {
		return relay.ClampPriority(dp)
	}
	if clientSet {
		return resolveClientPriority(authed, clientPrio)
	}
	if hp, ok := headerDerivedPriority(raw); ok {
		return hp
	}
	return 0
}

func lookupDomainRelayPriority(sender string) (int, bool) {
	cfg := prioCtx.Load()
	if cfg == nil || cfg.dir == nil {
		return 0, false
	}
	dom := domainPart(sender)
	if dom == "" {
		return 0, false
	}
	dp, found, err := cfg.dir.DomainDefaultRelayPriority(dom)
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "domain_relay_priority", "skipping domain default priority", err)
		return 0, false
	}
	return dp, found
}

func resolveClientPriority(authed bool, clientPrio int) int {
	if authed {
		return relay.ClampPriority(clientPrio)
	}
	if clientPrio > 0 {
		return 0
	}
	return relay.ClampPriority(clientPrio)
}

func headerDerivedPriority(raw []byte) (int, bool) {
	hdr := readMessageHeaders(raw)
	if len(hdr) == 0 {
		return 0, false
	}
	for _, v := range hdr.Values("Precedence") {
		low := strings.ToLower(strings.TrimSpace(v))
		if low == "bulk" || low == "list" {
			return -5, true
		}
	}
	for _, v := range hdr.Values("Importance") {
		if strings.ToLower(strings.TrimSpace(v)) == "high" {
			return 4, true
		}
	}
	return 0, false
}

func readMessageHeaders(raw []byte) textproto.MIMEHeader {
	if len(raw) == 0 {
		return nil
	}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	hdrBytes := raw
	if end >= 0 {
		hdrBytes = raw[:end+4]
	} else if lfEnd := bytes.Index(raw, []byte("\n\n")); lfEnd >= 0 {
		hdrBytes = raw[:lfEnd+2]
	}
	tp := textproto.NewReader(bufio.NewReader(bytes.NewReader(hdrBytes)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return nil
	}
	return hdr
}
