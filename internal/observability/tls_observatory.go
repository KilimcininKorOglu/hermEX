package observability

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

// TLSObservatoryStore persists aggregated daily TLS handshake counters.
type TLSObservatoryStore interface {
	RecordTLSObservatoryBatch(rows []directory.TLSObservatoryDelta) error
}

type tlsObsKey struct {
	day       string
	direction string
	protocol  string
	domainID  int64
	version   string
	curve     string
	policy    string
	outcome   string
}

var (
	tlsObsMu     sync.Mutex
	tlsObsBuf    = map[tlsObsKey]int64{}
	tlsObsStore  TLSObservatoryStore
	tlsObsLogger *logging.Logger
)

const tlsObsFlushInterval = 15 * time.Second

// FormatTLSVersion renders a crypto/tls version constant for reports and metrics.
func FormatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "none"
	}
}

// IANA TLS Supported Groups identifiers for post-quantum ML-KEM hybrids whose
// named crypto/tls constants vary across Go 1.24-1.26+ releases.
const (
	curveSecP256r1MLKEM768  tls.CurveID = 4587
	curveSecP384r1MLKEM1024 tls.CurveID = 4589
	curveMLKEM1024          tls.CurveID = 514
)

// FormatTLSCurve renders a negotiated TLS CurveID / key-share group identifier.
func FormatTLSCurve(c tls.CurveID) string {
	switch c {
	case 0:
		return "none"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case curveSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case curveSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case curveMLKEM1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	default:
		return fmt.Sprintf("group-%d", c)
	}
}

// IsPQCCurve reports whether curve is a post-quantum or hybrid ML-KEM key exchange.
func IsPQCCurve(c tls.CurveID) bool {
	switch c {
	case tls.X25519MLKEM768, curveSecP256r1MLKEM768, curveSecP384r1MLKEM1024, curveMLKEM1024:
		return true
	default:
		return false
	}
}

// RecordTLSHandshake increments Prometheus counters and buffers one daily
// observatory delta for asynchronous batch persistence.
func RecordTLSHandshake(ev directory.TLSObservatoryDelta) {
	day := strings.TrimSpace(ev.Day)
	if day == "" {
		day = time.Now().UTC().Format("2006-01-02")
	}
	dir := nonEmptyLabel(ev.Direction)
	proto := nonEmptyLabel(ev.Protocol)
	ver := strings.TrimSpace(ev.TLSVersion)
	if ver == "" {
		ver = "none"
	}
	curve := strings.TrimSpace(ev.TLSCurve)
	if curve == "" {
		curve = "none"
	}
	policy := nonEmptyLabel(ev.TLSPolicy)
	outcome := nonEmptyLabel(ev.Outcome)
	if outcome == "none" {
		outcome = "success"
	}
	cnt := ev.Sessions
	if cnt <= 0 {
		cnt = 1
	}
	_, ms := initRegistry()
	ms.tlsHandshakesTotal.WithLabelValues(dir, proto, ver, curve, policy, outcome).Add(float64(cnt))

	k := tlsObsKey{
		day: day, direction: dir, protocol: proto, domainID: ev.DomainID,
		version: ver, curve: curve, policy: policy, outcome: outcome,
	}
	tlsObsMu.Lock()
	if len(tlsObsBuf) < 4096 || tlsObsBuf[k] > 0 {
		tlsObsBuf[k] += cnt
	}
	tlsObsMu.Unlock()
}

// RecordDeliverabilityBounce increments the classified bounce counter.
func RecordDeliverabilityBounce(category, kind string) {
	_, ms := initRegistry()
	ms.deliverabilityBounces.WithLabelValues(nonEmptyLabel(category), nonEmptyLabel(kind)).Inc()
}

// SetDeliverabilityGauges updates cluster deliverability and PQC gauges.
func SetDeliverabilityGauges(pqcSharePct, policyFailPct, hardBouncePct float64) {
	_, ms := initRegistry()
	ms.tlsPQCSharePct.Set(pqcSharePct)
	ms.tlsPolicyFailRatePct.Set(policyFailPct)
	ms.deliverabilityHardPct.Set(hardBouncePct)
}

// StartTLSObservatoryFlusher periodically flushes buffered TLS handshake deltas
// into MariaDB and returns a stop function that performs a final flush.
func StartTLSObservatoryFlusher(ctx context.Context, store TLSObservatoryStore, logger *logging.Logger) func() {
	if store == nil {
		return func() {}
	}
	tlsObsMu.Lock()
	tlsObsStore = store
	tlsObsLogger = logger
	tlsObsMu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(tlsObsFlushInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				FlushTLSObservatoryNow()
				return
			case <-tick.C:
				FlushTLSObservatoryNow()
			}
		}
	}()
	return func() {
		FlushTLSObservatoryNow()
	}
}

// FlushTLSObservatoryNow writes all currently buffered TLS deltas to the active store.
func FlushTLSObservatoryNow() {
	tlsObsMu.Lock()
	store := tlsObsStore
	logger := tlsObsLogger
	if store == nil || len(tlsObsBuf) == 0 {
		tlsObsMu.Unlock()
		return
	}
	snap := tlsObsBuf
	tlsObsBuf = map[tlsObsKey]int64{}
	tlsObsMu.Unlock()

	rows := make([]directory.TLSObservatoryDelta, 0, len(snap))
	for k, cnt := range snap {
		rows = append(rows, directory.TLSObservatoryDelta{
			Day: k.day, Direction: k.direction, Protocol: k.protocol, DomainID: k.domainID,
			TLSVersion: k.version, TLSCurve: k.curve, TLSPolicy: k.policy, Outcome: k.outcome, Sessions: cnt,
		})
	}
	if err := store.RecordTLSObservatoryBatch(rows); err != nil {
		restoreTLSObsBuffer(snap)
		if logger != nil {
			logger.Warn(logging.TLS, "observatory.flush_failed", logging.Fields{"err": err.Error()})
		}
	}
}

func restoreTLSObsBuffer(snap map[tlsObsKey]int64) {
	tlsObsMu.Lock()
	defer tlsObsMu.Unlock()
	for k, cnt := range snap {
		if len(tlsObsBuf) < 4096 || tlsObsBuf[k] > 0 {
			tlsObsBuf[k] += cnt
		}
	}
}
