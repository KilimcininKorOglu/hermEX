package main

import (
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/relay"
)

// tlsrptSwitch holds the operator's outbound TLS-RPT reporting switch as last read.
// It starts enabled to preserve prior always-on behavior until the first read runs.
type tlsrptSwitch struct{ on atomic.Bool }

func newTLSRPTSwitch() *tlsrptSwitch {
	sw := &tlsrptSwitch{}
	sw.on.Store(true)
	return sw
}

// Enabled reports the setting as last read.
func (s *tlsrptSwitch) Enabled() bool { return s.on.Load() }

// gatedTLSReporter records outbound TLS outcomes only while reporting is enabled.
type gatedTLSReporter struct {
	sw  *tlsrptSwitch
	rec relay.TLSReporter
}

// RecordTLS forwards one TLS outcome while reporting is enabled.
func (g gatedTLSReporter) RecordTLS(now time.Time, policyDomain, policyType, mxHost, resultType string) error {
	if !g.sw.Enabled() {
		return nil
	}
	return g.rec.RecordTLS(now, policyDomain, policyType, mxHost, resultType)
}

// applyTLSRPTReportSetting reads the stored setting and applies it. A read error
// leaves the switch unchanged and logs the failure; a missing row means on.
func applyTLSRPTReportSetting(logger *logging.Logger, read func() (directory.TLSRPTReportSettings, bool, error), set func(bool)) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, daemonName, "tlsrpt-reports", "leaving TLS-RPT reporting unchanged", err)
		return
	}
	if !found {
		set(true)
		return
	}
	set(s.Enabled)
}

// runTLSRPTReportMaintenance re-applies the setting every minute so an operator
// change takes effect without restarting the MTA.
func runTLSRPTReportMaintenance(logger *logging.Logger, read func() (directory.TLSRPTReportSettings, bool, error), set func(bool)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyTLSRPTReportSetting(logger, read, set)
	}
}
