package main

import (
	"errors"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type countingTLSReporter struct{ n int }

func (c *countingTLSReporter) RecordTLS(time.Time, string, string, string, string) error {
	c.n++
	return nil
}

// TestTLSRPTSwitchGatesCounting verifies the switch defaults to on, stays on for
// missing rows, ignores failed reads (logging settings.read.fail), and stops
// recording once turned off.
func TestTLSRPTSwitchGatesCounting(t *testing.T) {
	sw := newTLSRPTSwitch()
	spool := &countingTLSReporter{}
	g := gatedTLSReporter{sw: sw, rec: spool}
	record := func() {
		if err := g.RecordTLS(time.Now(), "example.test", "sts", "mx.example.test", "certificate-expired"); err != nil {
			t.Fatal(err)
		}
	}
	read := func(on, found bool, err error) func() (directory.TLSRPTReportSettings, bool, error) {
		return func() (directory.TLSRPTReportSettings, bool, error) {
			return directory.TLSRPTReportSettings{Enabled: on}, found, err
		}
	}

	record()
	wantEqInt(t, spool.n, 1, "counted by default before first read")

	applyTLSRPTReportSetting(nil, read(false, false, nil), sw.on.Store)
	if !sw.Enabled() {
		t.Error("missing row turned TLS-RPT reporting off; default must stay on")
	}

	applyTLSRPTReportSetting(nil, read(false, true, nil), sw.on.Store)
	record()
	wantEqInt(t, spool.n, 1, "counted while off")

	sink := &sweepSink{}
	applyTLSRPTReportSetting(logging.New(sink), read(true, true, errors.New("db down")), sw.on.Store)
	if sw.Enabled() {
		t.Error("failed read changed TLS-RPT switch; it must remain unchanged")
	}
	if ev, ok := sink.find("settings.read.fail"); !ok {
		t.Error("failed read emitted no settings.read.fail event")
	} else if ev.Fields["settings"] != "tlsrpt-reports" || ev.Fields["error"] != "db down" {
		t.Errorf("settings.read.fail fields = %v", ev.Fields)
	}

	applyTLSRPTReportSetting(nil, read(true, true, nil), sw.on.Store)
	record()
	wantEqInt(t, spool.n, 2, "counted after turning back on")
}
