package directory

import (
	"errors"
	"testing"
	"time"
)

func seedMessageTraceDir(t *testing.T) (*SQLDirectory, int64, int64) {
	t.Helper()
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	domA := mustCreateDomain(t, d, t.TempDir(), "trace-a.test")
	domB := mustCreateDomain(t, d, t.TempDir(), "trace-b.test")
	return d, domA, domB
}

func TestMessageTraceLifecycleAndTimeline(t *testing.T) {
	d, domA, domB := seedMessageTraceDir(t)
	if domA == 0 || domB == 0 {
		t.Fatalf("seedMessageTraceDir returned zero domain id: domA=%d domB=%d", domA, domB)
	}
	now := time.Now().Unix()
	traceID, err := d.RecordMessageTrace(MessageTrace{
		MessageID:  "<m1@trace-a.test>",
		Direction:  TraceDirectionInbound,
		Source:     "smtp",
		Sender:     "sender@outside.test",
		Recipient:  "alice@trace-a.test",
		Subject:    "Quarterly Report",
		SizeBytes:  2048,
		RemoteIP:   "203.0.113.10",
		TLSVersion: "TLS 1.3",
		TLSCipher:  "TLS_AES_256_GCM_SHA384",
		StartedAt:  now,
	})
	if err != nil || traceID == "" {
		t.Fatalf("RecordMessageTrace failed: id=%q err=%v", traceID, err)
	}
	score := 2
	av := "clean"
	spam := "ham"
	status := TraceStatusDelivered
	if err := d.AppendMessageTraceEvent(traceID, MessageTraceEvent{
		Stage: TraceStageAntispam, Status: "ham", Summary: "score=2", OccurredAt: now + 1,
	}, MessageTracePatch{SpamScore: &score, SpamVerdict: &spam}); err != nil {
		t.Fatalf("AppendMessageTraceEvent antispam: %v", err)
	}
	if err := d.AppendMessageTraceEvent(traceID, MessageTraceEvent{
		Stage: TraceStageDelivery, Status: TraceStatusDelivered, Summary: "filed to Inbox", OccurredAt: now + 2,
	}, MessageTracePatch{AVVerdict: &av, Status: &status}); err != nil {
		t.Fatalf("AppendMessageTraceEvent delivery: %v", err)
	}
	assertTraceDetailAndLookup(t, d, traceID, domA)
}

func assertTraceDetailAndLookup(t *testing.T, d *SQLDirectory, traceID string, domA int64) {
	t.Helper()
	gotID, found, err := d.FindLatestMessageTraceID("<m1@trace-a.test>", "alice@trace-a.test")
	if err != nil || !found || gotID != traceID {
		t.Fatalf("FindLatestMessageTraceID = (%q, %v, %v), want %q", gotID, found, err, traceID)
	}
	if emptyID, emptyFound, eErr := d.FindLatestMessageTraceID("", "alice@trace-a.test"); eErr != nil || emptyFound || emptyID != "" {
		t.Fatalf("empty Message-ID must not match: id=%q found=%v err=%v", emptyID, emptyFound, eErr)
	}
	assertTraceSummaryAndEvents(t, d, traceID, domA)
}

func TestMessageTraceScopeFiltersAndFailClosed(t *testing.T) {
	d, domA, domB := seedMessageTraceDir(t)
	now := time.Now().Unix()
	if tidA, err := d.RecordMessageTrace(MessageTrace{
		MessageID: "<a@trace-a.test>", Sender: "a@trace-a.test", Recipient: "ext@remote.test",
		Direction: TraceDirectionOutbound, Source: "webmail", Subject: "Alpha", Status: TraceStatusRelayed, StartedAt: now,
	}); err != nil || tidA == "" {
		t.Fatalf("RecordMessageTrace A: id=%q err=%v", tidA, err)
	}
	if tidB, err := d.RecordMessageTrace(MessageTrace{
		MessageID: "<b@trace-b.test>", Sender: "b@trace-b.test", Recipient: "ext@remote.test",
		Direction: TraceDirectionOutbound, Source: "smtp", Subject: "Beta", Status: TraceStatusBounced, StartedAt: now,
	}); err != nil || tidB == "" {
		t.Fatalf("RecordMessageTrace B: id=%q err=%v", tidB, err)
	}
	empty, emptyTotal, err := d.ListMessageTraces(MessageTraceFilter{})
	if err != nil || emptyTotal != 0 || len(empty) != 0 {
		t.Fatalf("empty scope must fail closed: len=%d total=%d err=%v", len(empty), emptyTotal, err)
	}
	assertTraceScopeQueries(t, d, domA, domB)
}

func TestMessageTraceSettingsValidationAndPrune(t *testing.T) {
	d, domA, domB := seedMessageTraceDir(t)
	if domA == 0 || domB == 0 {
		t.Fatalf("seedMessageTraceDir returned zero domain id: domA=%d domB=%d", domA, domB)
	}
	def, err := d.GetMessageTraceSettings()
	if err != nil || !def.Enabled || def.RetentionDays != DefaultMessageTraceRetentionDays {
		t.Fatalf("unexpected default settings: %+v err=%v", def, err)
	}
	if err := d.SetMessageTraceSettings(MessageTraceSettings{Enabled: true, RetentionDays: 0}); !errors.Is(err, ErrInvalidMessageTraceSettings) {
		t.Fatalf("want ErrInvalidMessageTraceSettings for 0 days, got %v", err)
	}
	if err := d.SetMessageTraceSettings(MessageTraceSettings{Enabled: true, RetentionDays: 9999}); !errors.Is(err, ErrInvalidMessageTraceSettings) {
		t.Fatalf("want ErrInvalidMessageTraceSettings for 9999 days, got %v", err)
	}
	if err := d.SetMessageTraceSettings(MessageTraceSettings{Enabled: false, RetentionDays: 14}); err != nil {
		t.Fatalf("SetMessageTraceSettings valid: %v", err)
	}
	assertTracePruneCascade(t, d)
}

func assertTraceSummaryAndEvents(t *testing.T, d *SQLDirectory, traceID string, domA int64) {
	t.Helper()
	det, ok, gErr := d.GetMessageTrace(traceID)
	if gErr != nil || !ok {
		t.Fatalf("GetMessageTrace failed: ok=%v err=%v", ok, gErr)
	}
	if det.Trace.RecipientDomainID != domA || det.Trace.Status != TraceStatusDelivered || det.Trace.SpamScore != 2 || det.Trace.AVVerdict != "clean" {
		t.Fatalf("unexpected trace summary: %+v", det.Trace)
	}
	if len(det.Events) != 2 || det.Events[0].Stage != TraceStageAntispam || det.Events[1].Stage != TraceStageDelivery {
		t.Fatalf("unexpected event order: %+v", det.Events)
	}
}

func assertTraceScopeQueries(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	scoped, scopedTotal, err := d.ListMessageTraces(MessageTraceFilter{DomainIDs: []int64{domA}})
	if err != nil || scopedTotal != 1 || len(scoped) != 1 || scoped[0].SenderDomainID != domA {
		t.Fatalf("domA scope mismatch: total=%d items=%+v err=%v", scopedTotal, scoped, err)
	}
	all, total, err := d.ListMessageTraces(MessageTraceFilter{AllScopes: true, Status: TraceStatusBounced, Query: "Beta"})
	if err != nil || total != 1 || len(all) != 1 || all[0].RecipientDomainID != 0 || all[0].SenderDomainID != domB {
		t.Fatalf("status+query filter mismatch: total=%d items=%+v err=%v", total, all, err)
	}
}

func assertTracePruneCascade(t *testing.T, d *SQLDirectory) {
	t.Helper()
	old := time.Now().Add(-40 * 24 * time.Hour).Unix()
	oldID, err := d.RecordMessageTrace(MessageTrace{MessageID: "<old@test>", Sender: "a@trace-a.test", Recipient: "b@trace-a.test", StartedAt: old})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AppendMessageTraceEvent(oldID, MessageTraceEvent{Stage: TraceStageReceive, Status: TraceStatusReceived, OccurredAt: old}, MessageTracePatch{}); err != nil {
		t.Fatal(err)
	}
	deleted, err := d.PruneMessageTraces(time.Now().Add(-14 * 24 * time.Hour).Unix())
	if err != nil || deleted != 1 {
		t.Fatalf("PruneMessageTraces = (%d, %v), want (1, nil)", deleted, err)
	}
	if gotDet, found, gErr := d.GetMessageTrace(oldID); gErr != nil || found || gotDet.Trace.TraceID != "" {
		t.Fatalf("pruned trace must be absent: found=%v err=%v", found, gErr)
	}
}
