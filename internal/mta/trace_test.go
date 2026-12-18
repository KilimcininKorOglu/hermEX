package mta

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

type fakeTraceRecorder struct {
	mu       sync.Mutex
	seq      int
	traces   map[string]directory.MessageTrace
	events   map[string][]directory.MessageTraceEvent
	settings directory.MessageTraceSettings
}

func newFakeTraceRecorder(enabled bool) *fakeTraceRecorder {
	return &fakeTraceRecorder{
		traces:   make(map[string]directory.MessageTrace),
		events:   make(map[string][]directory.MessageTraceEvent),
		settings: directory.MessageTraceSettings{Enabled: enabled, RetentionDays: 30},
	}
}

func (f *fakeTraceRecorder) RecordMessageTrace(t directory.MessageTrace) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	tid := fmt.Sprintf("trace-%d", f.seq)
	t.TraceID = tid
	f.traces[tid] = t
	return tid, nil
}

func (f *fakeTraceRecorder) AppendMessageTraceEvent(traceID string, ev directory.MessageTraceEvent, patch directory.MessageTracePatch) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events[traceID] = append(f.events[traceID], ev)
	tr := f.traces[traceID]
	if patch.Status != nil {
		tr.Status = *patch.Status
	}
	if patch.StatusDetail != nil {
		tr.StatusDetail = *patch.StatusDetail
	}
	if patch.TLSVersion != nil {
		tr.TLSVersion = *patch.TLSVersion
	}
	if patch.TLSCipher != nil {
		tr.TLSCipher = *patch.TLSCipher
	}
	if patch.SpamScore != nil {
		tr.SpamScore = *patch.SpamScore
	}
	if patch.SpamVerdict != nil {
		tr.SpamVerdict = *patch.SpamVerdict
	}
	if patch.AVVerdict != nil {
		tr.AVVerdict = *patch.AVVerdict
	}
	f.traces[traceID] = tr
	return nil
}

func (f *fakeTraceRecorder) FindLatestMessageTraceID(messageID, recipient string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for tid, tr := range f.traces {
		if tr.MessageID == messageID && strings.EqualFold(tr.Recipient, recipient) {
			return tid, true, nil
		}
	}
	return "", false, nil
}

func (f *fakeTraceRecorder) GetMessageTraceSettings() (directory.MessageTraceSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, nil
}

type staticTraceScorer struct {
	verdict antispam.Verdict
}

func (s staticTraceScorer) Score(antispam.Input) antispam.Verdict { return s.verdict }

func TestSMTPSessionMessageTraceRecordsTimelineAndRelay(t *testing.T) {
	rec := newFakeTraceRecorder(true)
	EnableMessageTrace(rec, 1, "smtp", nil)
	defer EnableMessageTrace(nil, 0, "", nil)

	mbox := t.TempDir()
	accts := directory.StaticAccounts{"alice@local.test": {Password: "pw", MailboxPath: mbox}}
	be := &Backend{
		Accounts: accts,
		Scorer: staticTraceScorer{verdict: antispam.Verdict{
			Score: 1, Spam: false, SPF: antispam.AuthPass, DKIM: antispam.AuthPass, DMARC: antispam.AuthPass,
		}},
	}
	sessIface, err := be.NewSession("203.0.113.9:2525")
	if err != nil {
		t.Fatal(err)
	}
	sess := sessIface.(*session)
	sess.SetTLSState(tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384})
	if err := sess.Mail("sender@outside.test", smtp.MailParams{}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Rcpt("alice@local.test", smtp.RcptParams{}); err != nil {
		t.Fatal(err)
	}
	raw := []byte("Message-ID: <trace-e2e@outside.test>\r\nFrom: sender@outside.test\r\nTo: alice@local.test\r\nSubject: =?utf-8?Q?Merhaba_D=C3=BCnya?=\r\n\r\nHello\r\n")
	if err := sess.Data(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("Data failed: %v", err)
	}
	assertRecordedSMTPTimeline(t, rec, raw)
}

func assertRecordedSMTPTimeline(t *testing.T, rec *fakeTraceRecorder, raw []byte) {
	t.Helper()
	tid, found, err := rec.FindLatestMessageTraceID("<trace-e2e@outside.test>", "alice@local.test")
	if err != nil || !found {
		t.Fatalf("trace not recorded: found=%v err=%v", found, err)
	}
	tr := rec.traces[tid]
	if tr.TLSVersion != "TLS 1.3" || tr.Subject != "Merhaba Dünya" || tr.Status != directory.TraceStatusDelivered {
		t.Fatalf("unexpected trace summary: %+v", tr)
	}
	evs := rec.events[tid]
	if len(evs) < 3 || evs[0].Stage != directory.TraceStageReceive || evs[1].Stage != directory.TraceStageAntispam || evs[2].Stage != directory.TraceStageDelivery {
		t.Fatalf("unexpected timeline events: %+v", evs)
	}
	assertRelayTraceAppended(t, rec, tid, raw)
}

func TestMessageTraceDisabledSkipsRecording(t *testing.T) {
	rec := newFakeTraceRecorder(false)
	EnableMessageTrace(rec, 0, "webmail", nil)
	defer EnableMessageTrace(nil, 0, "", nil)

	tids := traceSubmissionStart(nil, "a@local.test", []string{"b@local.test"}, []byte("Message-ID: <off@local.test>\r\n\r\nHi"), "webmail", time.Now())
	if len(tids) != 0 || len(rec.traces) != 0 {
		t.Fatalf("disabled tracer must not record: tids=%v traces=%d", tids, len(rec.traces))
	}
}

func assertRelayTraceAppended(t *testing.T, rec *fakeTraceRecorder, tid string, raw []byte) {
	t.Helper()
	RecordRelayTraceEvent(relay.AttemptTrace{
		Item:       relay.Item{RecipientID: 9, Recipient: "alice@local.test", Body: raw, Attempts: 0},
		Stage:      directory.TraceStageRelayDelivered,
		Status:     directory.TraceStatusDelivered,
		RemoteHost: "mx.example.test",
		TLSVersion: "TLS 1.2",
		SMTPCode:   250,
		Summary:    "accepted",
		OccurredAt: time.Now(),
	})
	if len(rec.events[tid]) != 4 || rec.events[tid][3].Stage != directory.TraceStageRelayDelivered {
		t.Fatalf("relay event not appended: %+v", rec.events[tid])
	}
}
