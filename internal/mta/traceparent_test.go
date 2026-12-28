package mta

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

func (f *fakeTraceRecorder) FindLatestMessageTraceByOTelID(otelTraceID, recipient string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for tid, tr := range f.traces {
		if tr.OTelTraceID == otelTraceID && strings.EqualFold(tr.Recipient, recipient) {
			return tid, true, nil
		}
	}
	return "", false, nil
}

func TestUntrustedSMTPStartsFreshRootAndStripsTraceparent(t *testing.T) {
	rec := newFakeTraceRecorder(true)
	EnableMessageTrace(rec, 0, "smtp", nil)
	defer EnableMessageTrace(nil, 0, "", nil)

	mbox := t.TempDir()
	const forgedTP = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
	sendUntrustedTraceProbe(t, mbox, forgedTP)
	assertFreshRootTrace(t, rec, "<forged@outside.test>", "alice@local.test", forgedTP)
	assertStoredEMLStripped(t, mbox)
}

func sendUntrustedTraceProbe(t *testing.T, mbox, forgedTP string) {
	t.Helper()
	be := &Backend{Accounts: directory.StaticAccounts{"alice@local.test": {Password: "pw", MailboxPath: mbox}}}
	sessIface, err := be.NewSession("203.0.113.5:2525")
	if err != nil {
		t.Fatal(err)
	}
	sess := sessIface.(*session)
	if err := sess.Mail("sender@outside.test", smtp.MailParams{}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Rcpt("alice@local.test", smtp.RcptParams{}); err != nil {
		t.Fatal(err)
	}
	raw := "Message-ID: <forged@outside.test>\r\nFrom: sender@outside.test\r\nTo: alice@local.test\r\nTraceparent: " + forgedTP + "\r\nTracestate: evil=1\r\nSubject: Hi\r\n\r\nBody\r\n"
	if err := sess.Data(strings.NewReader(raw)); err != nil {
		t.Fatalf("Data failed: %v", err)
	}
}

func assertFreshRootTrace(t *testing.T, rec *fakeTraceRecorder, msgID, rcpt, forgedTP string) {
	t.Helper()
	tid, found, err := rec.FindLatestMessageTraceID(msgID, rcpt)
	if err != nil || !found {
		t.Fatalf("trace missing: found=%v err=%v", found, err)
	}
	tr := rec.traces[tid]
	if tr.OTelTraceID == "" || tr.OTelTraceID == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("untrusted SMTP adopted forged trace_id: %q", tr.OTelTraceID)
	}
	evs := rec.events[tid]
	if len(evs) == 0 || evs[0].ParentSpanID != "" || !strings.Contains(evs[0].DetailsJSON, forgedTP) {
		t.Fatalf("expected root receive event with external_traceparent detail, got %+v", evs)
	}
}

func assertStoredEMLStripped(t *testing.T, mbox string) {
	t.Helper()
	st, err := objectstore.OpenExisting(mbox)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestStore(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) == 0 {
		t.Fatalf("ListMessages = (%d, %v)", len(msgs), err)
	}
	for i := range msgs {
		assertMessageHeadersNoTrace(t, st, msgs[i].ID)
	}
}

func closeTestStore(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if cerr := st.Close(); cerr != nil {
		t.Errorf("close store: %v", cerr)
	}
}

func assertMessageHeadersNoTrace(t *testing.T, st *objectstore.Store, msgID int64) {
	t.Helper()
	props, pErr := st.GetMessageProperties(msgID, mapi.PrTransportMessageHeaders)
	if pErr != nil {
		t.Fatal(pErr)
	}
	v, ok := props.GetAnyCharset(mapi.PrTransportMessageHeaders)
	if !ok {
		return
	}
	hdrs, isStr := v.(string)
	if !isStr {
		t.Fatalf("PrTransportMessageHeaders type = %T, want string", v)
	}
	if strings.Contains(hdrs, "Traceparent:") || strings.Contains(hdrs, "Tracestate:") {
		t.Fatalf("stored headers leaked Traceparent/Tracestate: %q", hdrs)
	}
}

func TestAuthenticatedLMTPAndClusterPropagateTraceparent(t *testing.T) {
	rec := newFakeTraceRecorder(true)
	EnableMessageTrace(rec, 1, "smtp", nil)
	defer EnableMessageTrace(nil, 0, "", nil)

	const otelID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const upstreamSID = "00f067aa0ba902b7"
	const tp = "00-" + otelID + "-" + upstreamSID + "-00"
	seededTID, err := rec.RecordMessageTrace(directory.MessageTrace{
		OTelTraceID: otelID,
		Traceparent: tp,
		MessageID:   "<lmtp-hop@hermex.test>",
		Recipient:   "bob@local.test",
		Status:      directory.TraceStatusReceived,
	})
	if err != nil {
		t.Fatal(err)
	}
	mbox := t.TempDir()
	accts := directory.StaticAccounts{"bob@local.test": {Password: "pw", MailboxPath: mbox}}
	be := &Backend{Accounts: accts, LMTPSecret: []byte("lmtp-secret")}
	sessIface, err := be.NewLMTPSession("10.0.0.1:2525")
	if err != nil {
		t.Fatal(err)
	}
	sess := sessIface.(*session)
	if !sess.Auth("hermex-lmtp", "lmtp-secret") {
		t.Fatal("LMTP secret auth failed")
	}
	if err := sess.Mail("alice@local.test", smtp.MailParams{}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Rcpt("bob@local.test", smtp.RcptParams{}); err != nil {
		t.Fatal(err)
	}
	raw := "Message-ID: <lmtp-hop@hermex.test>\r\nTraceparent: " + tp + "\r\nSubject: Hop\r\n\r\nBody\r\n"
	sess.DataLMTP(strings.NewReader(raw), func(dErr error) {
		if dErr != nil {
			t.Fatalf("DataLMTP failed: %v", dErr)
		}
	})
	evs := rec.events[seededTID]
	if len(evs) == 0 || evs[0].ParentSpanID != upstreamSID || evs[0].NodeID != 1 {
		t.Fatalf("LMTP hop did not reuse/link trace %s: %+v", seededTID, evs)
	}
	assertClusterHTTPTraceLink(t, rec, mbox, accts, seededTID, otelID, upstreamSID, tp)
}

func assertClusterHTTPTraceLink(t *testing.T, rec *fakeTraceRecorder, mbox string, accts directory.StaticAccounts, seededTID, otelID, upstreamSID, tp string) {
	t.Helper()
	secret := []byte("cluster-trace-secret")
	h := NewClusterHandler(accts, nil, secret, nil)
	raw := []byte("Message-ID: <http-hop@hermex.test>\r\nTraceparent: " + tp + "\r\nSubject: HTTP\r\n\r\nBody\r\n")
	body, err := json.Marshal(DeliverRequest{
		From:        "alice@local.test",
		ReceivedAt:  time.Now().Unix(),
		Traceparent: tp,
		Items: []DeliverItem{{
			Address:     "bob@local.test",
			RawB64:      base64.StdEncoding.EncodeToString(raw),
			Folder:      int64(mapi.PrivateFIDInbox),
			TraceID:     seededTID,
			Traceparent: tp,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, ClusterDeliverPath, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	if err := cluster.StampOutboundHTTP(req, secret, 0, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("traceparent", tp)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("cluster deliver HTTP %d: %s", rr.Code, rr.Body.String())
	}
	evs := rec.events[seededTID]
	last := evs[len(evs)-1]
	if last.Stage != directory.TraceStageDelivery || last.ParentSpanID != upstreamSID || last.SpanID == "" || last.SpanID == upstreamSID {
		t.Fatalf("cluster HTTP event not linked to %s/%s: %+v", otelID, upstreamSID, last)
	}
	assertStoredEMLStripped(t, mbox)
}

func TestRelayQueueAndAttemptShareOTelTraceTree(t *testing.T) {
	rec := newFakeTraceRecorder(true)
	EnableMessageTrace(rec, 0, "smtp", nil)
	defer EnableMessageTrace(nil, 0, "", nil)

	sp, err := relay.Open(filepath.Join(t.TempDir(), "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Errorf("close spool: %v", cerr)
		}
	}()
	const otelID = "5bf92f3577b34da6a3ce929d0e0e4736"
	const enqSID = "11f067aa0ba902b7"
	const tp = "00-" + otelID + "-" + enqSID + "-00"
	tid, err := rec.RecordMessageTrace(directory.MessageTrace{
		OTelTraceID: otelID,
		Traceparent: tp,
		Recipient:   "ext@remote.test",
		Status:      directory.TraceStatusRelayed,
	})
	if err != nil {
		t.Fatal(err)
	}
	RecordRelayTraceEvent(relay.AttemptTrace{
		Item:         relay.Item{RecipientID: 1, Recipient: "ext@remote.test", Traceparent: tp},
		TraceID:      otelID,
		SpanID:       "22f067aa0ba902b7",
		ParentSpanID: enqSID,
		Stage:        directory.TraceStageRelayDelivered,
		Status:       directory.TraceStatusDelivered,
		RemoteHost:   "mx.remote.test",
		SMTPCode:     250,
		Summary:      "accepted",
		OccurredAt:   time.Now(),
	})
	evs := rec.events[tid]
	if len(evs) != 1 || evs[0].SpanID != "22f067aa0ba902b7" || evs[0].ParentSpanID != enqSID {
		t.Fatalf("RecordRelayTraceEvent did not correlate via otel_trace_id: %+v", evs)
	}
	if got := observability.ParseTraceparentTraceID(tp); got != otelID {
		t.Fatalf("unexpected trace ID %q", got)
	}
}
