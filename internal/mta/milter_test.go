package mta

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	gomilter "github.com/d--j/go-milter"

	"hermex/internal/antibec"
	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/milter"
	"hermex/internal/smtp"
	"hermex/internal/transportrule"
)

type fakeMilterQuar struct {
	entries []directory.QuarantineEntry
	payload []byte
}

func (f *fakeMilterQuar) QuarantineMessage(e directory.QuarantineEntry) (int64, error) {
	f.entries = append(f.entries, e)
	return int64(len(f.entries)), nil
}

func (f *fakeMilterQuar) SaveQuarantinePayload(_ int64, body []byte, _ int64) error {
	f.payload = append([]byte(nil), body...)
	return nil
}

func (f *fakeMilterQuar) GetAVQuarantineSettings() (directory.AVQuarantineSettings, error) {
	return directory.AVQuarantineSettings{RetainDays: 14}, nil
}

type fakeSessionMilter struct {
	gomilter.NoOpMilter
	fn func(m gomilter.Modifier) (*gomilter.Response, error)
}

func (f *fakeSessionMilter) EndOfMessage(m gomilter.Modifier) (*gomilter.Response, error) {
	return f.fn(m)
}

func startLocalMilter(t *testing.T, fn func(m gomilter.Modifier) (*gomilter.Response, error)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := gomilter.NewServer(
		gomilter.WithMilter(func() gomilter.Milter { return &fakeSessionMilter{fn: fn} }),
		gomilter.WithActions(gomilter.OptAddHeader|gomilter.OptChangeBody|gomilter.OptAddRcpt|gomilter.OptRemoveRcpt|gomilter.OptQuarantine|gomilter.OptChangeFrom),
	)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if sErr := srv.Shutdown(ctx); sErr != nil {
			t.Errorf("shutdown: %v", sErr)
		}
		if err := <-done; err != nil && err != gomilter.ErrServerClosed {
			t.Errorf("serve: %v", err)
		}
	})
	return ln.Addr().String()
}

func TestSessionMilterMutationsQuarantineAndReject(t *testing.T) {
	t.Cleanup(ClearMilterState)
	addr := startLocalMilter(t, func(m gomilter.Modifier) (*gomilter.Response, error) {
		if err := m.AddHeader("X-Milter-Test", "applied"); err != nil {
			return nil, err
		}
		if err := m.ChangeFrom("rewritten@example.net", ""); err != nil {
			return nil, err
		}
		if err := m.DeleteRecipient("drop@example.test"); err != nil {
			return nil, err
		}
		return gomilter.RespAccept, nil
	})
	quar := &fakeMilterQuar{}
	SetMilterState([]directory.MilterFilter{{
		ID: 1, Name: "mut", Network: "tcp", Address: addr, Priority: 1,
		TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: append([]string(nil), directory.AllMilterActions...),
	}}, quar, nil)

	s := &session{
		remoteAddr: "203.0.113.7:5000", authservID: "mx.example.test",
		from: "alice@example.net",
		targets: []target{
			{addr: "keep@example.test", path: "/tmp/keep"},
			{addr: "drop@example.test", path: "/tmp/drop"},
		},
	}
	raw := []byte("From: alice@example.net\r\n\r\nbody\r\n")
	sc := scoring{original: raw, raw: raw}
	handled, err := s.applySessionMilter(&sc, &raw, time.Now())
	if handled || err != nil {
		t.Fatalf("unexpected stop: handled=%v err=%v", handled, err)
	}
	if s.from != "rewritten@example.net" || len(s.targets) != 1 || s.targets[0].addr != "keep@example.test" {
		t.Fatalf("unexpected mutated session: from=%s targets=%+v", s.from, s.targets)
	}
	if !strings.Contains(string(raw), "X-Milter-Test: applied") {
		t.Fatalf("header missing in raw: %q", string(raw))
	}
	assertSessionMilterQuarantineAndReject(t, quar)
}

func assertSessionMilterQuarantineAndReject(t *testing.T, quar *fakeMilterQuar) {
	t.Helper()
	qAddr := startLocalMilter(t, func(m gomilter.Modifier) (*gomilter.Response, error) {
		if err := m.Quarantine("spam quarantine"); err != nil {
			return nil, err
		}
		return gomilter.RespAccept, nil
	})
	SetMilterState([]directory.MilterFilter{{
		ID: 2, Name: "q", Network: "tcp", Address: qAddr, Priority: 1,
		TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: []string{"quarantine"},
	}}, quar, nil)
	s := &session{
		remoteAddr: "203.0.113.7:5000", from: "a@b",
		targets: []target{{addr: "u@example.test"}},
	}
	raw := []byte("From: a@b\r\n\r\nhello\r\n")
	sc := scoring{original: raw, raw: raw}
	if handled, err := s.applySessionMilter(&sc, &raw, time.Now()); !handled || err != nil || len(quar.entries) != 1 {
		t.Fatalf("quarantine failed: handled=%v err=%v entries=%d", handled, err, len(quar.entries))
	}

	rAddr := startLocalMilter(t, func(_ gomilter.Modifier) (*gomilter.Response, error) {
		return gomilter.RejectWithCodeAndReason(554, "5.7.1 blocked")
	})
	SetMilterState([]directory.MilterFilter{{
		ID: 3, Name: "rej", Network: "tcp", Address: rAddr, Priority: 1,
		TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
	}}, quar, nil)
	handled, err := s.applySessionMilter(&sc, &raw, time.Now())
	if !handled {
		t.Fatal("reject should stop session")
	}
	if pe, ok := err.(*smtp.PermError); !ok || pe.Code != 554 {
		t.Fatalf("expected 554 PermError, got %T %v", err, err)
	}
}

func TestSessionMilterLMTPDeletePreservesSlice(t *testing.T) {
	t.Cleanup(ClearMilterState)
	addr := startLocalMilter(t, func(m gomilter.Modifier) (*gomilter.Response, error) {
		if err := m.DeleteRecipient("drop@example.test"); err != nil {
			return nil, err
		}
		return gomilter.RespAccept, nil
	})
	SetMilterState([]directory.MilterFilter{{
		ID: 1, Name: "lmtp-del", Network: "tcp", Address: addr, Priority: 1,
		TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: []string{"del_rcpt"},
	}}, nil, nil)
	s := &session{
		lmtp: true, remoteAddr: "127.0.0.1:4000", from: "a@b",
		targets: []target{{addr: "drop@example.test"}, {addr: "keep@example.test"}},
	}
	raw := []byte("From: a@b\r\n\r\nhello\r\n")
	sc := scoring{original: raw, raw: raw}
	if handled, err := s.applySessionMilter(&sc, &raw, time.Now()); handled || err != nil {
		t.Fatalf("unexpected stop: %v %v", handled, err)
	}
	if len(s.targets) != 2 || !s.milterDeleted["drop@example.test"] {
		t.Fatalf("LMTP slice must not shift: targets=%+v deleted=%+v", s.targets, s.milterDeleted)
	}
}

type staticSpamScorer struct {
	verdict antispam.Verdict
	called  *bool
}

func (s staticSpamScorer) Score(_ antispam.Input) antispam.Verdict {
	*s.called = true
	return s.verdict
}

type evalStageFlags struct {
	av, spam, dlp, bec, tr bool
}

func newToggleTestEvaluator(flags *evalStageFlags) *MilterEvaluator {
	return NewMilterEvaluatorWithDeps(MilterEvalDeps{
		Scorer:     staticSpamScorer{verdict: antispam.Verdict{Score: 3, Spam: false}, called: &flags.spam},
		AuthServID: "mx.example.test",
		AntivirusFn: func(_ []byte) (string, string) {
			flags.av = true
			return milter.VerdictReject, "5.7.1 EICAR"
		},
		DLPFn: func(_ string, _ []string, _ []byte) (dlp.EvalResult, bool, error) {
			flags.dlp = true
			return dlp.EvalResult{Decision: directory.DLPActionModerate}, true, nil
		},
		AntiBECFn: func(_, _ string, _ []byte) (antibec.EvalResult, bool, error) {
			flags.bec = true
			return antibec.EvalResult{IsExternal: true, BECMatched: true, MatchType: "vip", Action: directory.AntiBECActionQuarantine}, true, nil
		},
		TransportFn: func(_ string, _ []string, _ []byte) (transportrule.EvalResult, bool, error) {
			flags.tr = true
			return transportrule.EvalResult{Blocked: []transportrule.BlockedItem{{Reason: "tr block"}}}, true, nil
		},
	})
}

func TestMilterEvaluatorToggles(t *testing.T) {
	var flags evalStageFlags
	eval := newToggleTestEvaluator(&flags)
	req := milter.ServerRequest{ClientIP: net.ParseIP("203.0.113.1"), MailFrom: "a@b", Recipients: []string{"u@example.test"}, Raw: []byte("From: a@b\r\n\r\nhi")}

	off := eval.EvaluateMilter(milter.ServerPolicy{}, req)
	if off.Action != milter.VerdictAccept || flags != (evalStageFlags{}) {
		t.Fatalf("all-off policy ran a stage: res=%+v flags=%+v", off, flags)
	}
	assertAVAndSpamStages(t, eval, req, &flags)
	assertPolicyStages(t, eval, req, &flags)
}

func assertAVAndSpamStages(t *testing.T, eval *MilterEvaluator, req milter.ServerRequest, flags *evalStageFlags) {
	t.Helper()
	avRes := eval.EvaluateMilter(milter.ServerPolicy{RunAntivirus: true}, req)
	if avRes.Action != milter.VerdictReject || avRes.SMTPCode != 554 || !flags.av {
		t.Fatalf("AV reject = %+v flags=%+v", avRes, *flags)
	}
	spamRes := eval.EvaluateMilter(milter.ServerPolicy{RunAntispam: true}, req)
	if len(spamRes.AddHeaders) < 3 || !flags.spam {
		t.Fatalf("spam headers missing: %+v", spamRes)
	}
}

func assertPolicyStages(t *testing.T, eval *MilterEvaluator, req milter.ServerRequest, flags *evalStageFlags) {
	t.Helper()
	dlpRes := eval.EvaluateMilter(milter.ServerPolicy{RunDLP: true}, req)
	if dlpRes.QuarantineReason == "" || !flags.dlp {
		t.Fatalf("DLP quarantine missing: %+v", dlpRes)
	}
	becRes := eval.EvaluateMilter(milter.ServerPolicy{RunAntiBEC: true}, req)
	if !strings.Contains(becRes.QuarantineReason, "antibec") || !flags.bec {
		t.Fatalf("Anti-BEC quarantine missing: %+v", becRes)
	}
	trRes := eval.EvaluateMilter(milter.ServerPolicy{RunTransportRules: true}, req)
	if trRes.Action != milter.VerdictReject || !flags.tr {
		t.Fatalf("transport reject missing: %+v", trRes)
	}
}
