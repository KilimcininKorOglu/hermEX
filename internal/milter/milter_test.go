package milter

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gomilter "github.com/d--j/go-milter"

	"hermex/internal/directory"
)

type scriptMilter struct {
	gomilter.NoOpMilter
	fn     func(m gomilter.Modifier) (*gomilter.Response, error)
	onBody func(chunk []byte, m gomilter.Modifier) (*gomilter.Response, error)
	bodies int
}

func (s *scriptMilter) BodyChunk(chunk []byte, m gomilter.Modifier) (*gomilter.Response, error) {
	s.bodies++
	if s.onBody != nil {
		return s.onBody(chunk, m)
	}
	return gomilter.RespContinue, nil
}

func (s *scriptMilter) EndOfMessage(m gomilter.Modifier) (*gomilter.Response, error) {
	if s.fn != nil {
		return s.fn(m)
	}
	return gomilter.RespAccept, nil
}

func startScriptMilterServer(t *testing.T, network, addr string, makeHandler func() gomilter.Milter) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, addr, err)
	}
	srv := gomilter.NewServer(
		gomilter.WithMilter(makeHandler),
		gomilter.WithActions(gomilter.OptAddHeader|gomilter.OptChangeHeader|gomilter.OptChangeBody|gomilter.OptAddRcpt|gomilter.OptRemoveRcpt|gomilter.OptQuarantine|gomilter.OptChangeFrom),
		gomilter.WithProtocols(gomilter.OptHeaderLeadingSpace|gomilter.OptSkip),
	)
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("shutdown script milter: %v", err)
		}
		if err := <-done; err != nil && err != gomilter.ErrServerClosed {
			t.Errorf("serve script milter: %v", err)
		}
	})
	return ln.Addr().String()
}

func baseEvalInput() EvalInput {
	return EvalInput{
		Hostname:   "mx.example.test",
		ClientIP:   net.ParseIP("203.0.113.5"),
		ClientPort: 41234,
		HELO:       "sender.example.net",
		MailFrom:   "alice@example.net",
		Recipients: []string{"bob@example.test"},
		Raw:        []byte("From: alice@example.net\r\nSubject: Hi\r\nX-Old: drop\r\nX-Mod: old\r\n\r\nhello body\r\n"),
	}
}

func TestClientModifyActionsRoundTrip(t *testing.T) {
	addr := startScriptMilterServer(t, "tcp", "127.0.0.1:0", func() gomilter.Milter {
		return &scriptMilter{fn: func(m gomilter.Modifier) (*gomilter.Response, error) {
			return runAllMutations(m)
		}}
	})
	runner := NewRunner(nil)
	runner.SetFilters([]directory.MilterFilter{{
		ID: 1, Name: "all-mut", Network: "tcp", Address: addr, Priority: 10,
		TimeoutMS: 3000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: append([]string(nil), directory.AllMilterActions...),
	}})
	res := runner.RunMessage(false, baseEvalInput())
	assertFullMutations(t, res)
}

func runAllMutations(m gomilter.Modifier) (*gomilter.Response, error) {
	if err := m.AddHeader("X-Added", "yes"); err != nil {
		return nil, err
	}
	if err := m.InsertHeader(0, "X-First", "top"); err != nil {
		return nil, err
	}
	if err := m.ChangeHeader(1, "X-Mod", "new"); err != nil {
		return nil, err
	}
	if err := m.ChangeHeader(1, "X-Old", ""); err != nil {
		return nil, err
	}
	if err := m.ReplaceBody(bytes.NewReader([]byte("replaced body\r\n"))); err != nil {
		return nil, err
	}
	if err := m.AddRecipient("audit@example.test", ""); err != nil {
		return nil, err
	}
	if err := m.DeleteRecipient("bob@example.test"); err != nil {
		return nil, err
	}
	if err := m.ChangeFrom("bounce@example.net", ""); err != nil {
		return nil, err
	}
	if err := m.Quarantine("policy hold"); err != nil {
		return nil, err
	}
	return gomilter.RespAccept, nil
}

func assertFullMutations(t *testing.T, res EvalResult) {
	t.Helper()
	raw := string(res.Raw)
	if !strings.HasPrefix(raw, "X-First: top\r\n") {
		t.Fatalf("inserted header missing at index 0: %q", raw)
	}
	for _, want := range []string{"X-Added: yes", "X-Mod: new", "replaced body"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("missing %q in %q", want, raw)
		}
	}
	if strings.Contains(raw, "X-Old:") {
		t.Fatalf("deleted header still present in %q", raw)
	}
	assertMutationEnvelope(t, res)
}

func assertMutationEnvelope(t *testing.T, res EvalResult) {
	t.Helper()
	if len(res.AddRecipients) != 1 || res.AddRecipients[0] != "audit@example.test" {
		t.Fatalf("AddRecipients = %v", res.AddRecipients)
	}
	if len(res.DelRecipients) != 1 || res.DelRecipients[0] != "bob@example.test" {
		t.Fatalf("DelRecipients = %v", res.DelRecipients)
	}
	if res.ChangeFrom != "bounce@example.net" || !res.Quarantined || res.QuarantineReason != "policy hold" {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
}

func TestClientAllowedActionsAndSkip(t *testing.T) {
	var seenBodies int
	addr := startScriptMilterServer(t, "tcp", "127.0.0.1:0", func() gomilter.Milter {
		sm := &scriptMilter{
			onBody: func(_ []byte, _ gomilter.Modifier) (*gomilter.Response, error) {
				seenBodies++
				return gomilter.RespSkip, nil
			},
			fn: func(m gomilter.Modifier) (*gomilter.Response, error) {
				if err := m.AddHeader("X-Allowed", "ok"); err != nil {
					return nil, err
				}
				if err := m.ReplaceBody(bytes.NewReader([]byte("blocked"))); err != nil {
					return nil, err
				}
				if err := m.DeleteRecipient("bob@example.test"); err != nil {
					return nil, err
				}
				return gomilter.RespAccept, nil
			},
		}
		return sm
	})
	in := baseEvalInput()
	in.Raw = append([]byte("From: a@b\r\n\r\n"), bytes.Repeat([]byte("A"), 140*1024)...)
	runner := NewRunner(nil)
	runner.SetFilters([]directory.MilterFilter{{
		ID: 1, Name: "limited", Network: "tcp", Address: addr, Priority: 1,
		TimeoutMS: 3000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: []string{"add_header"},
	}})
	res := runner.RunMessage(false, in)
	if !strings.Contains(string(res.Raw), "X-Allowed: ok") {
		t.Fatalf("allowed header missing: verdict=%s code=%d reply=%q bodies=%d head=%q", res.Verdict, res.SMTPCode, res.SMTPReply, seenBodies, string(res.Raw[:min(len(res.Raw), 200)]))
	}
	if strings.Contains(string(res.Raw), "blocked") || len(res.DelRecipients) != 0 {
		t.Fatalf("disallowed action leaked: del=%v", res.DelRecipients)
	}
	if seenBodies != 1 {
		t.Fatalf("SMFIS_SKIP should stop body streaming after 1 chunk, got %d", seenBodies)
	}
}

func TestClientVerdictsAndFailModes(t *testing.T) {
	cases := []struct {
		name     string
		respFn   func() (*gomilter.Response, error)
		wantVerd string
		wantCode uint16
	}{
		{"discard", func() (*gomilter.Response, error) { return gomilter.RespDiscard, nil }, VerdictDiscard, 0},
		{"reject", func() (*gomilter.Response, error) { return gomilter.RespReject, nil }, VerdictReject, 550},
		{"tempfail", func() (*gomilter.Response, error) { return gomilter.RespTempFail, nil }, VerdictTempfail, 451},
		{"reply554", func() (*gomilter.Response, error) { return gomilter.RejectWithCodeAndReason(554, "5.7.1 blocked") }, VerdictReject, 554},
		{"reply421", func() (*gomilter.Response, error) { return gomilter.RejectWithCodeAndReason(421, "4.3.2 busy") }, VerdictTempfail, 421},
	}
	for _, tc := range cases {
		addr := startScriptMilterServer(t, "tcp", "127.0.0.1:0", func() gomilter.Milter {
			return &scriptMilter{fn: func(_ gomilter.Modifier) (*gomilter.Response, error) { return tc.respFn() }}
		})
		r := NewRunner(nil)
		r.SetFilters([]directory.MilterFilter{{
			ID: 1, Name: tc.name, Network: "tcp", Address: addr, Priority: 1,
			TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		}})
		got := r.RunMessage(false, baseEvalInput())
		if got.Verdict != tc.wantVerd || got.SMTPCode != tc.wantCode {
			t.Fatalf("%s: got (%s,%d), want (%s,%d)", tc.name, got.Verdict, got.SMTPCode, tc.wantVerd, tc.wantCode)
		}
	}
	assertFailModes(t)
}

func assertFailModes(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	if cerr := ln.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	for _, tc := range []struct {
		mode string
		want string
	}{
		{directory.MilterFailOpen, VerdictContinue},
		{directory.MilterFailTempfail, VerdictTempfail},
		{directory.MilterFailClosed, VerdictReject},
	} {
		r := NewRunner(nil)
		r.SetFilters([]directory.MilterFilter{{
			ID: 1, Name: "dead", Network: "tcp", Address: deadAddr, Priority: 1,
			TimeoutMS: 300, FailMode: tc.mode, ApplyInbound: true, Enabled: true,
		}})
		got := r.RunMessage(false, baseEvalInput())
		if got.Verdict != tc.want {
			t.Fatalf("fail_mode=%s: got %s, want %s", tc.mode, got.Verdict, tc.want)
		}
	}
}

type fakeEvaluator struct {
	verdict ServerVerdict
}

func (f fakeEvaluator) EvaluateMilter(_ ServerPolicy, _ ServerRequest) ServerVerdict {
	return f.verdict
}

func TestServerPoliciesAndUnixRoundTrip(t *testing.T) {
	srv := NewServer("tcp", "127.0.0.1:0", fakeEvaluator{verdict: ServerVerdict{
		Action:           VerdictAccept,
		QuarantineReason: "dlp hold",
		AddHeaders:       []ServerHeader{{Name: "X-Scan", Value: "clean"}},
	}}, nil)
	ln, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if sErr := srv.Start(); sErr != nil {
			t.Errorf("server start: %v", sErr)
		}
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if sErr := srv.Shutdown(ctx); sErr != nil {
			t.Errorf("server shutdown: %v", sErr)
		}
	})

	r := NewRunner(nil)
	r.SetFilters([]directory.MilterFilter{{
		ID: 1, Name: "srv", Network: "tcp", Address: ln.Addr().String(), Priority: 1,
		TimeoutMS: 3000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: []string{"add_header", "quarantine"},
	}})
	assertServerPolicyMatrix(t, srv, r)
	assertUnixMilterRoundTrip(t)
	assertParseListenAddr(t)
}

func assertServerPolicyMatrix(t *testing.T, srv *Server, r *Runner) {
	t.Helper()
	if got := r.RunMessage(false, baseEvalInput()); got.Verdict != VerdictTempfail || got.SMTPCode != 451 {
		t.Fatalf("disabled server = %+v, want 451 tempfail", got)
	}
	if err := srv.SetPolicy(directory.MilterServerSettings{Enabled: true, AllowedCIDRs: []string{"192.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if got := r.RunMessage(false, baseEvalInput()); got.Verdict != VerdictReject || got.SMTPCode != 554 {
		t.Fatalf("disallowed CIDR = %+v, want 554 reject", got)
	}
	if err := srv.SetPolicy(directory.MilterServerSettings{Enabled: true, AllowedCIDRs: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	got := r.RunMessage(false, baseEvalInput())
	if !got.Quarantined || !strings.Contains(string(got.Raw), "X-Scan: clean") {
		t.Fatalf("allowed server result = %+v raw=%q", got, string(got.Raw))
	}
}

func assertUnixMilterRoundTrip(t *testing.T) {
	t.Helper()
	// Use a short /tmp dir because macOS limits Unix sun_path to 104 bytes.
	dir, err := os.MkdirTemp("/tmp", "hxm-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if rErr := os.RemoveAll(dir); rErr != nil {
			t.Errorf("cleanup %s: %v", dir, rErr)
		}
	})
	sock := filepath.Join(dir, "milter.sock")
	srv := NewServer("unix", sock, fakeEvaluator{verdict: ServerVerdict{
		Action: VerdictAccept, AddHeaders: []ServerHeader{{Name: "X-Unix", Value: "1"}},
	}}, nil)
	if err := srv.SetPolicy(directory.MilterServerSettings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() {
		if sErr := srv.Start(); sErr != nil {
			t.Errorf("unix server start: %v", sErr)
		}
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if sErr := srv.Shutdown(ctx); sErr != nil {
			t.Errorf("unix shutdown: %v", sErr)
		}
	})
	r := NewRunner(nil)
	r.SetFilters([]directory.MilterFilter{{
		ID: 1, Name: "u", Network: "unix", Address: sock, Priority: 1,
		TimeoutMS: 2000, FailMode: directory.MilterFailClosed, ApplyInbound: true, Enabled: true,
		AllowedActions: []string{"add_header"},
	}})
	got := r.RunMessage(false, baseEvalInput())
	if !strings.Contains(string(got.Raw), "X-Unix: 1") {
		t.Fatalf("unix round-trip missing header: %q", string(got.Raw))
	}
}

func assertParseListenAddr(t *testing.T) {
	t.Helper()
	if netw, addr, err := ParseListenAddr("127.0.0.1:7357"); err != nil || netw != "tcp" || addr != "127.0.0.1:7357" {
		t.Fatalf("valid tcp parse = (%s,%s,%v)", netw, addr, err)
	}
	if netw, addr, err := ParseListenAddr("unix:///run/hermex/milter.sock"); err != nil || netw != "unix" || addr != "/run/hermex/milter.sock" {
		t.Fatalf("valid unix parse = (%s,%s,%v)", netw, addr, err)
	}
	for _, bad := range []string{"unix://rel.sock", "unix:///run/../etc/x.sock", "not-host-port"} {
		if _, _, err := ParseListenAddr(bad); err == nil {
			t.Fatalf("expected ParseListenAddr error for %q", bad)
		}
	}
}
