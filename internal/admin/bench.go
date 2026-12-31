package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/bench"
	"hermex/internal/directory"
)

type sqlDBProvider interface {
	DB() *sql.DB
}

type runBenchReq struct {
	Profile       string   `json:"profile,omitempty"`
	Protocols     []string `json:"protocols,omitempty"`
	Workers       int      `json:"workers,omitempty"`
	DurationSec   int      `json:"duration_sec,omitempty"`
	RPS           int      `json:"rps,omitempty"`
	HTTPURL       string   `json:"http_url,omitempty"`
	SMTPAddr      string   `json:"smtp_addr,omitempty"`
	IMAPAddr      string   `json:"imap_addr,omitempty"`
	User          string   `json:"user,omitempty"`
	Password      string   `json:"password,omitempty"`
	From          string   `json:"from,omitempty"`
	To            string   `json:"to,omitempty"`
	Insecure      bool     `json:"insecure,omitempty"`
	ConfirmTarget bool     `json:"confirm_target,omitempty"`
	AllowWrite    bool     `json:"allow_write,omitempty"`
	AllowLocalIO  bool     `json:"allow_local_io,omitempty"`
	MetricsURLs   []string `json:"metrics_urls,omitempty"`
}

type runBenchResp struct {
	ID     int64        `json:"id"`
	Report bench.Report `json:"report"`
}

func (s *Server) benchConfigFromReq(ctx context.Context, req runBenchReq) bench.Config {
	cfg := bench.Config{
		Profile:       req.Profile,
		Protocols:     req.Protocols,
		Workers:       req.Workers,
		Duration:      time.Duration(req.DurationSec) * time.Second,
		RPS:           req.RPS,
		HTTPURL:       strings.TrimSpace(req.HTTPURL),
		SMTPAddr:      strings.TrimSpace(req.SMTPAddr),
		IMAPAddr:      strings.TrimSpace(req.IMAPAddr),
		User:          strings.TrimSpace(req.User),
		Password:      req.Password,
		From:          strings.TrimSpace(req.From),
		To:            strings.TrimSpace(req.To),
		Insecure:      req.Insecure,
		ConfirmTarget: req.ConfirmTarget,
		AllowWrite:    req.AllowWrite,
		AllowLocalIO:  req.AllowLocalIO,
		MetricsURLs:   req.MetricsURLs,
		AdminLimits:   true,
	}
	if len(cfg.MetricsURLs) == 0 && ctx != nil {
		cfg.MetricsURLs = s.deriveLocalMetricsURLs()
	}
	if cfg.AllowLocalIO {
		if strings.TrimSpace(s.geoipDataDir) != "" {
			cfg.LocalSQLiteDir = s.geoipDataDir
		} else {
			cfg.LocalSQLiteDir = os.TempDir()
		}
	}
	return cfg
}

func (s *Server) deriveLocalMetricsURLs() []string {
	targets, err := s.dir.ListHealthTargets()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(targets))
	for i := range targets {
		if strings.HasSuffix(targets[i].URL, "/healthz") {
			out = append(out, strings.TrimSuffix(targets[i].URL, "/healthz")+"/metrics")
		}
	}
	return out
}

func (s *Server) executeAndSaveBench(ctx context.Context, req runBenchReq, actor string) (runBenchResp, error) {
	cfg := s.benchConfigFromReq(ctx, req)
	resolved, err := bench.ResolveProfile(cfg)
	if err != nil {
		return runBenchResp{}, err
	}
	if vErr := bench.ValidateConfig(resolved); vErr != nil {
		return runBenchResp{}, vErr
	}
	rep, err := bench.Run(ctx, resolved, bench.Deps{DB: s.benchSQLDB()})
	if err != nil {
		return runBenchResp{}, err
	}
	protoJSON, err := json.Marshal(rep.Protocols)
	if err != nil {
		return runBenchResp{}, err
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return runBenchResp{}, err
	}
	id, err := s.dir.CreateBenchRun(directory.BenchRun{
		RunID:         rep.RunID,
		Profile:       rep.Profile,
		TargetSummary: rep.TargetSummary,
		ProtocolsJSON: string(protoJSON),
		Workers:       rep.Workers,
		DurationMS:    rep.DurationMS,
		AllowWrite:    rep.AllowWrite,
		Status:        rep.Status,
		Verdict:       rep.Verdict.Status,
		NodeID:        s.nodeID,
		CreatedBy:     actor,
		StartedAt:     rep.StartedAt,
		FinishedAt:    rep.FinishedAt,
		ReportJSON:    string(repJSON),
	})
	if err != nil {
		return runBenchResp{}, err
	}
	return runBenchResp{ID: id, Report: rep}, nil
}

func (s *Server) benchSQLDB() *sql.DB {
	if p, ok := s.dir.(sqlDBProvider); ok {
		return p.DB()
	}
	return nil
}

func (s *Server) handleListBenchRuns(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "limit must be between 1 and 200", http.StatusBadRequest)
			return
		}
		limit = n
	}
	runs, err := s.dir.ListBenchRuns(limit)
	if err != nil {
		s.fail(w, "could not list benchmark runs", err, http.StatusInternalServerError)
		return
	}
	if runs == nil {
		runs = []directory.BenchRun{}
	}
	writeJSON(w, runs)
}

func (s *Server) handleGetBenchRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid benchmark run id", http.StatusBadRequest)
		return
	}
	run, ok, err := s.dir.GetBenchRun(id)
	if err != nil {
		s.fail(w, "could not load benchmark run", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "benchmark run not found", http.StatusNotFound)
		return
	}
	writeJSON(w, run)
}

func (s *Server) handleRunBench(w http.ResponseWriter, r *http.Request) {
	var req runBenchReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	resp, err := s.executeAndSaveBench(r.Context(), req, claimsOf(r).Login)
	if err != nil {
		if isBenchValidationErr(err) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, "could not run benchmark", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "system",
		Action:     "bench.run",
		TargetType: "bench_run",
		Target:     resp.Report.RunID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"id": resp.ID, "profile": resp.Report.Profile, "verdict": resp.Report.Verdict.Status,
			"workers": resp.Report.Workers, "duration_ms": resp.Report.DurationMS,
			"allow_write": resp.Report.AllowWrite,
		}),
	})
	writeJSON(w, resp)
}

func (s *Server) handleDeleteBenchRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid benchmark run id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteBenchRun(id)
	if err != nil {
		s.fail(w, "could not delete benchmark run", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "benchmark run not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "system",
		Action:     "bench.run.delete",
		TargetType: "bench_run",
		Target:     strconv.FormatInt(id, 10),
	})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func isBenchValidationErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"unknown profile", "workers must", "duration must", "rps must",
		"at least one protocol", "unsupported protocol", "requires ",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func (s *Server) addBenchStatusData(data map[string]any) {
	runs, err := s.dir.ListBenchRuns(10)
	if err != nil {
		data["BenchErr"] = s.notice("status.benchReadFailed", err)
		data["BenchRuns"] = []directory.BenchRun{}
		return
	}
	if runs == nil {
		runs = []directory.BenchRun{}
	}
	data["BenchRuns"] = runs
}

func (s *Server) handleUIRunBench(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	data := map[string]any{"CSRF": csrfCookieValue(r)}
	if err := r.ParseForm(); err != nil {
		data["BenchErr"] = "status.benchInvalid"
		s.addBenchStatusData(data)
		s.render(w, r, "status-bench", data)
		return
	}
	req, err := parseBenchUIForm(r)
	if err != nil {
		data["BenchErr"] = err.Error()
		s.addBenchStatusData(data)
		s.render(w, r, "status-bench", data)
		return
	}
	resp, err := s.executeAndSaveBench(r.Context(), req, cl.Login)
	if err != nil {
		data["BenchErr"] = err.Error()
		s.addBenchStatusData(data)
		s.render(w, r, "status-bench", data)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "system",
		Action:     "bench.run",
		TargetType: "bench_run",
		Target:     resp.Report.RunID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{
			"id": resp.ID, "profile": resp.Report.Profile, "verdict": resp.Report.Verdict.Status,
		}),
	})
	data["BenchReport"] = resp.Report
	data["BenchOK"] = "status.benchDone"
	s.addBenchStatusData(data)
	s.render(w, r, "status-bench", data)
}

func parseBenchUIForm(r *http.Request) (runBenchReq, error) {
	durSec := 5
	if raw := strings.TrimSpace(r.FormValue("duration_sec")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return runBenchReq{}, fmt.Errorf("invalid duration_sec")
		}
		durSec = n
	}
	workers := 2
	if raw := strings.TrimSpace(r.FormValue("workers")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return runBenchReq{}, fmt.Errorf("invalid workers")
		}
		workers = n
	}
	var protos []string
	if raw := strings.TrimSpace(r.FormValue("protocols")); raw != "" {
		protos = strings.Split(raw, ",")
	}
	return runBenchReq{
		Profile:       strings.TrimSpace(r.FormValue("profile")),
		Protocols:     protos,
		Workers:       workers,
		DurationSec:   durSec,
		HTTPURL:       strings.TrimSpace(r.FormValue("http_url")),
		SMTPAddr:      strings.TrimSpace(r.FormValue("smtp_addr")),
		IMAPAddr:      strings.TrimSpace(r.FormValue("imap_addr")),
		User:          strings.TrimSpace(r.FormValue("user")),
		Password:      r.FormValue("password"),
		Insecure:      isTruthyParam(r.FormValue("insecure")),
		ConfirmTarget: isTruthyParam(r.FormValue("confirm_target")),
		AllowWrite:    isTruthyParam(r.FormValue("allow_write")),
	}, nil
}

func (s *Server) handleUIDeleteBenchRun(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	data := map[string]any{"CSRF": csrfCookieValue(r)}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		data["BenchErr"] = "status.benchInvalid"
		s.addBenchStatusData(data)
		s.render(w, r, "status-bench", data)
		return
	}
	if _, err := s.dir.DeleteBenchRun(id); err != nil {
		data["BenchErr"] = s.notice("status.benchDeleteFailed", err)
		s.addBenchStatusData(data)
		s.render(w, r, "status-bench", data)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:   "system",
		Action:     "bench.run.delete",
		TargetType: "bench_run",
		Target:     strconv.FormatInt(id, 10),
	})
	data["BenchOK"] = "status.benchDeleted"
	s.addBenchStatusData(data)
	s.render(w, r, "status-bench", data)
}
