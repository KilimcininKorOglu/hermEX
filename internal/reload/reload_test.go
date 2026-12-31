package reload

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

func TestCoordinatorReloadAndEpochPropagation(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/data","log_level":"info"}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	initCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	logger := logging.New(logging.NewStderrSink(nil))
	var epoch atomic.Uint64
	epoch.Store(1)
	var refreshes atomic.Int64

	coord := New(Options{
		Daemon:     "test",
		ConfigPath: cfgPath,
		Initial:    initCfg,
		Logger:     logger,
		EpochReader: func() (directory.SettingsEpoch, error) {
			return directory.SettingsEpoch{Epoch: epoch.Load(), Reason: "bump"}, nil
		},
		OnRefresh:    []func(){func() { refreshes.Add(1) }},
		PollInterval: 20 * time.Millisecond,
	})

	assertManualReload(t, cfgPath, logger, coord)
	assertEpochReload(t, coord, &epoch, &refreshes)
	assertSIGHUPReload(t, cfgPath, logger, coord)
}

func assertManualReload(t *testing.T, cfgPath string, logger *logging.Logger, coord *Coordinator) {
	t.Helper()
	if err := os.WriteFile(cfgPath, []byte(`{broken`), 0o600); err != nil {
		t.Fatalf("write bad cfg: %v", err)
	}
	snap := coord.ReloadConfig("bad-test")
	if snap.LastError == "" || logger.Level() != logging.LevelInfo {
		t.Fatalf("expected failure preserving info level, got snap=%+v lvl=%v", snap, logger.Level())
	}
	if err := os.WriteFile(cfgPath, []byte(`{"database_dsn":"u:p@tcp(127.0.0.1:3306)/other","data_dir":"/data","log_level":"error"}`), 0o600); err != nil {
		t.Fatalf("write valid cfg: %v", err)
	}
	snap = coord.ReloadConfig("manual")
	if snap.LastError != "" || logger.Level() != logging.LevelError {
		t.Fatalf("expected error level applied, got snap=%+v lvl=%v", snap, logger.Level())
	}
	if !reflect.DeepEqual(snap.RestartRequired, []string{"database_dsn"}) {
		t.Fatalf("RestartRequired = %v, want [database_dsn]", snap.RestartRequired)
	}
}

func assertEpochReload(t *testing.T, coord *Coordinator, epoch *atomic.Uint64, refreshes *atomic.Int64) {
	t.Helper()
	if refreshes.Load() != 1 || coord.CheckEpoch() {
		t.Fatalf("expected 1 refresh and unchanged epoch=false")
	}
	epoch.Store(2)
	if !coord.CheckEpoch() || refreshes.Load() != 2 {
		t.Fatalf("expected epoch bump to trigger refresh")
	}
}

func assertSIGHUPReload(t *testing.T, cfgPath string, logger *logging.Logger, coord *Coordinator) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		coord.Run(ctx)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	if err := os.WriteFile(cfgPath, []byte(`{"database_dsn":"u:p@tcp(127.0.0.1:3306)/other","data_dir":"/data","log_level":"debug"}`), 0o600); err != nil {
		t.Fatalf("write sighup cfg: %v", err)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill SIGHUP: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && logger.Level() != logging.LevelDebug {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done
	if logger.Level() != logging.LevelDebug {
		t.Fatalf("SIGHUP did not apply log_level=debug, got %v", logger.Level())
	}
}
