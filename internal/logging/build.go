package logging

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/buildinfo"
)

const logFlushTimeout = 10 * time.Second

// MultiSink fans each event out to several sinks, e.g. stderr for operator
// visibility plus SQLSink for the centralized log table. A member's Write is best
// effort; one slow or failing sink does not stop the others.
type MultiSink struct{ sinks []Sink }

// NewMultiSink returns a MultiSink over the non-nil sinks.
func NewMultiSink(sinks ...Sink) *MultiSink {
	out := make([]Sink, 0, len(sinks))
	for idx := range sinks {
		if sinks[idx] != nil {
			out = append(out, sinks[idx])
		}
	}
	return &MultiSink{sinks: out}
}

// Write delivers e to every member sink.
func (m *MultiSink) Write(e Event) {
	for idx := range m.sinks {
		m.sinks[idx].Write(e)
	}
}

const legacySpillName = "logspill.jsonl"

func spillFile(spillDir, daemon string) (string, error) {
	path := filepath.Join(spillDir, daemon+".spill.jsonl")
	info, err := os.Stat(path)
	if !errors.Is(err, fs.ErrNotExist) {
		if info == nil && err == nil {
			return path, nil
		}
		return path, err
	}
	err = atomicfile.SyncRename(filepath.Join(spillDir, legacySpillName), path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, nil
	}
	return path, err
}

func prepareSpillPath(stderr Sink, daemon, spillDir string) string {
	if spillDir == "" {
		return ""
	}
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		stderr.Write(Event{Level: LevelWarn, Subsystem: System, Name: "logging.spill.unavailable", Err: err.Error()})
		return ""
	}
	spillPath, err := spillFile(spillDir, daemon)
	if err != nil {
		stderr.Write(Event{Level: LevelWarn, Subsystem: System, Name: "logging.spill.legacy", Err: err.Error()})
	}
	return spillPath
}

// Build assembles the process logger from configuration. It always writes to
// stderr for operator visibility, and additionally to MariaDB system_logs when dsn
// is non-empty. Logging must never stop a daemon from starting, so invalid DSNs fall
// back to a stderr-only logger and emit logging.sql.unavailable.
func Build(daemon, dsn, spillDir string) (*Logger, func() error) {
	stderr := NewStderrSink(nil)
	noop := func() error { return nil }
	if dsn == "" {
		l := New(stderr)
		announce(l, daemon)
		return l, noop
	}
	spillPath := prepareSpillPath(stderr, daemon, spillDir)
	ss, err := NewSQLSink(dsn, spillPath)
	if err != nil {
		stderr.Write(Event{
			Level:     LevelWarn,
			Subsystem: System,
			Name:      "logging.sql.unavailable",
			Err:       err.Error(),
		})
		l := New(stderr)
		announce(l, daemon)
		return l, noop
	}
	closeFn := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), logFlushTimeout)
		defer cancel()
		return ss.Close(ctx)
	}
	l := New(NewMultiSink(stderr, ss))
	announce(l, daemon)
	return l, closeFn
}

func announce(l *Logger, daemon string) {
	l.Emit(Event{
		Level: LevelInfo, Subsystem: System, Name: "process.start",
		Fields: Fields{"daemon": daemon, "version": buildinfo.Display(), "commit": buildinfo.Revision(), "built": buildinfo.Built()},
	})
}
