package logging

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

func (s *SQLSink) openSpillAppend() (*os.File, int64, error) {
	f, err := os.OpenFile(s.spillPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, err
	}
	size := int64(0)
	if info, stErr := f.Stat(); stErr == nil {
		size = info.Size()
	}
	return f, size, nil
}

func (s *SQLSink) writeSpillEvent(f *os.File, size *int64, limit int64, line []byte, rem int) bool {
	line = append(line, '\n')
	if limit > 0 && *size+int64(len(line)) > limit {
		// #nosec G115 -- remaining slice length is non-negative
		s.spillDropped.Add(uint64(rem))
		s.spillLost(rem, "limit", nil)
		return false
	}
	n, err := f.Write(line)
	if err != nil || n != len(line) {
		s.spillLost(rem, "write", err)
		return false
	}
	*size += int64(len(line))
	s.hasSpill.Store(true)
	return true
}

func (s *SQLSink) spill(events []Event) {
	if len(events) == 0 {
		return
	}
	if s.spillPath == "" {
		s.dropped.Add(uint64(len(events)))
		return
	}
	s.spillMu.Lock()
	defer s.spillMu.Unlock()
	f, size, err := s.openSpillAppend()
	if err != nil {
		s.spillLost(len(events), "open", err)
		return
	}
	defer s.closeSpillFile(f, len(events))
	limit := s.spillLimit.Load()
	for idx := range events {
		line, mErr := json.Marshal(toDoc(events[idx]))
		if mErr != nil {
			continue
		}
		if !s.writeSpillEvent(f, &size, limit, line, len(events)-idx) {
			return
		}
	}
}

func (s *SQLSink) closeSpillFile(f *os.File, n int) {
	if cErr := f.Close(); cErr != nil {
		s.spillLost(n, "close", cErr)
	}
}

func replayPath(spillPath string) string {
	if spillPath == "" {
		return ""
	}
	return spillPath + ".replay"
}

func (s *SQLSink) spillLost(n int, reason string, err error) {
	msg := ""
	if err != nil {
		msg = ": " + err.Error()
	}
	written, wErr := fmt.Fprintf(os.Stderr, "logging: %d events not spilled to %s (%s)%s\n", n, s.spillPath, reason, msg)
	if wErr != nil || written < 0 {
		s.stderrErrors.Add(1)
	}
}

func (s *SQLSink) prepareReplayFile(replaying string) bool {
	s.spillMu.Lock()
	defer s.spillMu.Unlock()
	stInfo, stErr := os.Stat(replaying)
	if errors.Is(stErr, fs.ErrNotExist) || stInfo == nil {
		if err := os.Rename(s.spillPath, replaying); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	s.hasSpill.Store(false)
	return true
}

func (s *SQLSink) replaySpill() bool {
	if !s.hasSpill.Load() || s.spillPath == "" {
		return true
	}
	replaying := replayPath(s.spillPath)
	if !s.prepareReplayFile(replaying) {
		return true
	}
	insert := func(batch []logDoc) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.writeTimeout.Load()))
		defer cancel()
		return s.ins.InsertMany(ctx, batch)
	}
	if err := eachSpillBatch(replaying, insert); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return true
		}
		s.hasSpill.Store(true)
		return false
	}
	if err := os.Remove(replaying); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.spillLost(0, "remove", err)
	}
	return true
}

func eachSpillBatch(path string, fn func([]logDoc) error) (err error) {
	// #nosec G304 -- the spill file lives in the daemon's own spill directory, derived from the config
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := f.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	dec := json.NewDecoder(bufio.NewReader(f))
	batch := make([]logDoc, 0, sqlBatchSize)
	for {
		var d logDoc
		if dec.Decode(&d) != nil {
			break
		}
		if batch = append(batch, d); len(batch) < sqlBatchSize {
			continue
		}
		if err := fn(batch); err != nil {
			return err
		}
		batch = make([]logDoc, 0, sqlBatchSize)
	}
	if len(batch) == 0 {
		return nil
	}
	return fn(batch)
}

func spillFileHasData(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}
