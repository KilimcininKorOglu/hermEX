package logging

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
)

const (
	sqlBufferSize      = 4096             // events held before Write starts dropping
	sqlBatchSize       = 256              // max events written in one multi-row INSERT
	sqlFlushInterval   = time.Second      // flush a partial batch at least this often
	sqlWriteTimeout    = 10 * time.Second // per connect/insert deadline
	storeRetryInterval = 5 * time.Second  // skip DB writes during short outages
	sqlMaxOpenConns    = 2                // isolate logging from directory/auth pool
)

const createSystemLogsSQL = `CREATE TABLE IF NOT EXISTS system_logs (
	id             BIGINT NOT NULL AUTO_INCREMENT,
	occurred_at_ns BIGINT NOT NULL,
	level          VARCHAR(16) CHARACTER SET ascii NOT NULL,
	subsystem      VARCHAR(32) CHARACTER SET ascii NOT NULL,
	event          VARCHAR(128) CHARACTER SET ascii NOT NULL,
	user           VARCHAR(255) NOT NULL DEFAULT '',
	remote_addr    VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	request_id     VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	duration_ms    BIGINT NOT NULL DEFAULT 0,
	fields_json    LONGTEXT NOT NULL CHECK (JSON_VALID(fields_json)),
	err            TEXT NOT NULL,
	PRIMARY KEY (id),
	INDEX idx_syslogs_time (occurred_at_ns, id),
	INDEX idx_syslogs_sub_time (subsystem, occurred_at_ns),
	INDEX idx_syslogs_evt_time (event, occurred_at_ns),
	INDEX idx_syslogs_user_time (user, occurred_at_ns),
	INDEX idx_syslogs_lvl_time (level, occurred_at_ns)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// logDoc is the serialized log record used in spill files and SQL batch inserts.
type logDoc struct {
	Time       time.Time      `json:"ts"`
	Level      string         `json:"level"`
	Subsystem  string         `json:"subsystem"`
	Name       string         `json:"event"`
	User       string         `json:"user,omitempty"`
	RemoteAddr string         `json:"remote_addr,omitempty"`
	RequestID  string         `json:"request_id,omitempty"`
	DurationMs int64          `json:"duration_ms,omitempty"`
	Fields     map[string]any `json:"fields,omitempty"`
	Err        string         `json:"err,omitempty"`
}

func toDoc(e Event) logDoc {
	ts := e.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return logDoc{
		Time:       ts.UTC(),
		Level:      e.Level.String(),
		Subsystem:  string(e.Subsystem),
		Name:       e.Name,
		User:       e.User,
		RemoteAddr: e.RemoteAddr,
		RequestID:  e.RequestID,
		DurationMs: e.DurationMs,
		Fields:     e.Fields,
		Err:        e.Err,
	}
}

type inserter interface {
	InsertMany(ctx context.Context, docs []logDoc) error
}

type sqlInserter struct{ db *sql.DB }

func encodeFieldsJSON(fields map[string]any) string {
	if len(fields) == 0 {
		return "{}"
	}
	raw, err := json.Marshal(fields)
	if err != nil || len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

func (s sqlInserter) InsertMany(ctx context.Context, docs []logDoc) error {
	if len(docs) == 0 {
		return nil
	}
	const cols = "(occurred_at_ns, level, subsystem, event, user, remote_addr, request_id, duration_ms, fields_json, err)"
	const ph = "(?,?,?,?,?,?,?,?,?,?)"
	b := make([]byte, 0, 64+len(docs)*len(ph))
	b = append(b, "INSERT INTO system_logs "...)
	b = append(b, cols...)
	b = append(b, " VALUES "...)
	args := make([]any, 0, len(docs)*10)
	for idx := range docs {
		if idx > 0 {
			b = append(b, ',')
		}
		b = append(b, ph...)
		d := docs[idx]
		ts := d.Time
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		args = append(args,
			ts.UTC().UnixNano(),
			capStr(d.Level, 16),
			capStr(d.Subsystem, 32),
			capStr(d.Name, 128),
			capStr(d.User, 255),
			capStr(d.RemoteAddr, 64),
			capStr(d.RequestID, 64),
			d.DurationMs,
			encodeFieldsJSON(d.Fields),
			d.Err,
		)
	}
	res, err := s.db.ExecContext(ctx, string(b), args...)
	if err != nil || res == nil {
		return err
	}
	return nil
}

func capStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func validateLogDSN(dsn string) error {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" || strings.Contains(trimmed, "://") {
		return errors.New("logging: invalid MariaDB DSN")
	}
	cfg, err := mysqldriver.ParseDSN(trimmed)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.DBName) == "" {
		return errors.New("logging: MariaDB DSN missing database name")
	}
	return nil
}

func ensureLogTable(ctx context.Context, db *sql.DB) error {
	res, err := db.ExecContext(ctx, createSystemLogsSQL)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("logging: unexpected nil ExecContext result")
	}
	return nil
}

func openLogDB(dsn string) (*sql.DB, error) {
	if err := validateLogDSN(dsn); err != nil {
		return nil, err
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(sqlMaxOpenConns)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	return db, nil
}

type connector func(ctx context.Context) (inserter, error)

// SQLSink writes events to MariaDB system_logs in batches from a background goroutine.
// Write never blocks: when the buffer is full the event is dropped and counted.
type dropObserverFunc func(kind string)

var globalDropObserver atomic.Pointer[dropObserverFunc]

// SetDropObserver installs an optional callback invoked when log events drop or spill.
func SetDropObserver(fn func(kind string)) {
	if fn == nil {
		globalDropObserver.Store(nil)
		return
	}
	wrapped := dropObserverFunc(fn)
	globalDropObserver.Store(&wrapped)
}

func notifyLogDrop(kind string) {
	if p := globalDropObserver.Load(); p != nil && *p != nil {
		(*p)(kind)
	}
}

type SQLSink struct {
	in      chan Event
	closing chan struct{}
	closed  chan struct{}
	dropped atomic.Uint64
	connect connector
	ins     inserter
	db      *sql.DB

	toStore   chan []Event
	storeDone chan struct{}

	spillPath    string
	spillMu      sync.Mutex
	hasSpill     atomic.Bool
	spillLimit   atomic.Int64
	spillDropped atomic.Uint64
	stderrErrors atomic.Uint64

	writeTimeout  atomic.Int64
	downUntil     time.Time
	reportedDrops uint64
}

// SetSpillLimit caps the spill file at limit bytes; zero or negative removes the cap.
func (s *SQLSink) SetSpillLimit(limit int64) { s.spillLimit.Store(max(limit, 0)) }

// SpillDropped reports how many events the spill cap turned away.
func (s *SQLSink) SpillDropped() uint64 { return s.spillDropped.Load() }

// NewSQLSink prepares an asynchronous MariaDB batch sink targeting system_logs.
func NewSQLSink(dsn, spillPath string) (*SQLSink, error) {
	db, err := openLogDB(dsn)
	if err != nil {
		return nil, err
	}
	connect := func(ctx context.Context) (inserter, error) {
		if err := db.PingContext(ctx); err != nil {
			return nil, err
		}
		if err := ensureLogTable(ctx, db); err != nil {
			return nil, err
		}
		return sqlInserter{db: db}, nil
	}
	s := newAsyncSink(connect, spillPath)
	s.db = db
	return s, nil
}

func newAsyncSink(connect connector, spillPath string) *SQLSink {
	s := &SQLSink{
		in:        make(chan Event, sqlBufferSize),
		closing:   make(chan struct{}),
		closed:    make(chan struct{}),
		connect:   connect,
		spillPath: spillPath,
		toStore:   make(chan []Event, 1),
		storeDone: make(chan struct{}),
	}
	s.hasSpill.Store(spillFileHasData(spillPath) || spillFileHasData(replayPath(spillPath)))
	s.writeTimeout.Store(int64(sqlWriteTimeout))
	go s.run()
	return s
}

// Write enqueues e without ever blocking; a full buffer drops and counts it.
func (s *SQLSink) Write(e Event) {
	select {
	case s.in <- e:
	default:
		s.dropped.Add(1)
		notifyLogDrop("sql")
	}
}

// Dropped reports how many events were dropped because the buffer was full.
func (s *SQLSink) Dropped() uint64 { return s.dropped.Load() }

func (s *SQLSink) run() {
	go s.storeLoop()
	defer func() {
		close(s.toStore)
		<-s.storeDone
		close(s.closed)
	}()
	t := time.NewTicker(sqlFlushInterval)
	defer t.Stop()
	batch := make([]Event, 0, sqlBatchSize)

	for {
		select {
		case e := <-s.in:
			s.buffer(&batch, e)
		case <-t.C:
			s.flush(&batch)
		case <-s.closing:
			s.drain(&batch)
			return
		}
	}
}

func (s *SQLSink) buffer(batch *[]Event, e Event) {
	*batch = append(*batch, e)
	if len(*batch) >= sqlBatchSize {
		s.flush(batch)
	}
}

func (s *SQLSink) drain(batch *[]Event) {
	for {
		select {
		case e := <-s.in:
			s.buffer(batch, e)
		default:
			s.flush(batch)
			return
		}
	}
}

func (s *SQLSink) flush(batch *[]Event) {
	s.reportDrops()
	if len(*batch) == 0 {
		return
	}
	b := slices.Clone(*batch)
	*batch = (*batch)[:0]
	select {
	case s.toStore <- b:
	default:
		notifyLogDrop("spill")
		s.spill(b)
	}
}

func (s *SQLSink) storeLoop() {
	defer close(s.storeDone)
	t := time.NewTicker(sqlFlushInterval)
	defer t.Stop()
	for {
		select {
		case b, ok := <-s.toStore:
			if !ok {
				if s.hasSpill.Load() {
					s.store(nil)
				}
				return
			}
			s.store(b)
		case <-t.C:
			if s.hasSpill.Load() {
				s.store(nil)
			}
		}
	}
}

func (s *SQLSink) store(batch []Event) {
	if time.Now().Before(s.downUntil) {
		s.spill(batch)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.writeTimeout.Load()))
	defer cancel()
	if !s.ensureConnected(ctx) || !s.insertBatch(ctx, batch) {
		s.spill(batch)
		s.downUntil = time.Now().Add(storeRetryInterval)
		return
	}
	if !s.replaySpill() {
		s.downUntil = time.Now().Add(storeRetryInterval)
	}
}

func (s *SQLSink) reportDrops() {
	d := s.dropped.Load()
	if d == s.reportedDrops {
		return
	}
	if n, err := fmt.Fprintf(os.Stderr, "logging: %d events dropped, the log buffer was full\n", d-s.reportedDrops); err == nil && n >= 0 {
		s.reportedDrops = d
	}
}

func (s *SQLSink) ensureConnected(ctx context.Context) bool {
	if s.ins != nil {
		return true
	}
	ins, err := s.connect(ctx)
	if err != nil {
		return false
	}
	s.ins = ins
	return true
}

func (s *SQLSink) insertBatch(ctx context.Context, batch []Event) bool {
	if len(batch) == 0 {
		return true
	}
	docs := make([]logDoc, len(batch))
	for idx := range batch {
		docs[idx] = toDoc(batch[idx])
	}
	return s.ins.InsertMany(ctx, docs) == nil
}

// Close stops the writer, flushes buffered events, and closes the SQL pool.
func (s *SQLSink) Close(ctx context.Context) error {
	close(s.closing)
	select {
	case <-s.closed:
	case <-ctx.Done():
	}
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
