package objectstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/initlock"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/migrate"

	_ "modernc.org/sqlite"
)

// ErrNotFound is reported when a folder or message lookup finds no such object.
var ErrNotFound = errors.New("objectstore: not found")

// ErrNotProvisioned is reported by OpenExisting and OpenPublicExisting when no
// store has been provisioned at the path. Read and maintenance surfaces treat it
// as "there is no mailbox here" rather than provisioning one as a side effect.
var ErrNotProvisioned = errors.New("objectstore: store not provisioned")

// ErrBuiltinFolder is reported when a caller tries to remove a folder the store
// provisions itself. Every surface addresses those by PrivateFID_* constant, and
// deleting one takes its messages with it, so no protocol may.
var ErrBuiltinFolder = errors.New("objectstore: built-in folder cannot be deleted")

// ErrFolderCycle is reported when a folder copy would place a folder inside its
// own subtree, which would recurse without end.
var ErrFolderCycle = errors.New("objectstore: folder copied into its own subtree")

// ErrFolderExists is reported when a folder rename or move would collide with a
// live sibling that already holds the target name.
var ErrFolderExists = errors.New("objectstore: a folder with that name already exists")

// ErrObjectDeleted is reported when an ICS move-import names a source message the
// store no longer holds. Callers map it to SYNC_E_OBJECT_DELETED.
var ErrObjectDeleted = errors.New("objectstore: object deleted")

// defaultLogger is the central activity log stamped onto every Store opened
// after a daemon installs it. Logging is a cross-cutting concern: every mailbox
// store in a process belongs to one daemon and shares its log, so a package-level
// default avoids threading a logger through Open's many call sites, a deliberate
// exception to the per-server Logger field used elsewhere. It is set once at
// daemon startup (before serving) and read-only thereafter; the atomic makes that
// publication race-clean. A nil default (the test and library baseline) disables
// store logging.
var defaultLogger atomic.Pointer[logging.Logger]

// SetDefaultLogger installs the activity log that newly opened stores report
// infrastructure failures to. A daemon calls it once at startup; passing nil
// disables store logging. Stores already open keep the logger they were stamped
// with at Open.
func SetDefaultLogger(l *logging.Logger) {
	defaultLogger.Store(l)
}

// ChangeEvent describes one committed mailbox mutation, published to the central
// notify relay so a long-poll consumer (MAPI/HTTP NotificationWait, EAS Ping, EWS
// streaming, IMAP IDLE) wakes and runs its own authoritative diff the instant the
// change lands instead of on its next poll tick. CN/Op/Mid are enrichment, the
// consumer's diff is what observes the change, so they need only be best-effort
// accurate; a delete that bumps no change number still wakes the consumer, whose
// diff sees the vanished row regardless.
type ChangeEvent struct {
	MailboxDir string // the mutated store's directory (Dir()), the key a consumer matches against the mailbox it is polling
	Op         string // the mutation kind: create | modify | flags | delete | folder
	CN         uint64 // the change number stamped on the write; 0 when the write bumps none (a delete, or an index-only change)
	Mid        string // the mid_string of a deleted/created message, when cheaply in scope; empty otherwise
}

// changePublisher is the central push hook a daemon installs at startup so a
// committed mailbox mutation wakes the long-poll consumers in real time. It mirrors
// defaultLogger: a package-level atomic so Open's many write paths need no threaded
// publisher, set once before serving and read-only after. A nil hook (the test and
// library baseline) is byte-identical to the pre-push behaviour, publishing is a
// best-effort accelerator the mail path never depends on, so an absent or failing
// relay simply leaves consumers on their existing poll cadence.
var changePublisher atomic.Pointer[func(ChangeEvent)]

// SetChangePublisher installs the push hook that open stores call after a committed
// mutation. A daemon calls it once at startup; passing nil disables push (the
// poll-only baseline). Stores already open observe the change on their next call.
func SetChangePublisher(fn func(ChangeEvent)) {
	if fn == nil {
		changePublisher.Store(nil)
		return
	}
	changePublisher.Store(&fn)
}

// publishChange best-effort-notifies the central relay that this mailbox changed,
// so a consumer's long-poll wakes and re-runs its authoritative diff. It MUST be
// called only AFTER the mutating transaction commits: a pre-commit wake would let
// the consumer diff before the row is visible and miss the change until its next
// poll. A nil hook is a no-op, identical to the pre-push behaviour.
func (s *Store) publishChange(op string, cn uint64, mid string) {
	if p := changePublisher.Load(); p != nil {
		(*p)(ChangeEvent{MailboxDir: s.dir, Op: op, CN: cn, Mid: mid})
	}
}

// Store is a handle to one mailbox: the MAPI object store (objdb), the IMAP/POP3
// index (idxdb), and the cid/ and eml/ content directories under a mailbox
// directory.
type Store struct {
	dir   string
	lock  *os.File // advisory in-use lock, held for the store's lifetime
	objdb *sql.DB
	idxdb *sql.DB
	// seedBuiltins controls whether a freshly created object store is
	// provisioned with the default folder hierarchy. Real mailboxes always
	// are; low-level allocator/property tests open a bare store instead.
	seedBuiltins bool
	// kind distinguishes a private mailbox from a per-domain public-folder
	// store. It selects which built-in hierarchy a fresh store is seeded with
	// and which IPM subtree the folder API roots at.
	kind storeKind
	// logger receives store infrastructure failures (SQL/IO errors); nil
	// disables logging. Stamped from defaultLogger at Open.
	logger *logging.Logger
	// defaultZone is the wall clock a floating iCalendar time in a delivered
	// message means, which is the mailbox owner's own zone. The store cannot
	// learn it (it holds a path, not an identity), so the delivering caller sets
	// it with SetDefaultZone. nil reads such a time as UTC and logs that it did.
	defaultZone *time.Location
	// backupHook is a test-only seam invoked by Backup between the two database
	// snapshots. Production leaves it nil (zero cost); a test sets it to drive a
	// concurrent append into the skew window and assert the copy stays consistent.
	backupHook func()
	// regenHook is a test-only seam invoked on entry to a wire-form regeneration.
	// Production leaves it nil (zero cost); a test sets it to hold one regeneration
	// open and prove a second, concurrent one is collapsed into it rather than
	// producing a second rendering.
	regenHook func()
}

// storeKind distinguishes a private mailbox store from a per-domain public-folder
// store. The two seed different built-in hierarchies and root their folder API at
// different IPM subtree ids (PrivateFIDIPMSubtree 0x09 vs PublicFIDIPMSubtree
// 0x02), so the store must remember which it is for every open, not just at seed.
type storeKind int

const (
	storePrivate storeKind = iota // private mailbox (default)
	storePublic                   // per-domain public-folder store
)

// ipmSubtree returns the folder id of this store's IPM subtree, the container
// whose children are the user-visible folders. It differs by store kind, so the
// folder API (CreateFolder/ListFolders/FolderByName) roots at the correct subtree
// for a private mailbox or a public-folder store.
func (s *Store) ipmSubtree() int64 {
	if s.kind == storePublic {
		return int64(mapi.PublicFIDIPMSubtree)
	}
	return int64(mapi.PrivateFIDIPMSubtree)
}

// IsPublic reports whether this store is a per-domain public-folder store.
func (s *Store) IsPublic() bool { return s.kind == storePublic }

// IPMSubtreeID returns the folder id of this store's IPM subtree.
func (s *Store) IPMSubtreeID() int64 { return s.ipmSubtree() }

// RootFolderID returns the root container folder id for this store.
func (s *Store) RootFolderID() int64 {
	if s.kind == storePublic {
		return int64(mapi.PublicFIDRoot)
	}
	return int64(mapi.PrivateFIDRoot)
}

// Dir returns the mailbox directory this store is rooted at, its stable
// physical identity. Two stores opened over the same mailbox report the same
// Dir even though they are distinct handles, so a caller can tell whether two
// handles address the same physical mailbox (as opposed to comparing the
// *Store pointers, which differ per Open).
func (s *Store) Dir() string { return s.dir }

// SetDefaultZone names the wall clock a floating iCalendar time in a delivered
// message means: the mailbox owner's own zone. A floating value carries no zone
// and RFC 5545 §3.3.5 defines it as the reader's local time, so a message stored
// without this lands wrong by the owner's offset. Call it right after Open, on
// the delivery path that knows whose mailbox this is; it is not safe to call
// while another goroutine is appending.
func (s *Store) SetDefaultZone(loc *time.Location) { s.defaultZone = loc }

// logStoreError reports a store infrastructure failure (a SQL or filesystem
// error from the underlying databases or content files) to the central log under
// the store subsystem. Logical outcomes like ErrNotFound are not infrastructure
// failures and must not be passed here. The mailbox directory identifies which
// store failed; no message content is logged.
func (s *Store) logStoreError(op string, err error) {
	s.logger.Emit(logging.Event{
		Level:     logging.LevelError,
		Subsystem: logging.Store,
		Name:      "error",
		Fields:    logging.Fields{"op": op, "mailbox": s.dir},
		Err:       err.Error(),
	})
}

// LogSwallowedError records a store failure a caller deliberately did not
// propagate. A best-effort step that keeps failing would otherwise leave the
// operator's log showing a clean run, so the step stays optional while its failure
// stays visible. Pass only infrastructure failures, the same class logStoreError
// takes; a logical outcome such as ErrNotFound does not belong here.
func (s *Store) LogSwallowedError(op string, err error) { s.logStoreError(op, err) }

// journalSizeLimit is the size a checkpoint truncates the write-ahead log back
// to, in bytes. It sits above the ~4 MiB an ordinary run reaches under SQLite's
// default 1000-page autocheckpoint, so a normal workload never pays a
// truncation, and a transaction larger than this does not keep its size on disk.
const journalSizeLimit = 8 << 20

// dsn builds the modernc.org/sqlite connection string with the pragmas applied
// on every pooled connection: a busy timeout, WAL journaling, enforced foreign
// keys, FULL synchronous mode for durability, and a bound on the write-ahead log
// file.
//
// SQLite never shrinks the log on its own, so without journalSizeLimit the file
// keeps the size of the largest transaction ever written for as long as any
// connection stays open. The store offloads every large property value to a
// content file, so an ordinary run settles well under the bound; the bound is
// what keeps one oversized transaction from leaving its size behind.
//
// _txlock=immediate is what makes busy_timeout apply to a write. A deferred
// BEGIN takes the write lock lazily on the first write, and SQLite skips the
// busy handler for that upgrade and returns SQLITE_BUSY at once, so a second
// writer fails immediately however long the timeout is. Taking the lock at BEGIN
// puts the wait back where the timeout applies. Under WAL only one writer runs
// at a time either way, so this costs no write concurrency.
func dsn(path string) string {
	return "file:" + path +
		"?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(FULL)" +
		"&_txlock=immediate" +
		fmt.Sprintf("&_pragma=journal_size_limit(%d)", journalSizeLimit)
}

// Open opens the mailbox rooted at dir, creating and initializing it (and its
// cid/ and eml/ subdirectories) if absent. A freshly created mailbox is
// provisioned with the default folder hierarchy. It fails if either database
// carries an unsupported schema version.
func Open(dir string) (*Store, error) {
	return openKind(dir, true, storePrivate)
}

// OpenPublic opens the per-domain public-folder store rooted at dir, creating and
// seeding it if absent. A fresh store is provisioned with the public-folder
// hierarchy (Root Container / IPM_SUBTREE / NON_IPM_SUBTREE / EFORMS REGISTRY)
// instead of a private mailbox's folders, and the store's folder API roots at the
// public IPM subtree. dir is the domain's public-store directory (Config.HomedirFor).
func OpenPublic(dir string) (*Store, error) {
	return openKind(dir, true, storePublic)
}

// OpenPublicExisting opens a per-domain public-folder store only when it already
// exists, never creating one. It returns ErrNotProvisioned when no store has been
// provisioned at dir, so a read surface can distinguish a domain whose public
// folders are enabled (store present) from one where the feature is simply absent,
// without seeding an empty store as a side effect.
func OpenPublicExisting(dir string) (*Store, error) {
	if _, err := os.Stat(filepath.Join(dir, "objects.sqlite3")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotProvisioned
		}
		return nil, err
	}
	return OpenPublic(dir)
}

// OpenExisting opens a private mailbox store only when it already exists, never
// creating one. It returns ErrNotProvisioned when no store has been provisioned
// at dir.
//
// Open CREATES the store, which is what delivery to a new account needs and what
// a maintenance pass must never do: run in a place where the mailbox path does
// not resolve, Open leaves an empty mailbox behind and the pass reports success
// over work it did not do.
func OpenExisting(dir string) (*Store, error) {
	if _, err := os.Stat(filepath.Join(dir, "objects.sqlite3")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotProvisioned
		}
		return nil, err
	}
	return Open(dir)
}

// open is the shared constructor for a private-kind store. seedBuiltins selects
// whether a fresh object store gets the default folder hierarchy; tests open a
// bare store to exercise allocators and property tables on a controlled baseline.
func open(dir string, seedBuiltins bool) (*Store, error) {
	return openKind(dir, seedBuiltins, storePrivate)
}

// openKind is the underlying constructor. kind selects the private mailbox or the
// public-folder hierarchy for a fresh store and is remembered for the store's
// lifetime so the folder API roots at the correct IPM subtree.
func openKind(dir string, seedBuiltins bool, kind storeKind) (*Store, error) {
	for _, sub := range []string{"", "cid", "eml"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return nil, err
		}
	}
	// Held for the store's lifetime so a maintenance pass can tell a live mailbox
	// from an idle one, which is the only way its "no concurrent writes"
	// precondition can be enforced rather than merely documented.
	lock, err := lockShared(dir)
	if err != nil {
		return nil, err
	}
	// Two deliveries can open a fresh mailbox at once; initlock serializes the
	// first connections and the schema run so neither sees a half-built file.
	release, err := initlock.Take(filepath.Join(dir, ".init.lock"))
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	s, err := openDatabases(dir, lock, seedBuiltins, kind)
	if rerr := release(); rerr != nil {
		if s != nil {
			rerr = errors.Join(rerr, s.Close())
		}
		return nil, errors.Join(err, rerr)
	}
	FixStoreOwnership(dir)
	return s, err
}

// openDatabases opens both databases and brings their schemas current. It runs
// under the mailbox's initialization lock and owns lock from here on.
func openDatabases(dir string, lock *os.File, seedBuiltins bool, kind storeKind) (st *Store, err error) {
	objdb, err := sql.Open("sqlite", dsn(filepath.Join(dir, "objects.sqlite3")))
	if err != nil {
		closeInto(lock, &err)
		return nil, err
	}
	idxdb, err := sql.Open("sqlite", dsn(filepath.Join(dir, "imapindex.sqlite3")))
	if err != nil {
		closeInto(objdb, &err)
		closeInto(lock, &err)
		return nil, err
	}
	s := &Store{dir: dir, objdb: objdb, idxdb: idxdb, lock: lock, seedBuiltins: seedBuiltins, kind: kind, logger: defaultLogger.Load()}
	if err := s.ensureSchema(); err != nil {
		closeInto(s, &err)
		return nil, err
	}
	// Runs once both schemas are in place, because the conversion writes through
	// the same paths as any other edit.
	if seedBuiltins && kind == storePrivate {
		s.upgradeLegacyTasks()
		s.upgradeSMIMEMessages()
		s.repairDatelessMessages()
		s.repairAppendedReadState()
		s.repairAppendedDrafts()
		s.repairPlainBodies()
	}
	return s, nil
}

// Close releases both database handles and the mailbox's in-use lock. Closing the
// lock file is what releases it, so a store that is never closed keeps the mailbox
// marked in use until the process exits, and a process that dies releases it at
// once.
func (s *Store) Close() error {
	err1 := s.objdb.Close()
	err2 := s.idxdb.Close()
	var err3 error
	if s.lock != nil {
		// Closing the lock file is what releases the mailbox, so a failure here
		// leaves it marked in use: surface it rather than dropping it.
		err3 = s.lock.Close()
		s.lock = nil
	}
	FixStoreOwnership(s.dir)
	if err1 != nil {
		return err1
	}
	if err2 != nil {
		return err2
	}
	return err3
}

// ensureSchema creates the schema on a fresh mailbox and rejects an unknown one.
func (s *Store) ensureSchema() error {
	if err := s.ensureObjectSchema(); err != nil {
		return fmt.Errorf("objectstore: object schema: %w", err)
	}
	if err := s.ensureIndexSchema(); err != nil {
		return fmt.Errorf("objectstore: index schema: %w", err)
	}
	return nil
}

func (s *Store) ensureObjectSchema() error {
	var name string
	err := s.objdb.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name='configurations'`).Scan(&name)
	switch {
	case err == sql.ErrNoRows:
		if err := s.createObjectBaseline(); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := s.checkObjectVersion(); err != nil {
			return err
		}
	}
	// Fresh and existing stores converge here: apply any migrations beyond the
	// baseline once, and refuse a store recorded newer than this binary.
	return s.migrateAndBackfill()
}

// createObjectBaseline builds a fresh store: the baseline schema, its stamped
// version, and the seeded folder tree the store kind calls for.
func (s *Store) createObjectBaseline() error {
	for _, stmt := range objectBaseline {
		if _, err := s.objdb.Exec(stmt); err != nil {
			return fmt.Errorf("exec %q: %w", firstLine(stmt), err)
		}
	}
	res, err := s.objdb.Exec(
		`INSERT INTO configurations (config_id, config_value) VALUES (?, ?), (?, ?)`,
		cfgSchemaVersion, objectSchemaVersion, cfgMinCompatSchemaVersion, objectSchemaVersion)
	if err != nil || res == nil {
		return err
	}
	guid, err := s.seedStore()
	if err != nil {
		return err
	}
	if !s.seedBuiltins {
		return nil
	}
	if s.kind == storePublic {
		return s.seedPublicStore(guid)
	}
	return s.seedMailbox(guid)
}

// checkObjectVersion refuses an existing store this binary cannot read. A
// version below the baseline is a pre-migration dev schema (disposable, never
// deployed). Versions at or above the baseline are carried forward by the
// migration runner.
func (s *Store) checkObjectVersion() error {
	var v int
	if err := s.objdb.QueryRow(
		`SELECT config_value FROM configurations WHERE config_id=?`, cfgSchemaVersion).Scan(&v); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if v < objectSchemaVersion {
		return fmt.Errorf("schema version %d unsupported (want %d)", v, objectSchemaVersion)
	}
	return nil
}

// objectDriver migrates objects.sqlite3, whose schema state lives in the
// configurations table rather than PRAGMA user_version.
func (s *Store) objectDriver() *migrate.SQLiteDriver {
	return &migrate.SQLiteDriver{
		DB: s.objdb,
		Ver: migrate.SQLiteVersion{
			Read:  readObjectState,
			Write: writeObjectState,
		},
	}
}

func readObjectState(ctx context.Context, c *sql.Conn) (migrate.State, error) {
	var v int
	if err := c.QueryRowContext(ctx,
		`SELECT config_value FROM configurations WHERE config_id=?`, cfgSchemaVersion).Scan(&v); err != nil {
		return migrate.State{}, err
	}
	var minCompat int
	err := c.QueryRowContext(ctx,
		`SELECT config_value FROM configurations WHERE config_id=?`, cfgMinCompatSchemaVersion).Scan(&minCompat)
	if errors.Is(err, sql.ErrNoRows) {
		return migrate.State{Version: v, MinCompatible: v}, nil
	}
	if err != nil {
		return migrate.State{}, err
	}
	return migrate.State{Version: v, MinCompatible: minCompat}, nil
}

func writeObjectState(ctx context.Context, c *sql.Conn, st migrate.State) error {
	res, err := c.ExecContext(ctx,
		`UPDATE configurations SET config_value=? WHERE config_id=?`, st.Version, cfgSchemaVersion)
	if err != nil || res == nil {
		return err
	}
	res2, err := c.ExecContext(ctx,
		`INSERT INTO configurations (config_id, config_value) VALUES (?, ?)
		 ON CONFLICT(config_id) DO UPDATE SET config_value = excluded.config_value`,
		cfgMinCompatSchemaVersion, st.EffectiveMinCompatible())
	if err != nil {
		return err
	}
	if res2 == nil {
		return errors.New("objectstore: nil sql result")
	}
	return nil
}

// ensureIndexSchema creates the schema on a fresh IMAP index, rebuilds a damaged
// one from the object store, and refuses an index this binary cannot read. The
// index is a projection of the object store, so a damaged one is rebuilt rather
// than reported: the alternative is a mailbox that breaks on every run until
// someone deletes the file by hand.
func (s *Store) ensureIndexSchema() error {
	tables, err := s.indexTableCount()
	if err != nil {
		if !permanentDBFailure(err) {
			return err
		}
		return s.rebuildIndex(err)
	}
	switch {
	case tables == 0:
		return s.createFreshIndex()
	case tables < len(indexTables):
		return s.rebuildIndex(fmt.Errorf("the index holds %d of its %d tables", tables, len(indexTables)))
	}
	if err := s.verifyExistingIndex(); err != nil {
		return err
	}
	return s.finishExistingIndex()
}

// createFreshIndex creates the baseline schema of an index that holds no tables
// and stamps its version. An index file that was lost outright looks exactly
// like a fresh one on disk, so the mail the object store already holds is
// adopted rather than left invisible.
func (s *Store) createFreshIndex() error {
	if err := s.createIndexBaseline(); err != nil {
		return err
	}
	if err := s.runIndexMigrations(); err != nil {
		return err
	}
	return s.adoptExistingMail()
}

// finishExistingIndex applies any migrations beyond the baseline, refuses an
// index recorded newer than this binary, and re-runs a fill that left messages
// out. Without the second step a structurally valid index whose fill failed
// part way reads as complete, and the mailbox serves short for good.
func (s *Store) finishExistingIndex() error {
	if err := s.runIndexMigrations(); err != nil {
		return err
	}
	if !s.indexFillPending() {
		return nil
	}
	return s.resumeIndexFill()
}

// verifyExistingIndex rebuilds an index whose tables are present but unreadable,
// and refuses a pre-baseline dev schema.
func (s *Store) verifyExistingIndex() error {
	if damage := s.indexDamage(); damage != nil {
		return s.rebuildIndex(damage)
	}
	var v int
	if err := s.idxdb.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v < indexSchemaVersion {
		return fmt.Errorf("schema version %d unsupported (want %d)", v, indexSchemaVersion)
	}
	return nil
}

// firstLine returns the first non-blank line of a SQL statement for error
// context.
func firstLine(stmt string) string {
	for line := range strings.SplitSeq(stmt, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return stmt
}
