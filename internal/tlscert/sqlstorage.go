package tlscert

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

// SQLACMEStore defines the MariaDB directory methods needed by SQLStorage.
type SQLACMEStore interface {
	SetACMEValue(ctx context.Context, key string, val []byte, updatedAt int64) error
	GetACMEValue(ctx context.Context, key string) ([]byte, error)
	StatACMEValue(ctx context.Context, key string) (directory.ACMEValueMeta, error)
	ExistsACMEKey(ctx context.Context, key string) (bool, error)
	DeleteACMEPrefix(ctx context.Context, key string) error
	ListACMEKeys(ctx context.Context, prefix string, recursive bool) ([]string, error)
	CountACMEValues(ctx context.Context) (int64, error)
	AcquireACMELock(ctx context.Context, name string) (func() error, error)
}

// SQLStorage implements certmagic.Storage backed by MariaDB acme_storage and
// MariaDB GET_LOCK synchronization across multiple gateway nodes.
type SQLStorage struct {
	dir   SQLACMEStore
	mu    sync.Mutex
	locks map[string]func() error
}

// NewSQLStorage constructs a MariaDB-backed certmagic.Storage implementation.
func NewSQLStorage(dir SQLACMEStore) *SQLStorage {
	return &SQLStorage{
		dir:   dir,
		locks: map[string]func() error{},
	}
}

// Store persists value at key in MariaDB.
func (s *SQLStorage) Store(ctx context.Context, key string, value []byte) error {
	return s.dir.SetACMEValue(ctx, key, value, time.Now().Unix())
}

// Load retrieves value for key from MariaDB (fs.ErrNotExist when absent).
func (s *SQLStorage) Load(ctx context.Context, key string) ([]byte, error) {
	return s.dir.GetACMEValue(ctx, key)
}

// Delete removes key and any child keys nested under key/.
func (s *SQLStorage) Delete(ctx context.Context, key string) error {
	return s.dir.DeleteACMEPrefix(ctx, key)
}

// Exists reports whether key is stored as a terminal entry or non-empty prefix.
func (s *SQLStorage) Exists(ctx context.Context, key string) bool {
	ok, err := s.dir.ExistsACMEKey(ctx, key)
	return err == nil && ok
}

// List returns matching terminal and prefix keys under path.
func (s *SQLStorage) List(ctx context.Context, path string, recursive bool) ([]string, error) {
	return s.dir.ListACMEKeys(ctx, path, recursive)
}

// Stat returns CertMagic metadata for a stored terminal entry or virtual directory.
func (s *SQLStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	meta, err := s.dir.StatACMEValue(ctx, key)
	if err != nil {
		return certmagic.KeyInfo{}, err
	}
	return certmagic.KeyInfo{
		Key:        meta.Key,
		Modified:   time.Unix(meta.UpdatedAt, 0),
		Size:       meta.Size,
		IsTerminal: meta.IsTerminal,
	}, nil
}

// Lock acquires a cluster-wide advisory lock for name, blocking until granted or ctx cancels.
func (s *SQLStorage) Lock(ctx context.Context, name string) error {
	rel, err := s.dir.AcquireACMELock(ctx, name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if prev, ok := s.locks[name]; ok && prev != nil {
		s.mu.Unlock()
		if rErr := rel(); rErr != nil {
			return errors.Join(fmt.Errorf("tlscert: duplicate in-process ACME lock %q", name), rErr)
		}
		return fmt.Errorf("tlscert: duplicate in-process ACME lock %q", name)
	}
	s.locks[name] = rel
	s.mu.Unlock()
	return nil
}

// Unlock releases the cluster-wide lock previously acquired by Lock.
func (s *SQLStorage) Unlock(_ context.Context, name string) error {
	s.mu.Lock()
	rel, ok := s.locks[name]
	delete(s.locks, name)
	s.mu.Unlock()
	if !ok || rel == nil {
		return nil
	}
	return rel()
}

// MigrateLegacyACMEDir copies local CertMagic FileStorage files into acme_storage
// once when MariaDB has no stored ACME entries yet, renaming each migrated file.
func MigrateLegacyACMEDir(ctx context.Context, s *SQLStorage, legacyDir string, logger *logging.Logger) (int, error) {
	if s == nil || strings.TrimSpace(legacyDir) == "" {
		return 0, nil
	}
	count, err := s.dir.CountACMEValues(ctx)
	if err != nil || count > 0 {
		return 0, err
	}
	info, statErr := os.Stat(legacyDir)
	if errors.Is(statErr, fs.ErrNotExist) || info == nil || !info.IsDir() {
		return 0, nil
	}
	moved, err := walkLegacyACME(ctx, s, legacyDir)
	if logger != nil && moved > 0 {
		logger.Info(logging.TLS, "acme.legacy.migrated", logging.Fields{"count": moved})
	}
	return moved, err
}

func walkLegacyACME(ctx context.Context, s *SQLStorage, root string) (int, error) {
	moved := 0
	err := filepath.WalkDir(root, func(fpath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "locks" {
				return filepath.SkipDir
			}
			return nil
		}
		if skipLegacyACMEFile(d.Name()) {
			return nil
		}
		if mErr := importOneLegacyACME(ctx, s, root, fpath); mErr != nil {
			return mErr
		}
		moved++
		return nil
	})
	return moved, err
}

func skipLegacyACMEFile(name string) bool {
	return strings.HasSuffix(name, ".lock") || strings.HasSuffix(name, ".migrated")
}

func importOneLegacyACME(ctx context.Context, s *SQLStorage, root, fpath string) error {
	rel, err := filepath.Rel(root, fpath)
	if err != nil {
		return err
	}
	key := filepath.ToSlash(rel)
	raw, err := os.ReadFile(fpath) // #nosec G304 -- fpath is enumerated inside operator ACME storage directory
	if err != nil {
		return err
	}
	fi, err := os.Stat(fpath)
	if err != nil {
		return err
	}
	if err := s.dir.SetACMEValue(ctx, key, raw, fi.ModTime().Unix()); err != nil {
		return err
	}
	return atomicfile.SyncRename(fpath, fpath+".migrated")
}
