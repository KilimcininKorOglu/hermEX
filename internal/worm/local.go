package worm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
)

// LocalWORMStore provides a read-only (0400) filesystem WORM store with .lock.json sidecars.
type LocalWORMStore struct {
	root string
}

type localLockSidecar struct {
	LockMode    string `json:"lock_mode"`
	RetainUntil int64  `json:"retain_until"`
	LegalHold   bool   `json:"legal_hold"`
}

// NewLocalWORMStore ensures root is an absolute path without traversal segments.
func NewLocalWORMStore(root string) (*LocalWORMStore, error) {
	clean := filepath.Clean(strings.TrimSpace(root))
	if clean == "" || !filepath.IsAbs(clean) || strings.Contains(root, "..") {
		return nil, errors.New("worm: local_path must be an absolute path without '..'")
	}
	return &LocalWORMStore{root: clean}, nil
}

func (l *LocalWORMStore) resolvePath(key string) (string, error) {
	if strings.Contains(key, "..") || strings.HasPrefix(key, "/") {
		return "", fmt.Errorf("worm: invalid local key %q", key)
	}
	full := filepath.Join(l.root, filepath.FromSlash(key))
	rel, err := filepath.Rel(l.root, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("worm: local key escapes root %q", key)
	}
	return full, nil
}

// Test verifies the local directory exists (creating it with 0700 if absent) and is writable.
func (l *LocalWORMStore) Test(context.Context) error {
	if err := os.MkdirAll(l.root, 0o700); err != nil {
		return err
	}
	probe := filepath.Join(l.root, ".worm-probe")
	if err := atomicfile.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return err
	}
	return os.Remove(probe)
}

// PutLockedObject writes data atomically with 0400 mode, refusing to overwrite existing files.
func (l *LocalWORMStore) PutLockedObject(_ context.Context, key string, data []byte, _ string, lockMode string, retainUntil time.Time, legalHold bool) (PutResult, error) {
	full, err := l.resolvePath(key)
	if err != nil {
		return PutResult{}, err
	}
	if _, sErr := os.Stat(full); sErr == nil {
		return PutResult{}, fmt.Errorf("worm: immutable object %q already exists", key)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return PutResult{}, err
	}
	if err := atomicfile.WriteFile(full, data, 0o400); err != nil {
		return PutResult{}, err
	}
	meta, err := json.Marshal(localLockSidecar{
		LockMode:    lockMode,
		RetainUntil: retainUntil.UTC().Unix(),
		LegalHold:   legalHold,
	})
	if err != nil {
		return PutResult{}, err
	}
	if err := atomicfile.WriteFile(full+".lock.json", meta, 0o600); err != nil {
		return PutResult{}, err
	}
	return PutResult{VersionID: "local-v1"}, nil
}

// GetObject reads the sealed immutable file from disk.
func (l *LocalWORMStore) GetObject(_ context.Context, key, _ string) ([]byte, error) {
	full, err := l.resolvePath(key)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(full) // #nosec G304 -- resolvePath confines path inside l.root
}

func (l *LocalWORMStore) readSidecar(key string) (string, localLockSidecar, error) {
	full, err := l.resolvePath(key)
	if err != nil {
		return "", localLockSidecar{}, err
	}
	raw, err := os.ReadFile(full + ".lock.json") // #nosec G304 -- resolvePath confines path inside l.root
	if err != nil {
		return "", localLockSidecar{}, err
	}
	var sc localLockSidecar
	if uErr := json.Unmarshal(raw, &sc); uErr != nil {
		return "", localLockSidecar{}, uErr
	}
	return full + ".lock.json", sc, nil
}

// GetObjectRetention returns the sidecar lock mode and retain-until timestamp.
func (l *LocalWORMStore) GetObjectRetention(_ context.Context, key, _ string) (LockState, error) {
	_, sc, err := l.readSidecar(key)
	if err != nil {
		return LockState{}, err
	}
	return LockState{LockMode: sc.LockMode, RetainUntil: time.Unix(sc.RetainUntil, 0).UTC()}, nil
}

// PutObjectRetention extends retention forward and refuses shortening.
func (l *LocalWORMStore) PutObjectRetention(_ context.Context, key, _, lockMode string, retainUntil time.Time) error {
	sidePath, sc, err := l.readSidecar(key)
	if err != nil {
		return err
	}
	nextUnix := retainUntil.UTC().Unix()
	if nextUnix <= sc.RetainUntil {
		return errors.New(directory.ErrWORMRetentionShorten)
	}
	sc.RetainUntil = nextUnix
	if lockMode == directory.WORMLockModeCompliance {
		sc.LockMode = lockMode
	}
	raw, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(sidePath, raw, 0o600)
}

// GetObjectLegalHold returns the legal hold boolean from the sidecar metadata.
func (l *LocalWORMStore) GetObjectLegalHold(_ context.Context, key, _ string) (bool, error) {
	_, sc, err := l.readSidecar(key)
	if err != nil {
		return false, err
	}
	return sc.LegalHold, nil
}

// PutObjectLegalHold updates the sidecar legal hold flag.
func (l *LocalWORMStore) PutObjectLegalHold(_ context.Context, key, _ string, hold bool) error {
	sidePath, sc, err := l.readSidecar(key)
	if err != nil {
		return err
	}
	sc.LegalHold = hold
	raw, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(sidePath, raw, 0o600)
}
