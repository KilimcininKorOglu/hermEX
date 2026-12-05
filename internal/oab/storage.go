package oab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
)

// ArtifactStore is optionally implemented by directory backends to store generated
// OAB artifacts in MariaDB and coordinate rebuilds across nodes.
type ArtifactStore interface {
	GetOABFile(oabGUID string, isSnap bool, filename string) (directory.OABFile, bool, error)
	HasOABFile(oabGUID string, isSnap bool, filename string) (bool, error)
	PutOABFile(f directory.OABFile) error
	ListOABFiles(oabGUID string, isSnap bool) ([]string, error)
	DeleteOABFilesExcept(oabGUID string, isSnap bool, keep []string) error
	DeleteOrphanOABFiles(activeGUIDs []string) error
	TryLock(ctx context.Context, name string) (release func(), ok bool, err error)
}

type oabBackend interface {
	has(oabGUID string, isSnap bool, name string) bool
	read(oabGUID string, isSnap bool, name string) ([]byte, time.Time, error)
	write(oabGUID string, isSnap bool, name string, data []byte) error
	prune(oabGUID string, isSnap bool, keep map[string]bool) error
	pruneOrphanTenants(activeGUIDs map[string]bool) error
}

type dbOABBackend struct {
	art ArtifactStore
}

func (b dbOABBackend) has(oabGUID string, isSnap bool, name string) bool {
	ok, err := b.art.HasOABFile(oabGUID, isSnap, name)
	return err == nil && ok
}

func (b dbOABBackend) read(oabGUID string, isSnap bool, name string) ([]byte, time.Time, error) {
	f, ok, err := b.art.GetOABFile(oabGUID, isSnap, name)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !ok {
		return nil, time.Time{}, os.ErrNotExist
	}
	return f.Body, time.Unix(f.UpdatedAt, 0), nil
}

func (b dbOABBackend) write(oabGUID string, isSnap bool, name string, data []byte) error {
	sum := sha256.Sum256(data)
	return b.art.PutOABFile(directory.OABFile{
		OABGUID:   oabGUID,
		IsSnap:    isSnap,
		Filename:  name,
		Body:      data,
		SHA256:    hex.EncodeToString(sum[:]),
		SizeBytes: int64(len(data)),
		UpdatedAt: time.Now().Unix(),
	})
}

func (b dbOABBackend) prune(oabGUID string, isSnap bool, keep map[string]bool) error {
	keepList := make([]string, 0, len(keep))
	for k := range keep {
		keepList = append(keepList, k)
	}
	sort.Strings(keepList)
	return b.art.DeleteOABFilesExcept(oabGUID, isSnap, keepList)
}

func (b dbOABBackend) pruneOrphanTenants(activeGUIDs map[string]bool) error {
	guids := make([]string, 0, len(activeGUIDs))
	for g := range activeGUIDs {
		guids = append(guids, g)
	}
	sort.Strings(guids)
	return b.art.DeleteOrphanOABFiles(guids)
}

type diskOABBackend struct {
	rootDir string
}

func (b diskOABBackend) filePath(oabGUID string, isSnap bool, name string) string {
	if isSnap {
		return filepath.Join(b.rootDir, oabGUID, snapshotDirName, name)
	}
	return filepath.Join(b.rootDir, oabGUID, name)
}

func (b diskOABBackend) dirPath(oabGUID string, isSnap bool) string {
	if isSnap {
		return filepath.Join(b.rootDir, oabGUID, snapshotDirName)
	}
	return filepath.Join(b.rootDir, oabGUID)
}

func (b diskOABBackend) has(oabGUID string, isSnap bool, name string) bool {
	_, err := os.Stat(b.filePath(oabGUID, isSnap, name))
	return err == nil
}

func (b diskOABBackend) read(oabGUID string, isSnap bool, name string) ([]byte, time.Time, error) {
	p := b.filePath(oabGUID, isSnap, name)
	info, err := os.Stat(p)
	if err != nil {
		return nil, time.Time{}, err
	}
	raw, err := os.ReadFile(p) // #nosec G304 -- validated UUID and whitelisted OAB filename inside rootDir
	if err != nil {
		return nil, time.Time{}, err
	}
	return raw, info.ModTime(), nil
}

func (b diskOABBackend) write(oabGUID string, isSnap bool, name string, data []byte) error {
	dir := b.dirPath(oabGUID, isSnap)
	if err := os.MkdirAll(dir, oabDirMode); err != nil {
		return err
	}
	return atomicfile.WriteFile(filepath.Join(dir, name), data, oabFileMode)
}

func (b diskOABBackend) prune(oabGUID string, isSnap bool, keep map[string]bool) error {
	preserve := snapshotDirName
	if isSnap {
		preserve = ""
	}
	pruneDir(b.dirPath(oabGUID, isSnap), keep, preserve)
	return nil
}

func (b diskOABBackend) pruneOrphanTenants(activeGUIDs map[string]bool) error {
	entries, err := os.ReadDir(b.rootDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for i := range entries {
		name := entries[i].Name()
		if ValidateUUID(name) && !activeGUIDs[name] {
			if rmErr := os.RemoveAll(filepath.Join(b.rootDir, name)); rmErr != nil {
				return rmErr
			}
		}
	}
	return nil
}

func selectBackend(rootDir string, store Store) (oabBackend, ArtifactStore) {
	if art, ok := store.(ArtifactStore); ok {
		return dbOABBackend{art: art}, art
	}
	return diskOABBackend{rootDir: rootDir}, nil
}

func acquireRebuildLock(ctx context.Context, art ArtifactStore, scopeType string, scopeID int64) (func(), error) {
	if art == nil {
		return func() {}, nil
	}
	lockName := directory.LockOABRebuildPrefix + scopeType + "_" + itoa64(scopeID)
	deadline := time.Now().Add(15 * time.Second)
	for {
		release, ok, err := art.TryLock(ctx, lockName)
		if err != nil {
			return nil, err
		}
		if ok {
			return release, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("oab: timed out waiting for cluster rebuild lock")
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func itoa64(v int64) string {
	return directoryFormatInt64(v)
}

func directoryFormatInt64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
