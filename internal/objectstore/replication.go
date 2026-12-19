package objectstore

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ReplicationWatermark captures a point-in-time summary of a store for
// incremental DAG replication change detection and lag comparison.
type ReplicationWatermark struct {
	MaxCN        uint64 `json:"max_cn"`
	MessageCount int64  `json:"message_count"`
	FolderCount  int64  `json:"folder_count"`
	MaxUID       uint32 `json:"max_uid"`
	CIDCount     int    `json:"cid_count"`
	Digest       string `json:"digest"`
}

// ReplicationWatermark reads change numbers, row counts, IMAP index max UID,
// and content file inventory to produce a deterministic watermark for s.
func (s *Store) ReplicationWatermark() (ReplicationWatermark, error) {
	cids, err := s.ListCIDFiles()
	if err != nil {
		return ReplicationWatermark{}, err
	}
	return computeWatermarkFromDBs(s.objdb, s.idxdb, cids)
}

// ListCIDFiles walks s.dir/cid and returns relative slash-delimited file paths mapped to byte sizes.
func (s *Store) ListCIDFiles() (map[string]int64, error) {
	return listCIDFilesInDir(s.dir)
}

// SnapshotDBsOnly takes consistent transactional snapshots of imapindex.sqlite3
// and objects.sqlite3 (in reverse write order) into dest, skipping cid/ and eml/.
func (s *Store) SnapshotDBsOnly(dest string) error {
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	if err := vacuumInto(s.idxdb, filepath.Join(dest, indexDBName)); err != nil {
		return fmt.Errorf("objectstore: snapshot %s: %w", indexDBName, err)
	}
	if err := vacuumInto(s.objdb, filepath.Join(dest, objectsDBName)); err != nil {
		return fmt.Errorf("objectstore: snapshot %s: %w", objectsDBName, err)
	}
	return nil
}

// InspectStoreManifest reads a passive/target store directory's watermark and
// existing cid/ inventory without creating any directory or modifying files.
func InspectStoreManifest(dir string) (wm ReplicationWatermark, cids map[string]int64, exists bool, err error) {
	if st, statErr := os.Stat(filepath.Join(dir, objectsDBName)); errors.Is(statErr, fs.ErrNotExist) {
		return ReplicationWatermark{}, nil, false, nil
	} else if statErr != nil || st == nil {
		return ReplicationWatermark{}, nil, false, statErr
	}
	cids, err = listCIDFilesInDir(dir)
	if err != nil {
		return ReplicationWatermark{}, nil, true, err
	}
	objdb, err := sql.Open("sqlite", readOnlyDSN(filepath.Join(dir, objectsDBName)))
	if err != nil {
		return ReplicationWatermark{}, cids, true, err
	}
	defer closeChecked(objdb)
	var idxdb *sql.DB
	if idxInfo, statErr := os.Stat(filepath.Join(dir, indexDBName)); statErr == nil && idxInfo != nil {
		idxdb, err = sql.Open("sqlite", readOnlyDSN(filepath.Join(dir, indexDBName)))
		if err != nil {
			return ReplicationWatermark{}, cids, true, err
		}
		defer closeChecked(idxdb)
	}
	wm, err = computeWatermarkFromDBs(objdb, idxdb, cids)
	return wm, cids, true, err
}

// ApplyReplicaStage atomically merges staged cid/ content files and verified
// objects/index SQLite snapshots into targetDir under an exclusive mailbox lock.
func ApplyReplicaStage(targetDir, dbStageDir, cidStageDir string) (cidAdded int, err error) {
	if err := ensureReplicaTargetDirs(targetDir); err != nil {
		return 0, err
	}
	if err := verifyStagedSQLiteFiles(dbStageDir); err != nil {
		return 0, err
	}
	if cidStageDir != "" {
		cidAdded, err = mergeStagedCIDFiles(cidStageDir, filepath.Join(targetDir, "cid"))
		if err != nil {
			return 0, err
		}
	}
	lockFile, err := lockExclusiveDir(targetDir)
	if err != nil {
		return cidAdded, err
	}
	defer unlockDirFile(lockFile, &err)

	if err := installReplicaDBs(dbStageDir, targetDir); err != nil {
		return cidAdded, err
	}
	FixStoreOwnership(targetDir)
	return cidAdded, nil
}

func ensureReplicaTargetDirs(targetDir string) error {
	subdirs := []string{"", "cid", "eml"}
	for idx := range subdirs {
		if err := os.MkdirAll(filepath.Join(targetDir, subdirs[idx]), 0o700); err != nil {
			return err
		}
	}
	return nil
}

func verifyStagedSQLiteFiles(dbStageDir string) error {
	dbNames := []string{objectsDBName, indexDBName}
	for idx := range dbNames {
		name := dbNames[idx]
		path := filepath.Join(dbStageDir, name)
		st, statErr := os.Stat(path)
		if statErr != nil || st == nil {
			return fmt.Errorf("objectstore: staged %s missing: %w", name, statErr)
		}
		db, err := sql.Open("sqlite", readOnlyDSN(path))
		if err != nil {
			return fmt.Errorf("objectstore: open staged %s: %w", name, err)
		}
		problems, pErr := integrityProblems(db)
		cErr := db.Close()
		if err := errors.Join(pErr, cErr); err != nil {
			return fmt.Errorf("objectstore: verify staged %s: %w", name, err)
		}
		if len(problems) > 0 {
			return fmt.Errorf("objectstore: corrupt staged %s: %s", name, problems[0])
		}
	}
	return nil
}

func mergeStagedCIDFiles(srcCIDDir, dstCIDDir string) (added int, err error) {
	if info, statErr := os.Stat(srcCIDDir); errors.Is(statErr, fs.ErrNotExist) {
		return 0, nil
	} else if statErr != nil || info == nil {
		return 0, statErr
	}
	err = filepath.WalkDir(srcCIDDir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		rel, rErr := filepath.Rel(srcCIDDir, path)
		if rErr != nil {
			return rErr
		}
		target := filepath.Join(dstCIDDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if cErr := copyFile(path, target); cErr != nil {
			return cErr
		}
		added++
		return nil
	})
	return added, err
}

func installReplicaDBs(dbStageDir, targetDir string) error {
	dbFiles := []string{indexDBName, objectsDBName}
	suffixes := []string{"-wal", "-shm"}
	for i := range dbFiles {
		name := dbFiles[i]
		for j := range suffixes {
			if err := removeIfPresent(filepath.Join(targetDir, name+suffixes[j])); err != nil {
				return err
			}
		}
		if err := copyFile(filepath.Join(dbStageDir, name), filepath.Join(targetDir, name)); err != nil {
			return err
		}
	}
	return nil
}

func listCIDFilesInDir(storeDir string) (map[string]int64, error) {
	out := make(map[string]int64)
	cidDir := filepath.Join(storeDir, "cid")
	if cidInfo, err := os.Stat(cidDir); errors.Is(err, fs.ErrNotExist) {
		return out, nil
	} else if err != nil || cidInfo == nil {
		return out, err
	}
	err := filepath.WalkDir(cidDir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || !d.Type().IsRegular() {
			return wErr
		}
		rel, rErr := filepath.Rel(cidDir, path)
		if rErr != nil {
			return rErr
		}
		info, iErr := d.Info()
		if iErr != nil {
			return iErr
		}
		out[filepath.ToSlash(rel)] = info.Size()
		return nil
	})
	return out, err
}

func computeWatermarkFromDBs(objdb, idxdb *sql.DB, cids map[string]int64) (ReplicationWatermark, error) {
	var msgMaxCN, msgMaxReadCN, msgCount, delSum, fldMaxCN, fldCount int64
	if err := objdb.QueryRow(
		`SELECT COALESCE(MAX(change_number), 0), COALESCE(MAX(read_cn), 0), COUNT(*), COALESCE(SUM(is_deleted), 0) FROM messages`,
	).Scan(&msgMaxCN, &msgMaxReadCN, &msgCount, &delSum); err != nil {
		return ReplicationWatermark{}, err
	}
	if err := objdb.QueryRow(
		`SELECT COALESCE(MAX(change_number), 0), COUNT(*) FROM folders`,
	).Scan(&fldMaxCN, &fldCount); err != nil {
		return ReplicationWatermark{}, err
	}
	maxUID, idxCount, err := readIndexWatermark(idxdb)
	if err != nil {
		return ReplicationWatermark{}, err
	}
	maxCN := maxUint64(nonNegUint64(msgMaxCN), nonNegUint64(msgMaxReadCN), nonNegUint64(fldMaxCN))
	digest := hashWatermarkParts(maxCN, msgMaxReadCN, msgCount, delSum, fldMaxCN, fldCount, maxUID, idxCount, cids)
	return ReplicationWatermark{
		MaxCN:        maxCN,
		MessageCount: msgCount,
		FolderCount:  fldCount,
		MaxUID:       maxUID,
		CIDCount:     len(cids),
		Digest:       digest,
	}, nil
}

func readIndexWatermark(idxdb *sql.DB) (uint32, int64, error) {
	if idxdb == nil {
		return 0, 0, nil
	}
	var maxUID, cnt int64
	if err := idxdb.QueryRow(`SELECT COALESCE(MAX(uid), 0), COUNT(*) FROM messages`).Scan(&maxUID, &cnt); err != nil {
		return 0, 0, err
	}
	return nonNegUint32(maxUID), cnt, nil
}

func nonNegUint64(v int64) uint64 {
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

func nonNegUint32(v int64) uint32 {
	if v <= 0 {
		return 0
	}
	if v > int64(^uint32(0)) {
		return ^uint32(0)
	}
	// #nosec G115 -- range checked immediately above
	return uint32(v)
}

func maxUint64(vals ...uint64) uint64 {
	var best uint64
	for idx := range vals {
		if vals[idx] > best {
			best = vals[idx]
		}
	}
	return best
}

func hashWatermarkParts(
	maxCN uint64,
	readCN, msgCount, delSum, fldCN, fldCount int64,
	maxUID uint32,
	idxCount int64,
	cids map[string]int64,
) string {
	keys := make([]string, 0, len(cids))
	for k := range cids {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys)+1)
	parts = append(parts, fmt.Sprintf("cn=%d;rcn=%d;mc=%d;ds=%d;fcn=%d;fc=%d;uid=%d;ic=%d;", maxCN, readCN, msgCount, delSum, fldCN, fldCount, maxUID, idxCount))
	for idx := range keys {
		k := keys[idx]
		parts = append(parts, fmt.Sprintf("%s=%d;", k, cids[k]))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "")))
	return hex.EncodeToString(sum[:])
}
