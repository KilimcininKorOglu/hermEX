package objectstore

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"hermex/internal/atomicfile"
)

// RestoreResult summarizes mailbox identity transitions performed during a restore.
type RestoreResult struct {
	OldStoreGUID   string
	NewStoreGUID   string
	NewMappingSig  string
	FoldersUpdated int64
}

// Restore replaces the mailbox at destDir with a validated backup snapshot from
// srcDir. Callers MUST ensure no daemon keeps destDir open; Restore acquires
// the exclusive advisory lock on destDir and returns ErrMailboxBusy if held.
//
// After copying the databases and cid/ files, Restore rotates the store GUID
// and mapping signature while recording prior REPLGUIDs in replguidmap per
// [MS-OXCSTOR] section 3.2.3 and bumps IMAP UIDVALIDITY per RFC 3501 section
// 2.3.1.1 so cached MAPI/ICS and IMAP clients detect the point-in-time restore.
func Restore(srcDir, destDir string) (RestoreResult, error) {
	findings, err := CheckMailbox(srcDir)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("objectstore: validate backup source: %w", err)
	}
	if len(findings) > 0 {
		return RestoreResult{}, fmt.Errorf("objectstore: backup source failed integrity check: %s", findings[0].String())
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("objectstore: create restore target: %w", err)
	}

	var res RestoreResult
	err = withMailboxExclusive(destDir, func() error {
		if err := swapMailboxFiles(srcDir, destDir); err != nil {
			return err
		}
		rotated, err := rotateRestoredReplicaGUIDs(filepath.Join(destDir, objectsDBName))
		if err != nil {
			return err
		}
		res = rotated
		bumped, err := bumpRestoredUIDValidity(filepath.Join(destDir, indexDBName))
		if err != nil {
			return err
		}
		res.FoldersUpdated = bumped
		return verifyRestoredMailbox(destDir)
	})
	return res, err
}

func swapMailboxFiles(srcDir, destDir string) error {
	for _, name := range []string{indexDBName, objectsDBName} {
		for _, suf := range []string{"-wal", "-shm"} {
			if err := removeIfPresent(filepath.Join(destDir, name+suf)); err != nil {
				return err
			}
		}
		if err := copyFile(filepath.Join(srcDir, name), filepath.Join(destDir, name)); err != nil {
			return fmt.Errorf("objectstore: restore %s: %w", name, err)
		}
	}
	if err := os.RemoveAll(filepath.Join(destDir, "eml")); err != nil {
		return fmt.Errorf("objectstore: clear eml cache: %w", err)
	}
	return replaceCIDTree(filepath.Join(srcDir, "cid"), filepath.Join(destDir, "cid"))
}

func replaceCIDTree(srcCID, dstCID string) error {
	tmpCID := filepath.Join(filepath.Dir(dstCID), ".cid.restore")
	oldCID := filepath.Join(filepath.Dir(dstCID), ".cid.old")
	if err := os.RemoveAll(tmpCID); err != nil {
		return err
	}
	if err := os.RemoveAll(oldCID); err != nil {
		return err
	}
	if err := copyTree(srcCID, tmpCID); err != nil {
		return fmt.Errorf("objectstore: stage cid tree: %w", err)
	}
	if _, err := os.Stat(dstCID); err == nil {
		if err := atomicfile.SyncRenameDir(dstCID, oldCID); err != nil {
			return err
		}
	}
	if _, err := os.Stat(tmpCID); err == nil {
		if err := atomicfile.SyncRenameDir(tmpCID, dstCID); err != nil {
			return err
		}
	}
	return os.RemoveAll(oldCID)
}

func rotateRestoredReplicaGUIDs(objPath string) (_ RestoreResult, err error) {
	db, err := sql.Open("sqlite", "file:"+objPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("objectstore: open restored objects db: %w", err)
	}
	defer closeInto(db, &err)

	newStore, err := randomGUID()
	if err != nil {
		return RestoreResult{}, err
	}
	newSig, err := randomGUID()
	if err != nil {
		return RestoreResult{}, err
	}
	return applyReplicaRotation(db, newStore.String(), newSig.String())
}

func applyReplicaRotation(db *sql.DB, newStoreStr, newSigStr string) (_ RestoreResult, err error) {
	tx, err := db.Begin()
	if err != nil {
		return RestoreResult{}, err
	}
	defer rollbackTx(tx, &err)

	var oldGUID string
	qErr := tx.QueryRow(`SELECT config_value FROM configurations WHERE config_id=?`, cfgMailboxGUID).Scan(&oldGUID)
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return RestoreResult{}, qErr
	}
	if oldGUID != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO replguidmap (replguid) VALUES (?)`, oldGUID); err != nil {
			return RestoreResult{}, err
		}
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO replguidmap (replguid) VALUES (?)`, newStoreStr); err != nil {
		return RestoreResult{}, err
	}
	if _, err := tx.Exec(`REPLACE INTO configurations (config_id, config_value) VALUES (?, ?), (?, ?)`,
		cfgMailboxGUID, newStoreStr, cfgMappingSignature, newSigStr); err != nil {
		return RestoreResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return RestoreResult{}, err
	}
	return RestoreResult{OldStoreGUID: oldGUID, NewStoreGUID: newStoreStr, NewMappingSig: newSigStr}, nil
}

func bumpRestoredUIDValidity(idxPath string) (_ int64, err error) {
	db, err := sql.Open("sqlite", "file:"+idxPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return 0, fmt.Errorf("objectstore: open restored index db: %w", err)
	}
	defer closeInto(db, &err)

	res, err := db.Exec(`UPDATE folders SET uidvalidity = CASE WHEN uidvalidity >= 2147483647 THEN 1 ELSE uidvalidity + 1 END`)
	if err != nil {
		return 0, fmt.Errorf("objectstore: bump uidvalidity: %w", err)
	}
	return res.RowsAffected()
}

func verifyRestoredMailbox(destDir string) error {
	findings, err := CheckMailbox(destDir)
	if err != nil {
		return fmt.Errorf("objectstore: verify restored mailbox: %w", err)
	}
	if len(findings) > 0 {
		return fmt.Errorf("objectstore: restored mailbox failed verification: %s", findings[0].String())
	}
	return nil
}
