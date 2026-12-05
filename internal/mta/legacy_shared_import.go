package mta

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

type legacyQuarantineMigrator interface {
	GetQuarantine(id int64) (directory.QuarantineRecord, bool, error)
	SaveQuarantinePayload(id int64, body []byte, createdAt int64) error
	GetQuarantinePayload(id int64) ([]byte, bool, error)
}

type legacyModerationMigrator interface {
	GetModeration(id int64) (directory.ModerationRecord, bool, error)
	SaveModerationPayload(id int64, body []byte, createdAt int64) error
	GetModerationPayload(id int64) ([]byte, bool, error)
}

type legacyAntispamMigrator interface {
	SeedAntispamArtifactIfEmpty(kind string, body []byte, updatedAt int64) (bool, error)
}

// MigrateLegacySharedFiles imports legacy quarantine/*.eml, moderation/*.eml,
// antispam-model.json, and antispam-rules.cf files from dataDir into MariaDB
// once and archives the migrated disk files with a .migrated suffix.
func MigrateLegacySharedFiles(dir *directory.SQLDirectory, dataDir string, logger *logging.Logger) error {
	if dir == nil || strings.TrimSpace(dataDir) == "" {
		return nil
	}
	if err := migrateLegacyQuarantineDir(dir, filepath.Join(dataDir, "quarantine"), logger); err != nil {
		return err
	}
	if err := migrateLegacyModerationDir(dir, filepath.Join(dataDir, "moderation"), logger); err != nil {
		return err
	}
	return migrateLegacyAntispamDir(dir, dataDir, logger)
}

func migrateLegacyQuarantineDir(store legacyQuarantineMigrator, dirPath string, logger *logging.Logger) error {
	entries, err := os.ReadDir(dirPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mta: scan legacy quarantine %s: %w", dirPath, err)
	}
	moved := 0
	for idx := range entries {
		ok, mErr := importOneQuarantineEml(store, dirPath, entries[idx])
		if mErr != nil {
			return mErr
		}
		if ok {
			moved++
		}
	}
	logLegacySharedCount(logger, "legacy.quarantine.migrated", moved)
	return nil
}

func importOneQuarantineEml(store legacyQuarantineMigrator, dirPath string, entry fs.DirEntry) (bool, error) {
	id, fullPath, ok := parseLegacyEmlEntry(dirPath, entry)
	if !ok {
		return false, nil
	}
	rec, found, err := store.GetQuarantine(id)
	if err != nil {
		return false, err
	}
	if found {
		if err := copyQuarantineBytesIfAbsent(store, id, fullPath, rec.CreatedAt); err != nil {
			return false, err
		}
	}
	if err := atomicfile.SyncRename(fullPath, fullPath+".migrated"); err != nil {
		return false, err
	}
	return true, nil
}

func copyQuarantineBytesIfAbsent(store legacyQuarantineMigrator, id int64, fullPath string, createdAt int64) error {
	existing, has, err := store.GetQuarantinePayload(id)
	if err != nil {
		return err
	}
	if has && len(existing) > 0 {
		return nil
	}
	raw, err := os.ReadFile(fullPath) // #nosec G304 -- fullPath came from os.ReadDir of operator DataDir/quarantine
	if err != nil {
		return err
	}
	return store.SaveQuarantinePayload(id, raw, createdAt)
}

func migrateLegacyModerationDir(store legacyModerationMigrator, dirPath string, logger *logging.Logger) error {
	entries, err := os.ReadDir(dirPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("mta: scan legacy moderation %s: %w", dirPath, err)
	}
	moved := 0
	for idx := range entries {
		ok, mErr := importOneModerationEml(store, dirPath, entries[idx])
		if mErr != nil {
			return mErr
		}
		if ok {
			moved++
		}
	}
	logLegacySharedCount(logger, "legacy.moderation.migrated", moved)
	return nil
}

func importOneModerationEml(store legacyModerationMigrator, dirPath string, entry fs.DirEntry) (bool, error) {
	id, fullPath, ok := parseLegacyEmlEntry(dirPath, entry)
	if !ok {
		return false, nil
	}
	rec, found, err := store.GetModeration(id)
	if err != nil {
		return false, err
	}
	if found && rec.Status == directory.ModStatusPending {
		if err := copyModerationBytesIfAbsent(store, id, fullPath, rec.CreatedAt); err != nil {
			return false, err
		}
	}
	if err := atomicfile.SyncRename(fullPath, fullPath+".migrated"); err != nil {
		return false, err
	}
	return true, nil
}

func copyModerationBytesIfAbsent(store legacyModerationMigrator, id int64, fullPath string, createdAt int64) error {
	existing, has, err := store.GetModerationPayload(id)
	if err != nil {
		return err
	}
	if has && len(existing) > 0 {
		return nil
	}
	raw, err := os.ReadFile(fullPath) // #nosec G304 -- fullPath came from os.ReadDir of operator DataDir/moderation
	if err != nil {
		return err
	}
	return store.SaveModerationPayload(id, raw, createdAt)
}

func parseLegacyEmlEntry(dirPath string, entry fs.DirEntry) (int64, string, bool) {
	if entry.IsDir() {
		return 0, "", false
	}
	name := entry.Name()
	stem, ok := strings.CutSuffix(name, ".eml")
	if !ok {
		return 0, "", false
	}
	id, err := strconv.ParseInt(stem, 10, 64)
	if err != nil || id <= 0 {
		return 0, "", false
	}
	return id, filepath.Join(dirPath, name), true
}

func migrateLegacyAntispamDir(store legacyAntispamMigrator, dataDir string, logger *logging.Logger) error {
	modelPath := filepath.Join(dataDir, antispam.ModelFileName)
	if err := importLegacyModelFile(store, modelPath, logger); err != nil {
		return err
	}
	rulesPath := filepath.Join(dataDir, antispam.RulesFileName)
	return importLegacyRulesFile(store, rulesPath, logger)
}

func importLegacyModelFile(store legacyAntispamMigrator, path string, logger *logging.Logger) error {
	raw, err := readRegularLegacyFile(path)
	if err != nil || len(raw) == 0 {
		return err
	}
	if _, loadErr := antispam.LoadModelFile(path); loadErr != nil {
		return fmt.Errorf("mta: parse legacy bayes model %s: %w", path, loadErr)
	}
	seeded, err := store.SeedAntispamArtifactIfEmpty(directory.AntispamArtifactBayesModel, raw, time.Now().Unix())
	if err != nil {
		return err
	}
	if err := atomicfile.SyncRename(path, path+".migrated"); err != nil {
		return err
	}
	logLegacyAntispamSeeded(logger, "bayes_model", seeded)
	return nil
}

func importLegacyRulesFile(store legacyAntispamMigrator, path string, logger *logging.Logger) error {
	raw, err := readRegularLegacyFile(path)
	if err != nil || len(raw) == 0 {
		return err
	}
	if _, loadErr := antispam.LoadRulesFile(path); loadErr != nil {
		return fmt.Errorf("mta: parse legacy SA rules %s: %w", path, loadErr)
	}
	seeded, err := store.SeedAntispamArtifactIfEmpty(directory.AntispamArtifactSARules, raw, time.Now().Unix())
	if err != nil {
		return err
	}
	if err := atomicfile.SyncRename(path, path+".migrated"); err != nil {
		return err
	}
	logLegacyAntispamSeeded(logger, "sa_rules", seeded)
	return nil
}

func readRegularLegacyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || (info != nil && info.IsDir()) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path) // #nosec G304 -- path is built from operator DataDir constants
}

func logLegacySharedCount(logger *logging.Logger, event string, count int) {
	if logger == nil || count == 0 {
		return
	}
	logger.Info(logging.MTA, event, logging.Fields{"count": count})
}

func logLegacyAntispamSeeded(logger *logging.Logger, kind string, seeded bool) {
	if logger == nil {
		return
	}
	logger.Info(logging.MTA, "legacy.antispam.migrated", logging.Fields{"kind": kind, "seeded": seeded})
}
