package migrate

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
)

// LoadFS reads the numbered .sql migration files in dir of fsys (typically an
// embed.FS) into an ordered migration set. Each file is named NNNN_description.sql
// where the leading digits are the schema version; its statements are separated by
// semicolons. Comment directives (`-- migrate:contract` or
// `-- migrate:min_compatible=N`) control the rolling-update compatibility floor.
func LoadFS(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("migrate: read %s: %w", dir, err)
	}
	var migs []Migration
	for idx := range entries {
		e := entries[idx]
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		m, err := loadMigrationFile(fsys, dir, e.Name())
		if err != nil {
			return nil, err
		}
		migs = append(migs, m)
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].Version < migs[j].Version })
	return migs, nil
}

func loadMigrationFile(fsys fs.FS, dir, name string) (Migration, error) {
	ver, err := parseVersion(name)
	if err != nil {
		return Migration{}, fmt.Errorf("migrate: %s: %w", name, err)
	}
	content, err := fs.ReadFile(fsys, path.Join(dir, name))
	if err != nil {
		return Migration{}, fmt.Errorf("migrate: read %s: %w", name, err)
	}
	raw := string(content)
	minCompat, err := parseDirectives(raw, ver)
	if err != nil {
		return Migration{}, fmt.Errorf("migrate: %s: %w", name, err)
	}
	steps := splitStatements(raw)
	if len(steps) == 0 {
		return Migration{}, fmt.Errorf("migrate: %s: no statements", name)
	}
	return Migration{Version: ver, MinCompatible: minCompat, Steps: steps}, nil
}

// MustLoadFS is LoadFS for embedded migration sets known at build time: it
// panics on error, since a malformed or missing embedded file is a programmer
// error that should fail at package initialization rather than at runtime.
func MustLoadFS(fsys fs.FS, dir string) []Migration {
	migs, err := LoadFS(fsys, dir)
	if err != nil {
		panic(err)
	}
	return migs
}

func parseDirectives(content string, ver int) (int, error) {
	minCompat := 0
	for line := range strings.SplitSeq(content, "\n") {
		val, found, err := parseDirectiveLine(line, ver)
		if err != nil {
			return 0, err
		}
		if !found {
			continue
		}
		if minCompat > 0 && minCompat != val {
			return 0, fmt.Errorf("conflicting migrate directives (%d vs %d)", minCompat, val)
		}
		minCompat = val
	}
	return minCompat, nil
}

func parseDirectiveLine(line string, ver int) (int, bool, error) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "--") {
		return 0, false, nil
	}
	comment := strings.TrimSpace(strings.TrimPrefix(trimmed, "--"))
	if !strings.HasPrefix(comment, "migrate:") {
		return 0, false, nil
	}
	if comment == "migrate:contract" {
		return ver, true, nil
	}
	if rawVal, ok := strings.CutPrefix(comment, "migrate:min_compatible="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(rawVal))
		if err != nil || n < 1 || n > ver {
			return 0, false, fmt.Errorf("invalid migrate:min_compatible=%q for v%d", rawVal, ver)
		}
		return n, true, nil
	}
	return 0, false, fmt.Errorf("unknown directive %q", comment)
}

// parseVersion reads the leading run of digits in a migration filename as its
// version, so 0025_baseline.sql is version 25.
func parseVersion(name string) (int, error) {
	base := strings.TrimSuffix(name, ".sql")
	i := 0
	for i < len(base) && base[i] >= '0' && base[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("filename must start with a version number")
	}
	return strconv.Atoi(base[:i])
}

// splitStatements breaks a .sql file into individual statements on semicolons.
// Whole-line -- comments and blank lines are stripped first, so a semicolon
// inside a comment never splits a statement; comments must therefore occupy their
// own lines (the documented schema files do).
func splitStatements(content string) []string {
	var lines []string
	for line := range strings.SplitSeq(content, "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "--") {
			continue
		}
		lines = append(lines, line)
	}
	var out []string
	for chunk := range strings.SplitSeq(strings.Join(lines, "\n"), ";") {
		if stmt := strings.TrimSpace(chunk); stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}
