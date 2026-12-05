// Package migrate applies ordered, forward-only schema migrations to a database
// and records both the reached version and the minimum binary version compatible
// with that schema (Expand-and-Contract).
//
// Each change runs once. During an Expand migration, existing older binaries
// whose target version is at least min_compatible continue running safely during
// a rolling update and failback. Once a Contract migration raises
// min_compatible past an older binary's version, that older binary refuses to
// open the database with ErrDowngrade.
package migrate

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// State describes a database's schema version and the lowest binary target
// version that can still operate safely against it.
type State struct {
	Version       int
	MinCompatible int
}

// EffectiveMinCompatible returns MinCompatible when positive, falling back
// fail-closed to Version for legacy schemas that have not recorded a lower bound.
func (s State) EffectiveMinCompatible() int {
	if s.MinCompatible > 0 {
		return s.MinCompatible
	}
	return s.Version
}

// CompatibleWith reports whether a binary compiled for binaryTarget may safely
// operate on a database at state s without downgrading or altering its schema.
func (s State) CompatibleWith(binaryTarget int) bool {
	if s.Version <= binaryTarget {
		return true
	}
	return s.EffectiveMinCompatible() <= binaryTarget
}

// Migration is one schema version: the SQL statements that advance the database
// to Version, applied in slice order. MinCompatible is 0 for an Expand step
// (preserving the previous compatibility floor) or a positive version for a
// Contract step.
type Migration struct {
	Version       int
	MinCompatible int
	Steps         []string
}

// Driver adapts the runner to a specific database and version store.
type Driver interface {
	State(ctx context.Context) (State, error)
	Lock(ctx context.Context) (State, error)
	Apply(ctx context.Context, m Migration, minCompatible int) error
	Unlock(ctx context.Context, ok bool) error
}

// ErrDowngrade reports a database recorded beyond a binary's compatibility floor;
// opening it could corrupt data written under a newer contract.
var ErrDowngrade = errors.New("migrate: database schema is newer than this binary")

// NextMinCompatible computes the schema's new min_compatible floor after
// applying m onto cur.
func NextMinCompatible(cur State, m Migration) int {
	base := cur.EffectiveMinCompatible()
	if cur.Version == 0 {
		base = m.Version
	}
	if m.MinCompatible > base {
		base = m.MinCompatible
	}
	return base
}

// Summary computes the target (Version, MinCompatible) state represented by
// baseline plus migs.
func Summary(baseline int, migs []Migration) State {
	st := State{Version: baseline, MinCompatible: baseline}
	for idx := range migs {
		m := migs[idx]
		if m.Version > st.Version {
			st = State{
				Version:       m.Version,
				MinCompatible: NextMinCompatible(st, m),
			}
		}
	}
	return st
}

// Run brings the database to the highest of baseline and the migration set,
// applying every pending migration once in ascending order, or allowing a
// compatible Expand schema cleanly without modifying it.
func Run(ctx context.Context, d Driver, baseline int, migs []Migration) error {
	if err := validate(migs); err != nil {
		return err
	}
	target := Summary(baseline, migs).Version

	cur, err := d.State(ctx)
	if err != nil {
		return err
	}
	if err := checkVersionGate(cur, target); err != nil || cur.Version >= target {
		return err
	}

	cur, err = d.Lock(ctx)
	if err != nil {
		return err
	}
	err = apply(ctx, d, migs, cur, target)
	if uerr := d.Unlock(ctx, err == nil); uerr != nil && err == nil {
		err = uerr
	}
	return err
}

func checkVersionGate(cur State, target int) error {
	if cur.Version > target && !cur.CompatibleWith(target) {
		return fmt.Errorf("%w: at version %d (min_compatible %d), this binary supports %d",
			ErrDowngrade, cur.Version, cur.EffectiveMinCompatible(), target)
	}
	return nil
}

func apply(ctx context.Context, d Driver, migs []Migration, cur State, target int) error {
	if err := checkVersionGate(cur, target); err != nil || cur.Version >= target {
		return err
	}
	for idx := range migs {
		m := migs[idx]
		if m.Version <= cur.Version {
			continue
		}
		nextMin := NextMinCompatible(cur, m)
		if err := d.Apply(ctx, m, nextMin); err != nil {
			return fmt.Errorf("migrate: apply v%d: %w", m.Version, err)
		}
		cur = State{Version: m.Version, MinCompatible: nextMin}
	}
	return nil
}

var breakingDDLPatterns = []string{
	"DROP TABLE",
	"DROP COLUMN",
	"DROP PRIMARY KEY",
	"RENAME TABLE",
	"RENAME COLUMN",
	"CHANGE COLUMN",
}

// HasBreakingDDL reports whether any statement contains destructive or renaming
// DDL that requires a Contract directive for safe rolling updates.
func HasBreakingDDL(steps []string) bool {
	for idx := range steps {
		norm := strings.Join(strings.Fields(strings.ToUpper(steps[idx])), " ")
		for pIdx := range breakingDDLPatterns {
			if strings.Contains(norm, breakingDDLPatterns[pIdx]) {
				return true
			}
		}
	}
	return false
}

// validate rejects malformed migration sets so the apply order and compatibility
// floor remain monotonic and unambiguous.
func validate(migs []Migration) error {
	prev := 0
	for idx := range migs {
		m := migs[idx]
		if m.Version <= 0 {
			return fmt.Errorf("migrate: invalid version %d (must be positive)", m.Version)
		}
		if m.Version <= prev {
			return fmt.Errorf("migrate: version %d out of order (must be strictly ascending)", m.Version)
		}
		if m.MinCompatible < 0 || m.MinCompatible > m.Version {
			return fmt.Errorf("migrate: invalid min_compatible %d for v%d", m.MinCompatible, m.Version)
		}
		prev = m.Version
	}
	return nil
}
