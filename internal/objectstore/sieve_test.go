package objectstore

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

func openSieveTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "sievebox"))
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	t.Cleanup(func() {
		if cerr := st.Close(); cerr != nil {
			t.Errorf("Close store: %v", cerr)
		}
	})
	return st
}

func mustSieveNoErr(t *testing.T, label string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
}

func mustActiveName(t *testing.T, st *Store, want string) {
	t.Helper()
	act, hasAct, err := st.GetActiveSieveScript()
	mustSieveNoErr(t, "GetActiveSieveScript", err)
	if !hasAct || act.Name != want {
		t.Fatalf("active script = (%+v, %v), want %q", act, hasAct, want)
	}
}

func TestSieveScriptCRUDActivateRenameDelete(t *testing.T) {
	st := openSieveTestStore(t)

	sc1, err := st.PutSieveScript("default", `require "fileinto"; fileinto "Archive";`, 5, 1024)
	mustSieveNoErr(t, "PutSieveScript default", err)
	if sc1.ID <= 0 || sc1.Name != "default" || sc1.IsActive {
		t.Fatalf("unexpected sc1: %+v", sc1)
	}
	mustSieveNoErr(t, "SetActiveSieveScript default", st.SetActiveSieveScript("default"))
	mustActiveName(t, st, "default")
	if err := st.DeleteSieveScript("default"); !errors.Is(err, ErrSieveScriptActive) {
		t.Fatalf("DeleteSieveScript(active) = %v, want ErrSieveScriptActive", err)
	}
	mustSieveNoErr(t, "RenameSieveScript", st.RenameSieveScript("default", "primary"))
	mustActiveName(t, st, "primary")
	mustSieveNoErr(t, "SetActiveSieveScript empty", st.SetActiveSieveScript(""))
	mustSieveNoErr(t, "DeleteSieveScript", st.DeleteSieveScript("primary"))
}

func TestSieveScriptQuotaAndHostileNames(t *testing.T) {
	st := openSieveTestStore(t)

	for _, bad := range []string{"", "   ", "bad/name", "bad\x00name"} {
		if _, err := st.PutSieveScript(bad, "keep;", 10, 1024); err == nil {
			t.Errorf("PutSieveScript accepted bad name %q", bad)
		}
	}
	if _, err := st.PutSieveScript("big", "keep; # toolong", 10, 5); !errors.Is(err, ErrSieveQuota) {
		t.Fatalf("PutSieveScript oversized = %v, want ErrSieveQuota", err)
	}
	_, err := st.PutSieveScript("s1", "keep;", 1, 1024)
	mustSieveNoErr(t, "PutSieveScript s1", err)
	if _, err := st.PutSieveScript("s2", "keep;", 1, 1024); !errors.Is(err, ErrSieveQuota) {
		t.Fatalf("PutSieveScript over script count = %v, want ErrSieveQuota", err)
	}
	_, err = st.PutSieveScript("s1", "discard;", 1, 1024)
	mustSieveNoErr(t, "PutSieveScript overwrite s1", err)
	cnt, bytes, err := st.SieveQuotaUsage()
	mustSieveNoErr(t, "SieveQuotaUsage", err)
	if cnt != 1 || bytes != int64(len("discard;")) {
		t.Fatalf("SieveQuotaUsage = (%d, %d)", cnt, bytes)
	}
}

func TestSieveChangesTracking(t *testing.T) {
	st := openSieveTestStore(t)
	s0, err := st.SieveState()
	mustSieveNoErr(t, "SieveState initial", err)
	sc, err := st.PutSieveScript("c1", "keep;", 10, 1024)
	mustSieveNoErr(t, "PutSieveScript c1", err)
	_, err = st.PutSieveScript("c1", "discard;", 10, 1024)
	mustSieveNoErr(t, "PutSieveScript update", err)

	s1, cr, upd, dst, more, err := st.SieveChangesSince(s0, 10)
	mustSieveNoErr(t, "SieveChangesSince s0", err)
	if more || s1 <= s0 || !slices.Equal(cr, []int64{sc.ID}) || len(upd) != 0 || len(dst) != 0 {
		t.Fatalf("unexpected changes after create+update: s1=%d more=%v cr=%v upd=%v dst=%v", s1, more, cr, upd, dst)
	}

	mustSieveNoErr(t, "DeleteSieveScript c1", st.DeleteSieveScript("c1"))
	s2, cr2, upd2, dst2, _, err := st.SieveChangesSince(s1, 10)
	mustSieveNoErr(t, "SieveChangesSince s1", err)
	if s2 <= s1 || len(cr2) != 0 || len(upd2) != 0 || !slices.Equal(dst2, []int64{sc.ID}) {
		t.Fatalf("unexpected changes after delete: s2=%d cr=%v upd=%v dst=%v", s2, cr2, upd2, dst2)
	}
}
