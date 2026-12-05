package antispam

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReloadOnceHotSwapsSettings proves an edited settings version is applied to
// the live Scorer on the tick: raising the threshold flips a message from spam to
// ham, without a restart.
func TestReloadOnceHotSwapsSettings(t *testing.T) {
	s := &Scorer{checkSPF: func(net.IP, string, string) AuthResult { return AuthFail }}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 1})
	r := NewReloader(s, t.TempDir(), nil)

	cfg := &Config{Weights: DefaultWeights, Threshold: 1}
	ver := int64(100)
	r.WatchSettings(func() (*Config, int64, bool) { return cfg, ver, true })

	if names := r.reloadOnce(); len(names) != 0 {
		t.Fatalf("reloadOnce with no settings change = %v, want none", names)
	}
	in := Input{Raw: []byte("x"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "a@x"}
	if v := s.Score(in); !v.Spam {
		t.Fatal("threshold 1 + SPF fail should be spam before the edit")
	}

	// An admin edit raises the threshold and bumps the version.
	cfg = &Config{Weights: DefaultWeights, Threshold: 100}
	ver = 200
	if names := r.reloadOnce(); len(names) != 1 || names[0] != "settings" {
		t.Fatalf("reloadOnce after edit = %v, want [settings]", names)
	}
	if v := s.Score(in); v.Spam {
		t.Error("after the settings reload the same message should be ham")
	}
}

// TestReloadOnceHotSwapsAccess proves an edited allow/block list is applied to the
// live Scorer when its content hash changes, and not re-applied while unchanged.
func TestReloadOnceHotSwapsAccess(t *testing.T) {
	s := &Scorer{}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 100})
	r := NewReloader(s, t.TempDir(), nil)

	list := NewAccessList(map[string]string{"a@x.example": AccessBlock})
	hash := uint64(1)
	r.WatchAccess(func() (*AccessList, uint64, bool) { return list, hash, true })

	if names := r.reloadOnce(); len(names) != 0 {
		t.Fatalf("reloadOnce with no access change = %v, want none", names)
	}

	// An admin adds a rule: a new list with a different content hash.
	list = NewAccessList(map[string]string{"a@x.example": AccessBlock, "b@y.example": AccessBlock})
	hash = 2
	if names := r.reloadOnce(); len(names) != 1 || names[0] != "access rules" {
		t.Fatalf("reloadOnce after edit = %v, want [access rules]", names)
	}
	if v := s.Score(Input{Raw: []byte("x"), MailFrom: "b@y.example"}); !v.Spam {
		t.Error("the hot-swapped access list should block the newly added sender")
	}
}

// setMod stamps a file's modification time so the reloader's mtime comparison is
// deterministic (filesystem timestamps are otherwise coarse).
func setMod(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

// TestReloadOnceHotSwapsRuleset proves a refreshed data_dir ruleset is swapped
// into the live Scorer without a restart: after reload the new rule scores and the
// old one no longer does.
func TestReloadOnceHotSwapsRuleset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, RulesFileName)
	old := time.Now().Add(-time.Hour)

	if err := os.WriteFile(path, []byte("body OLD /oldspam/\nscore OLD 9.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setMod(t, path, old)

	s := &Scorer{}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	rs, err := LoadRulesFile(path)
	if err != nil {
		t.Fatalf("load the starting ruleset: %v", err)
	}
	s.SetRules(rs)
	r := NewReloader(s, dir, nil)

	if names := r.reloadOnce(); len(names) != 0 {
		t.Fatalf("reloadOnce with no change = %v, want none", names)
	}

	// Operator refreshes the ruleset (newer mtime).
	if err := os.WriteFile(path, []byte("body NEW /freshspam/\nscore NEW 9.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setMod(t, path, time.Now())

	if names := r.reloadOnce(); len(names) != 1 || names[0] != "ruleset" {
		t.Fatalf("reloadOnce after refresh = %v, want [ruleset]", names)
	}
	if v := s.Score(Input{Raw: []byte("Subject: x\r\n\r\nthis is freshspam now")}); v.SAScore != 9.0 {
		t.Errorf("new rule not live: SAScore = %v, want 9.0", v.SAScore)
	}
	if v := s.Score(Input{Raw: []byte("Subject: x\r\n\r\nthis is oldspam now")}); v.SAScore != 0 {
		t.Errorf("old rule still live after swap: SAScore = %v, want 0", v.SAScore)
	}
}

// TestScoreSafeUnderConcurrentReload exercises Score concurrently with the
// SetConfig/SetRules/SetModel hot-swaps the reloader performs. It is the teeth
// behind the "hot-swap without a restart" claim: run under -race, a plain pointer
// field would report a data race here; the atomic pointers must not.
func TestScoreSafeUnderConcurrentReload(t *testing.T) {
	s := &Scorer{extractText: func(b []byte) string { return string(b) }}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	s.SetRules(ParseSARules("body X /spammy/\nscore X 1.0\n"))
	raw := []byte("Subject: x\r\n\r\nsome spammy text here")

	done := make(chan struct{})
	go func() {
		for i := range 500 {
			s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold + i%3})
			s.SetRules(ParseSARules("body Y /other/\nscore Y 2.0\n"))
			s.SetModel(NewBayesModel())
			s.SetAccess(NewAccessList(map[string]string{"x@evil.example": AccessBlock}))
		}
		close(done)
	}()
	for range 500 {
		v := s.Score(Input{Raw: raw})
		if v.Score < 0 || v.SPF != AuthNone {
			t.Errorf("unexpected verdict during concurrent reload: %+v", v)
		}
	}
	<-done
	final := s.Score(Input{Raw: []byte("Subject: x\r\n\r\nother"), MailFrom: "x@evil.example"})
	wantEq(t, final.SAScore, 2.0, "final swapped SA rule score")
	wantEq(t, final.Spam, true, "final swapped access block")
}

// TestReloadKeepsTheLiveModelOverACorruptFile proves a model file that no longer
// loads (a hand edit or a write cut short) leaves the live model in place. Swapped
// in, or swapped for nothing, it would silently turn the Bayes signal off.
func TestReloadKeepsTheLiveModelOverACorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ModelFileName)
	trained := NewBayesModel()
	for range 20 {
		trained.Train("zzzspam", true)
		trained.Train("ham words here", false)
	}
	mustNoErr(t, trained.SaveFile(path), "write the live model")
	setMod(t, path, time.Now().Add(-time.Hour))

	s := &Scorer{extractText: func(b []byte) string { return string(b) }}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	s.SetModel(trained)
	var logged []string
	r := NewReloader(s, dir, func(format string, _ ...any) { logged = append(logged, format) })

	mustNoErr(t, os.WriteFile(path, []byte(`{"spam_msgs":-1}`), 0o644), "corrupt the model file")
	setMod(t, path, time.Now())
	if names := r.reloadOnce(); len(names) != 0 {
		t.Errorf("reloadOnce over a corrupt model = %v, want none", names)
	}
	if v := s.Score(Input{Raw: []byte("zzzspam zzzspam")}); v.BayesProb < DefaultBayesProb {
		t.Errorf("the live model was replaced: BayesProb = %v, want >= %v", v.BayesProb, DefaultBayesProb)
	}
	if len(logged) != 1 {
		t.Errorf("the failed reload was logged %d times, want once", len(logged))
	}
}

// TestReloadOnceHotSwapsModel proves a retrained model written to data_dir is
// swapped into the live Scorer without a restart.
func TestReloadOnceHotSwapsModel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ModelFileName)
	raw := []byte("zzzspam zzzspam zzzspam")

	// Initial model: untrained on the phrase -> no confident spam signal.
	empty := NewBayesModel()
	if err := empty.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	setMod(t, path, time.Now().Add(-time.Hour))

	s := &Scorer{extractText: func(b []byte) string { return string(b) }}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	m0, err := LoadModelFile(path)
	mustNoErr(t, err, "load initial model")
	s.SetModel(m0)
	r := NewReloader(s, dir, nil)

	if v := s.Score(Input{Raw: raw}); v.BayesProb >= DefaultBayesProb {
		t.Fatalf("untrained model already confident: BayesProb = %v", v.BayesProb)
	}

	// A retrain writes a model confident the phrase is spam.
	trained := NewBayesModel()
	for range 20 {
		trained.Train("zzzspam", true)
		trained.Train("ham words here", false)
	}
	if err := trained.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	setMod(t, path, time.Now())

	if names := r.reloadOnce(); len(names) != 1 || names[0] != "model" {
		t.Fatalf("reloadOnce after retrain = %v, want [model]", names)
	}
	if v := s.Score(Input{Raw: raw}); v.BayesProb < DefaultBayesProb {
		t.Errorf("retrained model not live: BayesProb = %v, want >= %v", v.BayesProb, DefaultBayesProb)
	}
}

// TestReloadRefusesStaleAndUnreadableInputs proves failed or stale reloads leave
// the live settings, access list, and ruleset unchanged.
func TestReloadRefusesStaleAndUnreadableInputs(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, RulesFileName)
	mustNoErr(t, os.Mkdir(rulesDir, 0o700), "create unreadable rules directory")
	setMod(t, rulesDir, time.Now().Add(-time.Hour))

	s := &Scorer{checkSPF: func(net.IP, string, string) AuthResult { return AuthFail }}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: 1})
	s.SetAccess(NewAccessList(map[string]string{"blocked@evil.example": AccessBlock}))
	s.SetRules(ParseSARules("body KEEP /keepme/\nscore KEEP 9.0\n"))

	var logged []string
	r := NewReloader(s, dir, func(format string, _ ...any) { logged = append(logged, format) })
	ver, okSettings := int64(10), true
	r.WatchSettings(func() (*Config, int64, bool) {
		return &Config{Weights: DefaultWeights, Threshold: 100}, ver, okSettings
	})
	okAccess := true
	r.WatchAccess(func() (*AccessList, uint64, bool) {
		return NewAccessList(nil), 1, okAccess
	})

	// Regressed settings version, failed access fetch, and unreadable rules path.
	ver, okAccess = 5, false
	setMod(t, rulesDir, time.Now())
	wantEq(t, len(r.reloadOnce()), 0, "reloaded items on stale/unreadable inputs")
	wantEq(t, len(logged), 1, "unreadable rules reload logged once")

	v := s.Score(Input{Raw: []byte("Subject: x\r\n\r\nkeepme"), ClientIP: net.IPv4(1, 2, 3, 4), MailFrom: "blocked@evil.example"})
	wantEq(t, v.Spam, true, "live settings and access block retained")
	wantEq(t, v.SAScore, 9.0, "live ruleset retained")
}

func TestReloaderSharedWatchers(t *testing.T) {
	s := New(DefaultWeights, 1)
	s.SetRules(ParseSARules("body INIT /initonly/\nscore INIT 5.0\n"))
	mInit := NewBayesModel()
	s.SetModel(mInit)

	r := NewReloader(s, t.TempDir(), nil)
	rHash := "h1"
	mHash := "m1"
	changed := false
	r.WatchRules(func(last string) (*SARuleSet, string, bool) {
		if !changed || last == "h2" {
			return nil, "", false
		}
		return ParseSARules("body UPDATED /sharedtrigger/\nscore UPDATED 8.0\n"), "h2", true
	}, rHash)
	r.WatchModel(func(last string) (*BayesModel, string, bool) {
		if !changed || last == "m2" {
			return nil, "", false
		}
		m2 := NewBayesModel()
		m2.Train("viagra jackpot", true)
		return m2, "m2", true
	}, mHash)

	wantEq(t, len(r.reloadOnce()), 0, "no reload when digest unchanged")
	changed = true
	reloaded := r.reloadOnce()
	wantEq(t, len(reloaded), 2, "reloaded shared ruleset and model once")
	wantEq(t, len(r.reloadOnce()), 0, "second tick skips matching digest")

	v := s.Score(Input{Raw: []byte("Subject: hi\r\n\r\nsharedtrigger\r\n"), ClientIP: net.IPv4(192, 0, 2, 1)})
	wantEq(t, v.SAScore, 8.0, "shared ruleset applied to Scorer")
}
