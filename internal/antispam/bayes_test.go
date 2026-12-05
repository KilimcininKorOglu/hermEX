package antispam

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSaveFileAtomicRoundTrip proves SaveFile persists and reloads the model and
// leaves no temporary file behind.
func TestSaveFileAtomicRoundTrip(t *testing.T) {
	m := NewBayesModel()
	m.Train("cheap pills buy", true)
	m.Train("project meeting review", false)

	dir := t.TempDir()
	path := filepath.Join(dir, "model.json")
	if err := m.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadModelFile(path)
	if err != nil || got == nil {
		t.Fatalf("reload = (%v, %v), want a model", got, err)
	}
	if got.SpamMsgs != 1 || got.HamMsgs != 1 {
		t.Errorf("counts after round trip = spam %d ham %d, want 1/1", got.SpamMsgs, got.HamMsgs)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("dir has %d entries, want only the model file (temp left behind?)", len(entries))
	}
}

// TestTrainFromDir proves the corpus trainer reads every file, labels it, and
// reduces it via MessageText so the trained vocabulary matches live scoring.
func TestTrainFromDir(t *testing.T) {
	dir := t.TempDir()
	spam := filepath.Join(dir, "spam")
	ham := filepath.Join(dir, "ham")
	mustNoErr(t, os.Mkdir(spam, 0o755), "create the spam corpus directory")
	mustNoErr(t, os.Mkdir(ham, 0o755), "create the ham corpus directory")
	mustNoErr(t, os.WriteFile(filepath.Join(spam, "1.eml"),
		[]byte("Subject: cheap pills\r\n\r\nbuy now discount viagra"), 0o644), "write the spam sample")
	mustNoErr(t, os.WriteFile(filepath.Join(ham, "1.eml"),
		[]byte("Subject: meeting\r\n\r\nproject schedule review"), 0o644), "write the ham sample")

	m := NewBayesModel()
	n, err := TrainFromDir(m, spam, true)
	mustNoErr(t, err, "train on the spam corpus")
	wantEq(t, n, 1, "spam messages trained")
	n, err = TrainFromDir(m, ham, false)
	mustNoErr(t, err, "train on the ham corpus")
	wantEq(t, n, 1, "ham messages trained")

	wantEq(t, m.SpamMsgs, 1, "the model's spam message count")
	wantEq(t, m.HamMsgs, 1, "the model's ham message count")
	// MessageText pulled the subject and body, so spam vocabulary is present.
	wantEq(t, m.SpamTokens["cheap"], 1, "the subject word in the spam vocabulary")
	wantEq(t, m.SpamTokens["viagra"], 1, "the body word in the spam vocabulary")
}

// TestScoreBayesConfidentSpam proves a trained model wired into the Scorer adds
// the Bayes weight and records the probability when content is confidently spam.
func TestScoreBayesConfidentSpam(t *testing.T) {
	m := NewBayesModel()
	for range 8 {
		m.Train("cheap pills viagra discount pharmacy buy now offer cialis", true)
		m.Train("project meeting schedule notes review report attached agenda", false)
	}
	s := &Scorer{
		extractText: func(raw []byte) string { return string(raw) },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	s.SetModel(m)
	v := s.Score(Input{Raw: []byte("cheap pills discount buy now viagra cialis offer")})
	if v.BayesProb < DefaultBayesProb {
		t.Fatalf("BayesProb = %.3f, want >= %.2f", v.BayesProb, DefaultBayesProb)
	}
	if v.Score != DefaultWeights.BayesSpam {
		t.Errorf("score = %d, want %d (Bayes only)", v.Score, DefaultWeights.BayesSpam)
	}
}

// TestScoreBayesDormantWithoutModel proves content scoring contributes nothing
// when no model is set, even with text extraction wired.
func TestScoreBayesDormantWithoutModel(t *testing.T) {
	s := &Scorer{
		extractText: func([]byte) string { return "cheap pills buy now" },
	}
	s.SetConfig(&Config{Weights: DefaultWeights, Threshold: DefaultThreshold})
	v := s.Score(Input{Raw: []byte("cheap pills buy now")})
	if v.BayesProb != 0 || v.Score != 0 {
		t.Errorf("verdict = %+v, want no Bayes contribution", v)
	}
}

// TestLoadModelFileMissing proves a missing model file is dormant, not an error.
func TestLoadModelFileMissing(t *testing.T) {
	m, err := LoadModelFile(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil || m != nil {
		t.Errorf("missing model = (%v, %v), want (nil, nil)", m, err)
	}
}

// TestBayesClassifies proves the model learns: after training on distinct spam
// and ham vocabularies, held-out spam-like text scores spam and ham-like text
// scores ham. This fails if the prior, smoothing, or log-space math is wrong,
// not merely if Train/Score execute.
func TestBayesClassifies(t *testing.T) {
	m := NewBayesModel()
	for range 5 {
		m.Train("cheap viagra pills buy now discount pharmacy offer", true)
		m.Train("meeting notes project schedule please review attached report", false)
	}
	if p := m.Score("buy cheap discount pills now"); p <= 0.5 {
		t.Errorf("spam-like text scored %.3f, want > 0.5", p)
	}
	if p := m.Score("project meeting schedule review report"); p >= 0.5 {
		t.Errorf("ham-like text scored %.3f, want < 0.5", p)
	}
}

// TestLoadBayesModelRefusesANegativeCount loads models a hand edit or a corrupted
// write could leave behind. A negative count makes Score NaN, which no cutoff
// catches, so the load must fail loudly instead of running with the signal off.
func TestLoadBayesModelRefusesANegativeCount(t *testing.T) {
	for _, raw := range []string{
		`{"spam_msgs":-1,"ham_msgs":5}`,
		`{"spam_msgs":5,"ham_msgs":-1}`,
		`{"spam_msgs":5,"ham_msgs":5,"ham_tokens":{"meeting":-3}}`,
		`{"spam_msgs":5,"ham_msgs":5,"spam_tokens":{"cheap":-1}}`,
		`{"spam_msgs":"five"}`,
		`{`,
		``,
	} {
		if m, err := LoadBayesModel(strings.NewReader(raw)); err == nil || m != nil {
			t.Errorf("model %q = (%v, %v), want (nil, error)", raw, m, err)
		}
	}
}

// TestTrainFromDirMissingDirLeavesModelUnchanged proves a failed directory read
// returns an error and leaves previously trained counts and tokens untouched.
func TestTrainFromDirMissingDirLeavesModelUnchanged(t *testing.T) {
	m := NewBayesModel()
	m.Train("cheap pills", true)
	m.Train("project notes", false)

	n, err := TrainFromDir(m, filepath.Join(t.TempDir(), "does-not-exist"), true)
	if err == nil {
		t.Fatal("TrainFromDir on missing dir succeeded, want error")
	}
	wantEq(t, n, 0, "trained count on missing dir")
	wantEq(t, m.SpamMsgs, 1, "SpamMsgs unchanged")
	wantEq(t, m.HamMsgs, 1, "HamMsgs unchanged")
	wantEq(t, m.SpamTokens["cheap"], 1, "SpamTokens unchanged")
	wantEq(t, m.HamTokens["project"], 1, "HamTokens unchanged")
}

// TestBayesUntrainedNeutral proves a model lacking a baseline in either class
// gives no signal (0.5), so an unbootstrapped filter never condemns mail.
func TestBayesUntrainedNeutral(t *testing.T) {
	if p := NewBayesModel().Score("anything at all"); p != 0.5 {
		t.Errorf("untrained score = %.3f, want 0.5", p)
	}
	m := NewBayesModel()
	m.Train("only spam seen here", true)
	if p := m.Score("spam"); p != 0.5 {
		t.Errorf("spam-only (no ham baseline) score = %.3f, want 0.5", p)
	}
}

// TestBayesRoundTrip proves the JSON persistence preserves counts and scores.
func TestBayesRoundTrip(t *testing.T) {
	m := NewBayesModel()
	m.Train("cheap pills buy now", true)
	m.Train("project meeting review", false)

	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBayesModel(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.SpamMsgs != 1 || got.HamMsgs != 1 || got.SpamTokens["cheap"] != 1 {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if m.Score("cheap pills") != got.Score("cheap pills") {
		t.Error("score differs after JSON round trip")
	}
}

// TestTokenize proves the tokenizer lowercases, splits on non-alphanumerics, and
// drops too-short and too-long noise.
func TestTokenize(t *testing.T) {
	got := tokenize("Hi, BUY now! a " + "x" + " " + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	want := map[string]bool{"buy": true, "now": true}
	if len(got) != 2 {
		t.Fatalf("tokens = %v, want exactly [buy now]", got)
	}
	for _, tok := range got {
		if !want[tok] {
			t.Errorf("unexpected token %q", tok)
		}
	}
}

func TestBayesMerge(t *testing.T) {
	dst := NewBayesModel()
	dst.Train("cheap pills offer", true)
	src := NewBayesModel()
	src.Train("cheap pharmacy viagra", true)
	src.Train("project agenda notes", false)
	dst.Merge(nil)
	dst.Merge(src)
	wantEq(t, dst.SpamMsgs, 2, "merged SpamMsgs")
	wantEq(t, dst.HamMsgs, 1, "merged HamMsgs")
	wantEq(t, dst.SpamTokens["cheap"], 2, "merged cheap token")
	wantEq(t, dst.SpamTokens["viagra"], 1, "merged viagra token")
	wantEq(t, dst.HamTokens["agenda"], 1, "merged agenda token")
}
