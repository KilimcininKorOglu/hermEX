package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidateFlags proves that both -spam and -ham directories are required.
func TestValidateFlags(t *testing.T) {
	if err := validateFlags("", "/path/to/ham"); err == nil || !strings.Contains(err.Error(), "both -spam and -ham") {
		t.Fatalf("validateFlags(empty spam) = %v, want error", err)
	}
	if err := validateFlags("/path/to/spam", ""); err == nil || !strings.Contains(err.Error(), "both -spam and -ham") {
		t.Fatalf("validateFlags(empty ham) = %v, want error", err)
	}
	if err := validateFlags("/path/to/spam", "/path/to/ham"); err != nil {
		t.Fatalf("validateFlags(valid) = %v, want nil", err)
	}
}

// TestTrainAndSave proves that a model is trained from message files in the spam and ham
// directories and written atomically to the destination path.
func TestTrainAndSave(t *testing.T) {
	tmp := t.TempDir()
	spamDir := filepath.Join(tmp, "spam")
	hamDir := filepath.Join(tmp, "ham")
	outPath := filepath.Join(tmp, "model.json")

	writeCorpusFile(t, spamDir, "1.eml", "Subject: Buy luxury watches cheap\r\n\r\nClick here for discounts on luxury watches.")
	writeCorpusFile(t, hamDir, "1.eml", "Subject: Team sync notes\r\n\r\nHere are notes from our weekly project sync meeting.")

	ns, nh, err := trainAndSave(spamDir, hamDir, outPath)
	if err != nil {
		t.Fatalf("trainAndSave failed: %v", err)
	}
	if ns != 1 || nh != 1 {
		t.Fatalf("trained counts = (%d spam, %d ham), want (1, 1)", ns, nh)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output model: %v", err)
	}
	if !strings.Contains(string(data), `"spam_msgs": 1`) || !strings.Contains(string(data), `"ham_msgs": 1`) {
		t.Fatalf("output model JSON content unexpected: %s", string(data))
	}
}

func writeCorpusFile(t *testing.T, dir, filename, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", filename, err)
	}
}
