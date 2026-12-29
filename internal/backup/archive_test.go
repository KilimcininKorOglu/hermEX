package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestPackageVerifyAndUnpackZstdEncrypted(t *testing.T) {
	stage := seedTestStageDir(t)
	out := filepath.Join(t.TempDir(), "bundle"+ArtifactSuffix(CompressZstd, true))
	res, err := PackageArchive(stage, out, CompressZstd, "archive-secret-123")
	if err != nil {
		t.Fatalf("PackageArchive: %v", err)
	}
	if res.SHA256 == "" || res.SizeBytes == 0 {
		t.Fatalf("unexpected ArchiveResult: %+v", res)
	}
	if err := VerifyArtifactFile(out, res.SHA256, CompressZstd, "archive-secret-123"); err != nil {
		t.Fatalf("VerifyArtifactFile: %v", err)
	}
	if err := VerifyArtifactFile(out, "deadbeef", CompressZstd, "archive-secret-123"); err == nil {
		t.Fatal("VerifyArtifactFile succeeded with wrong sha256")
	}
	verifyUnpackedArchive(t, out)
}

func seedTestStageDir(t *testing.T) string {
	t.Helper()
	stage := t.TempDir()
	mustWriteFile := func(rel, body string) {
		p := filepath.Join(stage, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteFile("db.sql.gz", "sql-bytes")
	mustWriteFile("config.json", `{"key_secret":"must-not-pack"}`)
	mustWriteFile(filepath.Join("mail", "alice", "objects.sqlite3"), "sqlite-bytes")
	return stage
}

func verifyUnpackedArchive(t *testing.T, archivePath string) {
	t.Helper()
	unpacked := t.TempDir()
	if err := UnpackArchive(archivePath, unpacked, CompressZstd, "archive-secret-123"); err != nil {
		t.Fatalf("UnpackArchive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unpacked, "config.json")); !os.IsNotExist(err) {
		t.Fatal("config.json was packed into archive, must always be excluded")
	}
	got, err := os.ReadFile(filepath.Join(unpacked, "mail", "alice", "objects.sqlite3"))
	if err != nil || string(got) != "sqlite-bytes" {
		t.Fatalf("unpacked objects.sqlite3 = %q err=%v", got, err)
	}
}

func TestUnpackRejectsPathTraversalAndSymlink(t *testing.T) {
	evilPath := filepath.Join(t.TempDir(), "evil.tar.gz")
	var raw bytes.Buffer
	gw := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: 3, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("bad")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evilPath, raw.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := VerifyArtifactFile(evilPath, "", CompressGzip, ""); err == nil {
		t.Fatal("VerifyArtifactFile accepted path traversal tar entry")
	}
	if err := UnpackArchive(evilPath, t.TempDir(), CompressGzip, ""); err == nil {
		t.Fatal("UnpackArchive accepted path traversal tar entry")
	}
}

func TestVerifyCompressedTarStreamRejectsEntryAboveLimit(t *testing.T) {
	var raw bytes.Buffer
	gw := gzip.NewWriter(&raw)
	tw := tar.NewWriter(gw)
	payload := make([]byte, 2<<20)
	if err := tw.WriteHeader(&tar.Header{Name: "big.bin", Mode: 0o600, Size: int64(len(payload)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyCompressedTarStreamWithLimit(bytes.NewReader(raw.Bytes()), CompressGzip, 1<<20); err == nil {
		t.Fatal("expected verify limit error for oversized tar entry")
	}
}
