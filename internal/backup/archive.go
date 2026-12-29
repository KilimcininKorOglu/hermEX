package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"

	"hermex/internal/atomicfile"
)

// Compression codec identifiers supported for backup archives.
const (
	CompressZstd = "zstd"
	CompressGzip = "gzip"
)

// Manifest describes an uploaded backup archive and integrity metadata.
type Manifest struct {
	Version        int    `json:"version"`
	CreatedAt      string `json:"created_at"`
	PolicyID       int64  `json:"policy_id"`
	PolicyName     string `json:"policy_name"`
	TargetName     string `json:"target_name"`
	Scope          string `json:"scope"`
	IncludeLogs    bool   `json:"include_logs"`
	Compression    string `json:"compression"`
	Encrypted      bool   `json:"encrypted"`
	ObjectKey      string `json:"object_key"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	ConfigExcluded bool   `json:"config_excluded"`
	Note           string `json:"note"`
}

// ArchiveResult holds output path, SHA-256 hex digest, and byte length of a built archive.
type ArchiveResult struct {
	Path      string
	SHA256    string
	SizeBytes int64
}

// ArtifactSuffix returns the canonical filename suffix for compression and encryption flags.
func ArtifactSuffix(compression string, encrypted bool) string {
	ext := ".tar.gz"
	if strings.EqualFold(strings.TrimSpace(compression), CompressZstd) {
		ext = ".tar.zst"
	}
	if encrypted {
		ext += ".enc"
	}
	return ext
}

// PackageArchive packs stageDir into outFile using compression ("zstd" or "gzip"),
// optionally encrypting the compressed tar stream with HERMEXENC1 when passphrase
// is non-empty. Never includes config.json files or symlinks.
func PackageArchive(stageDir, outFile, compression, passphrase string) (ArchiveResult, error) {
	codec := strings.ToLower(strings.TrimSpace(compression))
	if codec != CompressZstd && codec != CompressGzip {
		return ArchiveResult{}, fmt.Errorf("backup: unsupported compression %q", compression)
	}
	if passphrase == "" {
		return writeArchiveDirect(stageDir, outFile, codec)
	}
	return writeEncryptedArchive(stageDir, outFile, codec, passphrase)
}

func writeArchiveDirect(stageDir, outFile, codec string) (ArchiveResult, error) {
	if err := os.MkdirAll(filepath.Dir(outFile), 0o750); err != nil {
		return ArchiveResult{}, err
	}
	h := sha256.New()
	var nBytes int64
	err := atomicfile.WriteFunc(outFile, 0o600, func(w io.Writer) error {
		cw := &countingWriter{w: io.MultiWriter(w, h)}
		if err := writeCompressedTar(cw, stageDir, codec); err != nil {
			return err
		}
		nBytes = cw.n
		return nil
	})
	if err != nil {
		return ArchiveResult{}, err
	}
	return ArchiveResult{
		Path:      outFile,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		SizeBytes: nBytes,
	}, nil
}

func writeEncryptedArchive(stageDir, outFile, codec, passphrase string) (ArchiveResult, error) {
	tmpPlain := outFile + ".plain.tmp"
	if err := os.Remove(tmpPlain); err != nil && !os.IsNotExist(err) {
		return ArchiveResult{}, err
	}
	defer func() {
		if rErr := os.Remove(tmpPlain); rErr != nil && !os.IsNotExist(rErr) {
			return
		}
	}()
	if _, err := writeArchiveDirect(stageDir, tmpPlain, codec); err != nil {
		return ArchiveResult{}, err
	}
	// #nosec G304 -- tmpPlain is an internal staging file beside outFile
	in, err := os.Open(tmpPlain)
	if err != nil {
		return ArchiveResult{}, err
	}
	defer closeBodyQuiet(in)
	return sealTempArchiveToOutput(outFile, in, passphrase)
}

func sealTempArchiveToOutput(outFile string, in io.Reader, passphrase string) (ArchiveResult, error) {
	h := sha256.New()
	var nBytes int64
	err := atomicfile.WriteFunc(outFile, 0o600, func(w io.Writer) error {
		n, eErr := EncryptStream(io.MultiWriter(w, h), in, passphrase)
		nBytes = n
		return eErr
	})
	if err != nil {
		return ArchiveResult{}, err
	}
	return ArchiveResult{
		Path:      outFile,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		SizeBytes: nBytes,
	}, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func writeCompressedTar(dst io.Writer, stageDir, codec string) error {
	comp, closeComp, err := newArchiveCompressor(dst, codec)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(comp)
	walkErr := walkStageFiles(stageDir, func(rel string, info fs.FileInfo, fullPath string) error {
		return writeTarEntry(tw, rel, info, fullPath)
	})
	if walkErr != nil {
		return errors.Join(walkErr, tw.Close(), closeComp())
	}
	if err := tw.Close(); err != nil {
		return errors.Join(err, closeComp())
	}
	return closeComp()
}

func newArchiveCompressor(dst io.Writer, codec string) (io.Writer, func() error, error) {
	if codec == CompressZstd {
		zw, err := zstd.NewWriter(dst, zstd.WithEncoderCRC(true))
		if err != nil {
			return nil, nil, err
		}
		return zw, zw.Close, nil
	}
	gw := gzip.NewWriter(dst)
	return gw, gw.Close, nil
}

func walkStageFiles(stageDir string, fn func(rel string, info fs.FileInfo, fullPath string) error) error {
	var paths []string
	err := filepath.WalkDir(stageDir, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if path == stageDir {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("backup: refusing symlink in backup tree: %s", path)
		}
		if strings.EqualFold(d.Name(), "config.json") {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)
	for _, fullPath := range paths {
		rel, err := filepath.Rel(stageDir, fullPath)
		if err != nil {
			return err
		}
		info, err := os.Stat(fullPath)
		if err != nil {
			return err
		}
		if err := fn(filepath.ToSlash(rel), info, fullPath); err != nil {
			return err
		}
	}
	return nil
}

func writeTarEntry(tw *tar.Writer, rel string, info fs.FileInfo, fullPath string) error {
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = rel
	if info.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
		hdr.Name += "/"
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	// #nosec G304 -- fullPath was walked inside caller stageDir
	f, err := os.Open(fullPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	_, err = io.Copy(tw, f)
	return err
}

// VerifyArtifactFile hashes artifactPath against expectedSHA256 (if non-empty),
// then verifies AEAD authentication (when passphrase != "") and compressed tar
// container readability without writing unpacked files.
func VerifyArtifactFile(artifactPath, expectedSHA256, compression, passphrase string) error {
	if err := verifyFileSHA256(artifactPath, expectedSHA256); err != nil {
		return err
	}
	// #nosec G304 -- artifactPath is an explicit caller verification path
	f, err := os.Open(artifactPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	if passphrase == "" {
		return verifyCompressedTarStream(f, compression)
	}
	return DecryptStream(io.Discard, f, passphrase)
}

func verifyFileSHA256(path, wantHex string) error {
	// #nosec G304 -- operator-selected artifact path
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if strings.TrimSpace(wantHex) == "" {
		return nil
	}
	got := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(wantHex))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("backup: sha256 mismatch: got %s want %s", got, want)
	}
	return nil
}

const maxBackupVerifyEntryBytes int64 = 128 << 30

func verifyCompressedTarStream(src io.Reader, compression string) error {
	return verifyCompressedTarStreamWithLimit(src, compression, maxBackupVerifyEntryBytes)
}

func verifyCompressedTarStreamWithLimit(src io.Reader, compression string, maxEntryBytes int64) error {
	r, closeComp, err := openArchiveDecompressor(src, compression)
	if err != nil {
		return err
	}
	defer closeBodyQuietFunc(closeComp)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := safeArchiveRelPath(hdr.Name); err != nil {
			return err
		}
		n, err := io.Copy(io.Discard, io.LimitReader(tr, maxEntryBytes+1))
		if err != nil {
			return err
		}
		if n > maxEntryBytes {
			return fmt.Errorf("backup: tar entry %q exceeds verify limit", hdr.Name)
		}
	}
}

// UnpackArchive verifies and extracts a backup artifact into destDir, rejecting
// symlinks and path traversal entries.
func UnpackArchive(artifactPath, destDir, compression, passphrase string) error {
	// #nosec G304 -- explicit operator restore archive path
	f, err := os.Open(artifactPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	if passphrase == "" {
		return unpackCompressedTar(f, destDir, compression)
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		dErr := DecryptStream(pw, f, passphrase)
		if cErr := pw.CloseWithError(dErr); cErr != nil {
			errCh <- errors.Join(dErr, cErr)
			return
		}
		errCh <- dErr
	}()
	uErr := unpackCompressedTar(pr, destDir, compression)
	dErr := <-errCh
	if dErr != nil {
		return dErr
	}
	return uErr
}

func unpackCompressedTar(src io.Reader, destDir, compression string) error {
	r, closeComp, err := openArchiveDecompressor(src, compression)
	if err != nil {
		return err
	}
	defer closeBodyQuietFunc(closeComp)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := extractOneTarEntry(destDir, hdr, tr); err != nil {
			return err
		}
	}
}

func openArchiveDecompressor(src io.Reader, compression string) (io.Reader, func() error, error) {
	codec := strings.ToLower(strings.TrimSpace(compression))
	if codec == CompressZstd {
		zr, err := zstd.NewReader(src)
		if err != nil {
			return nil, nil, err
		}
		return zr, func() error { zr.Close(); return nil }, nil
	}
	gr, err := gzip.NewReader(src)
	if err != nil {
		return nil, nil, err
	}
	return gr, gr.Close, nil
}

func extractOneTarEntry(destDir string, hdr *tar.Header, tr io.Reader) error {
	rel, err := safeArchiveRelPath(hdr.Name)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	target := filepath.Join(destDir, rel)
	switch hdr.Typeflag {
	case tar.TypeDir:
		return os.MkdirAll(target, 0o700)
	case tar.TypeReg:
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		return atomicfile.WriteFunc(target, 0o600, func(w io.Writer) error {
			_, err := io.Copy(w, tr)
			return err
		})
	default:
		return fmt.Errorf("backup: unsupported tar entry type %q for %s", hdr.Typeflag, hdr.Name)
	}
}

func safeArchiveRelPath(raw string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(raw))
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("backup: illegal archive path %q", raw)
	}
	return cleaned, nil
}
