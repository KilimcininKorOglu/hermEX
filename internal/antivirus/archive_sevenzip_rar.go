package antivirus

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
)

func (st *archiveState) inspect7z(containerName string, data []byte, depth int) {
	zr, err := sevenzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		if isSevenZipEncryptedErr(err) {
			st.addEncrypted("Archive.Encrypted.7Z", containerName, "password-protected 7z archive header")
		}
		return
	}
	compHint := int64(len(data))
	for i := range zr.File {
		f := zr.File[i]
		entryPath := joinArchivePath(containerName, f.Name)
		if !st.chargeEntry(entryPath) {
			return
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !st.inspect7zEntry(entryPath, f, compHint, depth) {
			return
		}
	}
}

func (st *archiveState) inspect7zEntry(entryPath string, f *sevenzip.File, containerCompressed int64, depth int) bool {
	if st.policy.MaxUncompressedBytes > 0 && f.UncompressedSize > uint64(st.policy.MaxUncompressedBytes) {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("declared 7z size %d exceeds limit %d", f.UncompressedSize, st.policy.MaxUncompressedBytes))
		return false
	}
	if f.UncompressedSize > uint64(math.MaxInt64) {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("declared 7z size %d exceeds int64 max", f.UncompressedSize))
		return false
	}
	if st.checkRatio(entryPath, containerCompressed, int64(f.UncompressedSize)) {
		return false
	}
	rc, err := f.Open()
	if err != nil {
		st.record7zEncryptedErr(entryPath, err)
		return true
	}
	return st.consume7zEntry(entryPath, rc, containerCompressed, depth)
}

func (st *archiveState) consume7zEntry(entryPath string, rc io.ReadCloser, containerCompressed int64, depth int) bool {
	payload, ok, readErr := st.read7zStream(entryPath, rc, containerCompressed)
	if cErr := rc.Close(); cErr != nil && !ok && readErr == nil {
		return false
	}
	if readErr != nil {
		st.record7zEncryptedErr(entryPath, readErr)
		return true
	}
	if !ok {
		return false
	}
	st.handleExtractedChild(entryPath, payload, depth)
	return true
}

func (st *archiveState) record7zEncryptedErr(entryPath string, err error) {
	if isSevenZipEncryptedErr(err) {
		st.addEncrypted("Archive.Encrypted.7Z", entryPath, "password-protected 7z entry")
	}
}

func (st *archiveState) read7zStream(entryPath string, r io.Reader, compressedHint int64) (payload []byte, ok bool, readErr error) {
	remaining := st.policy.MaxUncompressedBytes - st.totalBytes
	if remaining < 0 {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("total decompressed bytes exceed limit %d", st.policy.MaxUncompressedBytes))
		return nil, false, nil
	}
	data, totalRead, err := drainOrCapture(r, remaining+1, st.shouldCapture(entryPath), st.extract)
	if err != nil {
		return nil, false, err
	}
	st.totalBytes += totalRead
	if st.totalBytes > st.policy.MaxUncompressedBytes {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("total decompressed bytes exceed limit %d", st.policy.MaxUncompressedBytes))
		return nil, false, nil
	}
	if st.checkRatio(entryPath, compressedHint, totalRead) {
		return nil, false, nil
	}
	return data, true, nil
}

func isSevenZipEncryptedErr(err error) bool {
	if err == nil {
		return false
	}
	re, ok := errors.AsType[*sevenzip.ReadError](err)
	return ok && re.Encrypted
}

func (st *archiveState) inspectRar(containerName string, data []byte, depth int) {
	rr, err := rardecode.NewReader(bytes.NewReader(data))
	if err != nil {
		if isRarEncryptedErr(err) {
			st.addEncrypted("Archive.Encrypted.RAR", containerName, "password-protected RAR archive")
		}
		return
	}
	for {
		hdr, nErr := rr.Next()
		if nErr == io.EOF {
			return
		}
		if nErr != nil {
			if isRarEncryptedErr(nErr) {
				st.addEncrypted("Archive.Encrypted.RAR", containerName, "password-protected RAR archive header")
			}
			return
		}
		if !st.inspectRarEntry(containerName, hdr, rr, depth) {
			return
		}
	}
}

func (st *archiveState) inspectRarEntry(containerName string, hdr *rardecode.FileHeader, rr *rardecode.Reader, depth int) bool {
	entryPath := joinArchivePath(containerName, hdr.Name)
	if !st.chargeEntry(entryPath) {
		return false
	}
	if hdr.Encrypted || hdr.HeaderEncrypted {
		st.addEncrypted("Archive.Encrypted.RAR", entryPath, "password-protected RAR entry")
		return true
	}
	if hdr.IsDir {
		return true
	}
	if !hdr.UnKnownSize && hdr.UnPackedSize > st.policy.MaxUncompressedBytes {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("declared RAR size %d exceeds limit %d", hdr.UnPackedSize, st.policy.MaxUncompressedBytes))
		return false
	}
	if !hdr.UnKnownSize && st.checkRatio(entryPath, hdr.PackedSize, hdr.UnPackedSize) {
		return false
	}
	payload, ok := st.readBoundedStream(entryPath, rr, hdr.PackedSize)
	if !ok {
		return false
	}
	st.handleExtractedChild(entryPath, payload, depth)
	return true
}

func isRarEncryptedErr(err error) bool {
	return errors.Is(err, rardecode.ErrArchiveEncrypted) || errors.Is(err, rardecode.ErrArchivedFileEncrypted)
}
