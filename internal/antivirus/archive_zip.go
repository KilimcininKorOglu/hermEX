package antivirus

import (
	"archive/zip"
	"bytes"
	"fmt"
	"math"
)

const (
	zipFlagEncrypted = 0x0001
	zipMethodAES     = 99
)

func (st *archiveState) inspectZip(containerName string, data []byte, depth int) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	exemptEnc := st.policy.ExemptOfficeEncrypted && isOfficeZipExt(containerName)
	for i := range zr.File {
		f := zr.File[i]
		if !st.chargeEntry(joinArchivePath(containerName, f.Name)) {
			return
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !st.inspectZipEntry(containerName, f, depth, exemptEnc) {
			return
		}
	}
}

func (st *archiveState) inspectZipEntry(containerName string, f *zip.File, depth int, exemptEnc bool) bool {
	entryPath := joinArchivePath(containerName, f.Name)
	if isZipEntryEncrypted(f) {
		if !exemptEnc {
			st.addEncrypted("Archive.Encrypted.ZIP", entryPath, "password-protected ZIP entry")
		}
		return true
	}
	if st.zipHeaderLooksLikeBomb(entryPath, f) {
		return false
	}
	rc, err := f.Open()
	if err != nil {
		return true
	}
	// Preserve both read and close visibility without silently discarding close errors.
	compSize := int64(min(f.CompressedSize64, uint64(math.MaxInt64))) // #nosec G115 -- clamped to math.MaxInt64
	payload, ok := st.readBoundedStream(entryPath, rc, compSize)
	if cErr := rc.Close(); cErr != nil && !ok {
		return false
	}
	if !ok {
		return false
	}
	st.handleExtractedChild(entryPath, payload, depth)
	return true
}

func isZipEntryEncrypted(f *zip.File) bool {
	return f.Flags&zipFlagEncrypted != 0 || f.Method == zipMethodAES
}

func (st *archiveState) zipHeaderLooksLikeBomb(entryPath string, f *zip.File) bool {
	if st.policy.MaxUncompressedBytes > 0 && f.UncompressedSize64 > uint64(st.policy.MaxUncompressedBytes) {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("declared size %d exceeds limit %d", f.UncompressedSize64, st.policy.MaxUncompressedBytes))
		return true
	}
	if f.UncompressedSize64 > uint64(math.MaxInt64) {
		st.addBomb("Archive.ZipBomb.Size", entryPath, fmt.Sprintf("declared size %d exceeds int64 max", f.UncompressedSize64))
		return true
	}
	compSize := int64(min(f.CompressedSize64, uint64(math.MaxInt64))) // #nosec G115 -- clamped to math.MaxInt64
	return st.checkRatio(entryPath, compSize, int64(f.UncompressedSize64))
}
