package antivirus

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
)

func (st *archiveState) inspectTar(containerName string, data []byte, depth int) {
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			return
		}
		entryPath := joinArchivePath(containerName, hdr.Name)
		if !st.chargeEntry(entryPath) {
			return
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Size > st.policy.MaxUncompressedBytes {
			st.addBomb("Archive.ZipBomb.Size", entryPath, "tar entry exceeds decompressed size limit")
			return
		}
		payload, ok := st.readBoundedStream(entryPath, tr, max(hdr.Size, 1))
		if !ok {
			return
		}
		st.handleExtractedChild(entryPath, payload, depth)
	}
}

func (st *archiveState) inspectGzip(containerName string, data []byte, depth int) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	innerName := stripSuffixFold(containerName, ".gz")
	if strings.HasSuffix(strings.ToLower(containerName), ".tgz") {
		innerName = containerName[:len(containerName)-4] + ".tar"
	}
	payload, ok := st.readBoundedStream(innerName, gr, int64(len(data)))
	if cErr := gr.Close(); cErr != nil && !ok {
		return
	}
	if !ok {
		return
	}
	st.handleCompressedPayload(innerName, payload, depth)
}

func (st *archiveState) inspectBzip2(containerName string, data []byte, depth int) {
	br := bzip2.NewReader(bytes.NewReader(data))
	innerName := stripSuffixFold(containerName, ".bz2")
	if strings.HasSuffix(strings.ToLower(containerName), ".tbz2") {
		innerName = containerName[:len(containerName)-5] + ".tar"
	}
	payload, ok := st.readBoundedStream(innerName, br, int64(len(data)))
	if !ok {
		return
	}
	st.handleCompressedPayload(innerName, payload, depth)
}

func (st *archiveState) inspectZstd(containerName string, data []byte, depth int) {
	zr, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		return
	}
	defer zr.Close()
	innerName := stripSuffixFold(containerName, ".zst")
	if strings.HasSuffix(strings.ToLower(containerName), ".tzst") {
		innerName = containerName[:len(containerName)-5] + ".tar"
	}
	payload, ok := st.readBoundedStream(innerName, zr, int64(len(data)))
	if !ok {
		return
	}
	st.handleCompressedPayload(innerName, payload, depth)
}

func (st *archiveState) handleCompressedPayload(innerName string, payload []byte, depth int) {
	if detectArchiveKind(innerName, "", payload) == kindTar {
		st.inspectTar(innerName, payload, depth)
		return
	}
	st.handleExtractedChild(innerName, payload, depth)
}

func stripSuffixFold(name, suffix string) string {
	low := strings.ToLower(name)
	if strings.HasSuffix(low, suffix) {
		return name[:len(name)-len(suffix)]
	}
	return name
}
