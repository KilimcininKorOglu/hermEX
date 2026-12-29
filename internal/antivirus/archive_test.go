package antivirus

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func buildZipWithFiles(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func buildEncryptedZipFixture(name string, payload []byte, aes bool) []byte {
	method := uint16(0)
	if aes {
		method = zipMethodAES
	}
	nameB := []byte(name)
	crc := crc32.ChecksumIEEE(payload)
	enc := append(make([]byte, 12), payload...)
	var out []byte
	out = appendLocalZipHeader(out, method, crc, uint32(len(enc)), uint32(len(payload)), nameB)
	out = append(out, enc...)
	cdOff := uint32(len(out))
	out = appendCentralZipHeader(out, method, crc, uint32(len(enc)), uint32(len(payload)), nameB)
	cdSize := uint32(len(out)) - cdOff
	return appendEndCentralDir(out, cdSize, cdOff)
}

func appendLocalZipHeader(buf []byte, method uint16, crc, compLen, rawLen uint32, name []byte) []byte {
	var hdr [30]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(hdr[4:6], 20)
	binary.LittleEndian.PutUint16(hdr[6:8], zipFlagEncrypted)
	binary.LittleEndian.PutUint16(hdr[8:10], method)
	binary.LittleEndian.PutUint32(hdr[14:18], crc)
	binary.LittleEndian.PutUint32(hdr[18:22], compLen)
	binary.LittleEndian.PutUint32(hdr[22:26], rawLen)
	binary.LittleEndian.PutUint16(hdr[26:28], uint16(len(name)))
	buf = append(buf, hdr[:]...)
	return append(buf, name...)
}

func appendCentralZipHeader(buf []byte, method uint16, crc, compLen, rawLen uint32, name []byte) []byte {
	var hdr [46]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x02014b50)
	binary.LittleEndian.PutUint16(hdr[4:6], 20)
	binary.LittleEndian.PutUint16(hdr[6:8], 20)
	binary.LittleEndian.PutUint16(hdr[8:10], zipFlagEncrypted)
	binary.LittleEndian.PutUint16(hdr[10:12], method)
	binary.LittleEndian.PutUint32(hdr[16:20], crc)
	binary.LittleEndian.PutUint32(hdr[20:24], compLen)
	binary.LittleEndian.PutUint32(hdr[24:28], rawLen)
	binary.LittleEndian.PutUint16(hdr[28:30], uint16(len(name)))
	buf = append(buf, hdr[:]...)
	return append(buf, name...)
}

func appendEndCentralDir(buf []byte, cdSize, cdOff uint32) []byte {
	var hdr [22]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 0x06054b50)
	binary.LittleEndian.PutUint16(hdr[8:10], 1)
	binary.LittleEndian.PutUint16(hdr[10:12], 1)
	binary.LittleEndian.PutUint32(hdr[12:16], cdSize)
	binary.LittleEndian.PutUint32(hdr[16:20], cdOff)
	return append(buf, hdr[:]...)
}

func buildTarGzFixture(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestInspectEncryptedZipAndOfficeExemption(t *testing.T) {
	pol := DefaultArchivePolicy()
	pol.EncryptedAction = ArchiveActionReject

	res := InspectArchiveBytes("secret.zip", "application/zip", buildEncryptedZipFixture("a.txt", []byte("data"), false), pol)
	if res.Action != ArchiveActionReject || len(res.Findings) == 0 || res.Findings[0].Signature != "Archive.Encrypted.ZIP" {
		t.Fatalf("got %+v, want Archive.Encrypted.ZIP reject", res)
	}

	aesRes := InspectArchiveBytes("secret.docx", "application/octet-stream", buildEncryptedZipFixture("word/document.xml", []byte("x"), true), pol)
	if aesRes.Action != ArchiveActionReject {
		t.Fatalf("encrypted docx with exempt=false got %+v, want reject", aesRes)
	}

	pol.ExemptOfficeEncrypted = true
	exRes := InspectArchiveBytes("secret.docx", "application/octet-stream", buildEncryptedZipFixture("word/document.xml", []byte("x"), true), pol)
	if exRes.Action != ArchiveActionAllow || len(exRes.Findings) != 0 {
		t.Fatalf("encrypted docx with exempt=true got %+v, want allow", exRes)
	}
}

func TestInspectZipBombLimits(t *testing.T) {
	zeros := bytes.Repeat([]byte("0"), 256*1024)
	bomb := buildZipWithFiles(t, map[string][]byte{"zeros.txt": zeros})
	pol := DefaultArchivePolicy()
	pol.BombAction = ArchiveActionReject

	ratioRes := InspectArchiveBytes("bomb.zip", "application/zip", bomb, pol)
	if ratioRes.Action != ArchiveActionReject || ratioRes.Findings[0].Signature != "Archive.ZipBomb.Ratio" {
		t.Fatalf("ratio bomb got %+v, want Archive.ZipBomb.Ratio", ratioRes)
	}

	sizePol := DefaultArchivePolicy()
	sizePol.BombAction = ArchiveActionQuarantine
	sizePol.MaxRatio = 10000
	sizePol.MaxUncompressedBytes = 100 * 1024
	sizeRes := InspectArchiveBytes("big.zip", "application/zip", bomb, sizePol)
	if sizeRes.Action != ArchiveActionQuarantine || sizeRes.Findings[0].Signature != "Archive.ZipBomb.Size" {
		t.Fatalf("size bomb got %+v, want Archive.ZipBomb.Size", sizeRes)
	}

	entryPol := DefaultArchivePolicy()
	entryPol.BombAction = ArchiveActionReject
	entryPol.MaxEntries = 2
	many := buildZipWithFiles(t, map[string][]byte{"a.txt": []byte("1"), "b.txt": []byte("2"), "c.txt": []byte("3")})
	entryRes := InspectArchiveBytes("many.zip", "application/zip", many, entryPol)
	if entryRes.Action != ArchiveActionReject || entryRes.Findings[0].Signature != "Archive.ZipBomb.Entries" {
		t.Fatalf("entry limit got %+v, want Archive.ZipBomb.Entries", entryRes)
	}
}

func TestInspectNestedArchiveAndTarGzAndExtract(t *testing.T) {
	inner := buildZipWithFiles(t, map[string][]byte{"note.txt": []byte("hello dlp")})
	mid := buildZipWithFiles(t, map[string][]byte{"payload.dat": inner})
	outer := buildTarGzFixture(t, map[string][]byte{"outer.zip": mid})

	pol := DefaultArchivePolicy()
	pol.BombAction = ArchiveActionReject
	pol.MaxDepth = 2
	res := InspectArchiveBytes("bundle.tar.gz", "application/gzip", outer, pol)
	if res.Action != ArchiveActionReject || len(res.Findings) == 0 || res.Findings[0].Signature != "Archive.ZipBomb.Depth" {
		t.Fatalf("nested magic-byte depth got %+v, want Archive.ZipBomb.Depth", res)
	}

	safeEntries := ExtractSafeArchiveEntries("bundle.tar.gz", "application/gzip", outer, 1024*1024)
	if len(safeEntries) != 1 || string(safeEntries[0].Data) != "hello dlp" {
		t.Fatalf("ExtractSafeArchiveEntries got %+v, want note.txt payload", safeEntries)
	}

	encEntries := ExtractSafeArchiveEntries("enc.zip", "application/zip", buildEncryptedZipFixture("secret.txt", []byte("pw"), false), 1024*1024)
	if len(encEntries) != 0 {
		t.Fatalf("encrypted zip must extract nothing, got %d entries", len(encEntries))
	}
}
