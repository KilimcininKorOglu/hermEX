package quarantine

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	zipMinPasswordLen = 6
	zipMaxPasswordLen = 128

	zipFlagEncrypted = 0x0001
	zipFlagUTF8      = 0x0800
	zipMethodDeflate = 8

	zipLocalHeaderSig   = 0x04034b50
	zipCentralHeaderSig = 0x02014b50
	zipEndCentralSig    = 0x06054b50
)

type zipCrypto struct {
	k0, k1, k2 uint32
}

func newZipCrypto(password string) *zipCrypto {
	zc := &zipCrypto{k0: 0x12345678, k1: 0x23456789, k2: 0x34567890}
	for i := 0; i < len(password); i++ {
		zc.updateKeys(password[i])
	}
	return zc
}

func (z *zipCrypto) updateKeys(b byte) {
	z.k0 = (z.k0 >> 8) ^ crc32.IEEETable[(z.k0^uint32(b))&0xff]
	z.k1 = (z.k1+(z.k0&0xff))*134775813 + 1
	z.k2 = (z.k2 >> 8) ^ crc32.IEEETable[(z.k2^(z.k1>>24))&0xff]
}

func (z *zipCrypto) keyByte() byte {
	t := (z.k2 & 0xffff) | 2
	return byte(((t * (t ^ 1)) >> 8) & 0xff)
}

func (z *zipCrypto) encryptByte(b byte) byte {
	k := z.keyByte()
	z.updateKeys(b)
	return b ^ k
}

// SanitizeZipEntryName strips directory components and control bytes from a
// filename placed inside an exported quarantine archive.
func SanitizeZipEntryName(name string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), `\`, "/"))
	var b []byte
	for _, r := range base {
		if r < 0x20 || r == '/' || r == '\\' || r == ':' {
			b = append(b, '_')
			continue
		}
		b = utf8.AppendRune(b, r)
	}
	out := strings.Trim(string(b), ". ")
	if out == "" {
		return "quarantined.eml"
	}
	return out
}

// BuildEncryptedZip packages raw under entryName into a standard PKWARE
// ZipCrypto password-protected ZIP archive.
func BuildEncryptedZip(entryName string, raw []byte, password string) ([]byte, error) {
	if len(password) < zipMinPasswordLen || len(password) > zipMaxPasswordLen {
		return nil, fmt.Errorf("quarantine: archive password must be %d..%d characters", zipMinPasswordLen, zipMaxPasswordLen)
	}
	if uint64(len(raw)) > 0xffffff00 {
		return nil, errors.New("quarantine: payload exceeds ZIP32 size limit")
	}
	name := SanitizeZipEntryName(entryName)
	crc := crc32.ChecksumIEEE(raw)
	comp, err := deflateBytes(raw)
	if err != nil {
		return nil, err
	}
	encHdr, err := buildZipCryptoHeader(crc)
	if err != nil {
		return nil, err
	}
	zc := newZipCrypto(password)
	encStream := make([]byte, 0, len(encHdr)+len(comp))
	for i := range encHdr {
		encStream = append(encStream, zc.encryptByte(encHdr[i]))
	}
	for i := range comp {
		encStream = append(encStream, zc.encryptByte(comp[i]))
	}
	// #nosec G115 -- quarantine zip payload is bounded well below uint32 max
	return assembleZipArchive(name, crc, uint32(len(raw)), encStream, time.Now()), nil
}

func deflateBytes(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildZipCryptoHeader(uncompressedCRC uint32) ([12]byte, error) {
	var hdr [12]byte
	if _, err := rand.Read(hdr[:11]); err != nil {
		return hdr, err
	}
	hdr[11] = byte((uncompressedCRC >> 24) & 0xff)
	return hdr, nil
}

func dosDateTime(t time.Time) (dosTime, dosDate uint16) {
	u := t.UTC()
	y := max(u.Year(), 1980)
	// #nosec G115 -- MS-DOS packed time/date bitfields fit in uint16
	dosTime = uint16((u.Hour() << 11) | (u.Minute() << 5) | (u.Second() / 2))
	// #nosec G115 -- MS-DOS packed time/date bitfields fit in uint16
	dosDate = uint16(((y - 1980) << 9) | (int(u.Month()) << 5) | u.Day())
	return dosTime, dosDate
}

func assembleZipArchive(name string, crc, rawLen uint32, payload []byte, now time.Time) []byte {
	dosT, dosD := dosDateTime(now)
	flags := uint16(zipFlagEncrypted | zipFlagUTF8)
	// #nosec G115 -- quarantine zip payload is bounded well below uint32 max
	compLen := uint32(len(payload))
	nameBytes := []byte(name)

	var out []byte
	out = appendLocalFileHeader(out, flags, dosT, dosD, crc, compLen, rawLen, nameBytes)
	out = append(out, payload...)

	// #nosec G115 -- quarantine zip archive fits in uint32 offset/size fields
	cdOffset := uint32(len(out))
	out = appendCentralDirHeader(out, flags, dosT, dosD, crc, compLen, rawLen, nameBytes)
	// #nosec G115 -- quarantine zip central directory fits in uint32
	cdSize := uint32(len(out)) - cdOffset

	return appendEndOfCentralDir(out, cdSize, cdOffset)
}

func appendLocalFileHeader(b []byte, flags, dosT, dosD uint16, crc, compLen, rawLen uint32, name []byte) []byte {
	var buf [30]byte
	binary.LittleEndian.PutUint32(buf[0:4], zipLocalHeaderSig)
	binary.LittleEndian.PutUint16(buf[4:6], 20) // version needed 2.0
	binary.LittleEndian.PutUint16(buf[6:8], flags)
	binary.LittleEndian.PutUint16(buf[8:10], zipMethodDeflate)
	binary.LittleEndian.PutUint16(buf[10:12], dosT)
	binary.LittleEndian.PutUint16(buf[12:14], dosD)
	binary.LittleEndian.PutUint32(buf[14:18], crc)
	binary.LittleEndian.PutUint32(buf[18:22], compLen)
	binary.LittleEndian.PutUint32(buf[22:26], rawLen)
	// #nosec G115 -- quarantine zip filename length fits in uint16
	binary.LittleEndian.PutUint16(buf[26:28], uint16(len(name)))
	binary.LittleEndian.PutUint16(buf[28:30], 0)
	b = append(b, buf[:]...)
	return append(b, name...)
}

func appendCentralDirHeader(b []byte, flags, dosT, dosD uint16, crc, compLen, rawLen uint32, name []byte) []byte {
	var buf [46]byte
	binary.LittleEndian.PutUint32(buf[0:4], zipCentralHeaderSig)
	binary.LittleEndian.PutUint16(buf[4:6], 20)
	binary.LittleEndian.PutUint16(buf[6:8], 20)
	binary.LittleEndian.PutUint16(buf[8:10], flags)
	binary.LittleEndian.PutUint16(buf[10:12], zipMethodDeflate)
	binary.LittleEndian.PutUint16(buf[12:14], dosT)
	binary.LittleEndian.PutUint16(buf[14:16], dosD)
	binary.LittleEndian.PutUint32(buf[16:20], crc)
	binary.LittleEndian.PutUint32(buf[20:24], compLen)
	binary.LittleEndian.PutUint32(buf[24:28], rawLen)
	// #nosec G115 -- quarantine zip filename length fits in uint16
	binary.LittleEndian.PutUint16(buf[28:30], uint16(len(name)))
	// bytes 30..46 (extra len, comment len, disk start, attrs, offset) stay 0 because local header starts at offset 0.
	b = append(b, buf[:]...)
	return append(b, name...)
}

func appendEndOfCentralDir(b []byte, cdSize, cdOffset uint32) []byte {
	var buf [22]byte
	binary.LittleEndian.PutUint32(buf[0:4], zipEndCentralSig)
	binary.LittleEndian.PutUint16(buf[8:10], 1)
	binary.LittleEndian.PutUint16(buf[10:12], 1)
	binary.LittleEndian.PutUint32(buf[12:16], cdSize)
	binary.LittleEndian.PutUint32(buf[16:20], cdOffset)
	return append(b, buf[:]...)
}
