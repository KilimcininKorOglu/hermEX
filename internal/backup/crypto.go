package backup

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	encMagic          = "HERMEXENC1"
	encVersion   byte = 0x01
	encKDFArgon2 byte = 0x01

	defaultChunkSize uint32 = 1024 * 1024
	argon2Time       uint32 = 3
	argon2MemoryKiB  uint32 = 64 * 1024
	argon2Threads    uint8  = 4
	headerSize              = 10 + 1 + 1 + 4 + 16 + 12 + 4 + 4 + 1
	hkdfInfo                = "hermex-backup-aead-v1"
)

type encHeader struct {
	chunkSize uint32
	salt      [16]byte
	baseNonce [12]byte
	time      uint32
	memKiB    uint32
	threads   uint8
}

// EncryptStream wraps plaintext from src using chunked AEAD_AES_256_GCM
// (RFC 5116) keyed via Argon2id (RFC 9106) and HKDF-SHA256 (RFC 5869),
// writing the self-describing HERMEXENC1 stream to dst.
func EncryptStream(dst io.Writer, src io.Reader, passphrase string) (int64, error) {
	return encryptStreamWithParams(dst, src, passphrase, defaultChunkSize, argon2Time, argon2MemoryKiB, argon2Threads)
}

func encryptStreamWithParams(
	dst io.Writer, src io.Reader, passphrase string,
	chunkSize, tCost, memKiB uint32, threads uint8,
) (int64, error) {
	if passphrase == "" {
		return 0, errors.New("backup: encryption passphrase cannot be empty")
	}
	hdr, err := newEncHeader(chunkSize, tCost, memKiB, threads)
	if err != nil {
		return 0, err
	}
	aead, err := deriveArchiveAEAD(passphrase, hdr)
	if err != nil {
		return 0, err
	}
	if err := writeEncHeader(dst, hdr); err != nil {
		return 0, err
	}
	written, err := writeEncryptedChunks(dst, src, aead, hdr)
	return int64(headerSize) + written, err
}

// DecryptStream authenticates and decrypts a HERMEXENC1 stream from src into dst,
// verifying chunk indices and the final-chunk marker via AEAD AAD so truncation,
// reordering, and trailing garbage are rejected.
func DecryptStream(dst io.Writer, src io.Reader, passphrase string) error {
	if passphrase == "" {
		return errors.New("backup: decryption passphrase cannot be empty")
	}
	hdr, err := readEncHeader(src)
	if err != nil {
		return err
	}
	aead, err := deriveArchiveAEAD(passphrase, hdr)
	if err != nil {
		return err
	}
	return readDecryptedChunks(dst, src, aead, hdr)
}

func newEncHeader(chunkSize, tCost, memKiB uint32, threads uint8) (encHeader, error) {
	hdr := encHeader{
		chunkSize: chunkSize,
		time:      tCost,
		memKiB:    memKiB,
		threads:   threads,
	}
	if _, err := rand.Read(hdr.salt[:]); err != nil {
		return encHeader{}, err
	}
	if _, err := rand.Read(hdr.baseNonce[:]); err != nil {
		return encHeader{}, err
	}
	return hdr, nil
}

func deriveArchiveAEAD(passphrase string, hdr encHeader) (cipher.AEAD, error) {
	master := argon2.IDKey([]byte(passphrase), hdr.salt[:], hdr.time, hdr.memKiB, hdr.threads, 32)
	kdf := hkdf.New(sha256.New, master, hdr.salt[:], []byte(hkdfInfo))
	var key [32]byte
	if _, err := io.ReadFull(kdf, key[:]); err != nil {
		return nil, fmt.Errorf("backup: hkdf derive: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func writeEncHeader(dst io.Writer, hdr encHeader) error {
	var buf [headerSize]byte
	copy(buf[0:10], encMagic)
	buf[10] = encVersion
	buf[11] = encKDFArgon2
	binary.BigEndian.PutUint32(buf[12:16], hdr.chunkSize)
	copy(buf[16:32], hdr.salt[:])
	copy(buf[32:44], hdr.baseNonce[:])
	binary.BigEndian.PutUint32(buf[44:48], hdr.time)
	binary.BigEndian.PutUint32(buf[48:52], hdr.memKiB)
	buf[52] = hdr.threads
	_, err := dst.Write(buf[:])
	return err
}

func readEncHeader(src io.Reader) (encHeader, error) {
	var buf [headerSize]byte
	if _, err := io.ReadFull(src, buf[:]); err != nil {
		return encHeader{}, fmt.Errorf("backup: read encrypted header: %w", err)
	}
	if string(buf[0:10]) != encMagic || buf[10] != encVersion || buf[11] != encKDFArgon2 {
		return encHeader{}, errors.New("backup: invalid encrypted archive header")
	}
	var hdr encHeader
	hdr.chunkSize = binary.BigEndian.Uint32(buf[12:16])
	copy(hdr.salt[:], buf[16:32])
	copy(hdr.baseNonce[:], buf[32:44])
	hdr.time = binary.BigEndian.Uint32(buf[44:48])
	hdr.memKiB = binary.BigEndian.Uint32(buf[48:52])
	hdr.threads = buf[52]
	if !validEncParams(hdr) {
		return encHeader{}, errors.New("backup: invalid encrypted archive parameters")
	}
	return hdr, nil
}

func validEncParams(hdr encHeader) bool {
	return hdr.chunkSize > 0 && hdr.chunkSize <= 16*1024*1024 &&
		hdr.time > 0 && hdr.time <= 64 &&
		hdr.memKiB >= 1024 && hdr.memKiB <= 1024*1024 &&
		hdr.threads > 0 && hdr.threads <= 32
}

func chunkNonceAndAAD(baseNonce [12]byte, idx uint64, final bool) ([12]byte, [19]byte) {
	nonce := baseNonce
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], idx)
	for i := range 8 {
		nonce[4+i] ^= ctr[i]
	}
	var aad [19]byte
	copy(aad[0:10], encMagic)
	if final {
		aad[10] = 1
	}
	binary.BigEndian.PutUint64(aad[11:19], idx)
	return nonce, aad
}

func writeEncryptedChunks(dst io.Writer, src io.Reader, aead cipher.AEAD, hdr encHeader) (int64, error) {
	br := bufio.NewReaderSize(src, int(hdr.chunkSize))
	plain := make([]byte, hdr.chunkSize)
	var total int64
	for idx := uint64(0); ; idx++ {
		chunkPlain, final, err := readNextPlainChunk(br, plain)
		if err != nil {
			return total, err
		}
		written, wErr := emitEncryptedChunk(dst, aead, hdr.baseNonce, idx, final, chunkPlain)
		total += written
		if wErr != nil || final {
			return total, wErr
		}
	}
}

func readNextPlainChunk(br *bufio.Reader, buf []byte) ([]byte, bool, error) {
	n, err := io.ReadFull(br, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return buf[:n], true, nil
	}
	if err != nil {
		return nil, false, err
	}
	_, pErr := br.Peek(1)
	if errors.Is(pErr, io.EOF) {
		return buf[:n], true, nil
	}
	if pErr != nil {
		return nil, false, pErr
	}
	return buf[:n], false, nil
}

func emitEncryptedChunk(dst io.Writer, aead cipher.AEAD, baseNonce [12]byte, idx uint64, final bool, plain []byte) (int64, error) {
	nonce, aad := chunkNonceAndAAD(baseNonce, idx, final)
	sealed := aead.Seal(nil, nonce[:], plain, aad[:])
	var recHdr [5]byte
	if final {
		recHdr[0] = 1
	}
	// #nosec G115 -- sealed chunk size <= 16MiB+tag fits uint32
	binary.BigEndian.PutUint32(recHdr[1:5], uint32(len(sealed)))
	if _, err := dst.Write(recHdr[:]); err != nil {
		return 0, err
	}
	if _, err := dst.Write(sealed); err != nil {
		return int64(len(recHdr)), err
	}
	return int64(len(recHdr) + len(sealed)), nil
}

func readDecryptedChunks(dst io.Writer, src io.Reader, aead cipher.AEAD, hdr encHeader) error {
	maxFrame := int(hdr.chunkSize) + aead.Overhead()
	buf := make([]byte, maxFrame)
	for idx := uint64(0); ; idx++ {
		var recHdr [5]byte
		if _, err := io.ReadFull(src, recHdr[:]); err != nil {
			return fmt.Errorf("backup: truncated encrypted stream at chunk %d: %w", idx, err)
		}
		final := recHdr[0] == 1
		cLen := int(binary.BigEndian.Uint32(recHdr[1:5]))
		if cLen < aead.Overhead() || cLen > maxFrame {
			return fmt.Errorf("backup: invalid encrypted chunk length %d", cLen)
		}
		if _, err := io.ReadFull(src, buf[:cLen]); err != nil {
			return fmt.Errorf("backup: truncated encrypted payload at chunk %d: %w", idx, err)
		}
		nonce, aad := chunkNonceAndAAD(hdr.baseNonce, idx, final)
		plain, err := aead.Open(nil, nonce[:], buf[:cLen], aad[:])
		if err != nil {
			return fmt.Errorf("backup: decrypt/authenticate chunk %d: %w", idx, err)
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		if final {
			return verifyStreamEOF(src)
		}
	}
}

func verifyStreamEOF(src io.Reader) error {
	var extra [1]byte
	n, err := src.Read(extra[:])
	if n > 0 || !errors.Is(err, io.EOF) {
		return errors.New("backup: unexpected trailing data after final encrypted chunk")
	}
	return nil
}
