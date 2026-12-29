package backup

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	fxpInit    byte = 1
	fxpVersion byte = 2
	fxpOpen    byte = 3
	fxpClose   byte = 4
	fxpRead    byte = 5
	fxpWrite   byte = 6
	fxpStat    byte = 17
	fxpOpendir byte = 11
	fxpReaddir byte = 12
	fxpRemove  byte = 13
	fxpMkdir   byte = 14
	fxpRename  byte = 18
	fxpStatus  byte = 101
	fxpHandle  byte = 102
	fxpData    byte = 103
	fxpName    byte = 104
	fxpAttrs   byte = 105

	fxfRead  uint32 = 0x00000001
	fxfWrite uint32 = 0x00000002
	fxfCreat uint32 = 0x00000008
	fxfTrunc uint32 = 0x00000010

	fxStatusOK         uint32 = 0
	fxStatusEOF        uint32 = 1
	fxStatusNoSuchFile uint32 = 2

	sftpVersion3 uint32 = 3
	sftpChunk    int    = 32768
)

type sftpStore struct {
	host          string
	port          int
	user          string
	basePath      string
	hostKey       ssh.PublicKey
	authMethods   []ssh.AuthMethod
	allowInternal bool
}

func newSFTPStore(t directory.BackupTarget) (*sftpStore, error) {
	host := strings.TrimSpace(t.SFTPHost)
	user := strings.TrimSpace(t.SFTPUser)
	if host == "" || user == "" {
		return nil, errors.New("backup: sftp host and user are required")
	}
	pub, err := parsePinnedHostKey(t.SFTPHostKey)
	if err != nil {
		return nil, err
	}
	auths, err := buildSSHAuthMethods(t.SFTPPrivateKey, t.SFTPPassword)
	if err != nil {
		return nil, err
	}
	port := t.SFTPPort
	if port <= 0 {
		port = 22
	}
	base := path.Clean("/" + strings.Trim(strings.TrimSpace(t.SFTPPath), "/"))
	return &sftpStore{
		host:          host,
		port:          port,
		user:          user,
		basePath:      base,
		hostKey:       pub,
		authMethods:   auths,
		allowInternal: t.AllowInternal,
	}, nil
}

func parsePinnedHostKey(raw string) (ssh.PublicKey, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return nil, errors.New("backup: sftp_host_key pinning is required (RFC 4251)")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err == nil {
		return pub, nil
	}
	// Accept OpenSSH known_hosts lines starting with hostname or [host]:port.
	fields := strings.Fields(line)
	if len(fields) >= 3 {
		pub2, _, _, _, err2 := ssh.ParseAuthorizedKey([]byte(strings.Join(fields[1:], " ")))
		if err2 == nil {
			return pub2, nil
		}
	}
	return nil, fmt.Errorf("backup: invalid sftp_host_key: %w", err)
}

func buildSSHAuthMethods(privPEM, password string) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod
	if strings.TrimSpace(privPEM) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(privPEM))
		if err != nil {
			return nil, fmt.Errorf("backup: parse sftp private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if password != "" {
		auths = append(auths, ssh.Password(password))
	}
	if len(auths) == 0 {
		return nil, errors.New("backup: sftp requires private key or password")
	}
	return auths, nil
}

type sftpClient struct {
	sshConn *ssh.Client
	sess    *ssh.Session
	w       io.WriteCloser
	r       io.Reader
	mu      sync.Mutex
	nextID  uint32
}

func (s *sftpStore) dial(ctx context.Context) (*sftpClient, error) {
	addr := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	conn, err := ssrfguard.GuardedDial(s.allowInternal)(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("backup: sftp dial %s: %w", addr, err)
	}
	cfg := &ssh.ClientConfig{
		User:            s.user,
		Auth:            s.authMethods,
		HostKeyCallback: ssh.FixedHostKey(s.hostKey),
		Timeout:         15 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		closeBodyQuiet(conn)
		return nil, fmt.Errorf("backup: ssh handshake: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	return openSFTPSubsystem(client)
}

func openSFTPSubsystem(client *ssh.Client) (*sftpClient, error) {
	sess, err := client.NewSession()
	if err != nil {
		closeBodyQuiet(client)
		return nil, err
	}
	in, err := sess.StdinPipe()
	if err != nil {
		closeBodyQuiet(sess)
		closeBodyQuiet(client)
		return nil, err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		closeBodyQuiet(sess)
		closeBodyQuiet(client)
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		closeBodyQuiet(sess)
		closeBodyQuiet(client)
		return nil, fmt.Errorf("backup: request sftp subsystem: %w", err)
	}
	sc := &sftpClient{sshConn: client, sess: sess, w: in, r: out}
	if err := sc.handshake(); err != nil {
		sc.Close()
		return nil, err
	}
	return sc, nil
}

func (c *sftpClient) Close() {
	closeBodyQuiet(c.w)
	closeBodyQuiet(c.sess)
	closeBodyQuiet(c.sshConn)
}

func (c *sftpClient) handshake() error {
	var pkt [5]byte
	pkt[0] = fxpInit
	binary.BigEndian.PutUint32(pkt[1:5], sftpVersion3)
	if err := c.writePacket(pkt[:]); err != nil {
		return err
	}
	ptype, body, err := c.readPacket()
	if err != nil {
		return err
	}
	if ptype != fxpVersion || len(body) < 4 {
		return fmt.Errorf("backup: unexpected sftp init reply type %d", ptype)
	}
	return nil
}

func (c *sftpClient) writePacket(payload []byte) error {
	var hdr [4]byte
	// #nosec G115 -- packet size bounded by sftpChunk
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := c.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := c.w.Write(payload)
	return err
}

func (c *sftpClient) readPacket() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	sz := binary.BigEndian.Uint32(hdr[:])
	if sz == 0 || sz > 4*1024*1024 {
		return 0, nil, fmt.Errorf("backup: invalid sftp packet size %d", sz)
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func (c *sftpClient) nextReqID() uint32 {
	c.nextID++
	return c.nextID
}

func (c *sftpClient) roundTrip(ptype byte, body []byte) (byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.nextReqID()
	pkt := make([]byte, 5+len(body))
	pkt[0] = ptype
	binary.BigEndian.PutUint32(pkt[1:5], id)
	copy(pkt[5:], body)
	if err := c.writePacket(pkt); err != nil {
		return 0, nil, err
	}
	rtype, rbody, err := c.readPacket()
	if err != nil {
		return 0, nil, err
	}
	if len(rbody) < 4 || binary.BigEndian.Uint32(rbody[:4]) != id {
		return 0, nil, errors.New("backup: mismatched sftp response id")
	}
	return rtype, rbody[4:], nil
}

func (s *sftpStore) fullRemotePath(key string) (string, error) {
	clean, err := SanitizeKey(key)
	if err != nil {
		return "", err
	}
	if s.basePath == "/" {
		return "/" + clean, nil
	}
	return path.Clean(s.basePath + "/" + clean), nil
}

func (s *sftpStore) Test(ctx context.Context) error {
	sc, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	if err := sc.mkdirAll(s.basePath); err != nil {
		return fmt.Errorf("backup: sftp mkdir %s: %w", s.basePath, err)
	}
	probe := path.Join(s.basePath, ".hermex-probe")
	if err := sc.writeBytes(probe, []byte("ok\n")); err != nil {
		return fmt.Errorf("backup: sftp write probe: %w", err)
	}
	return sc.remove(probe)
}

func (s *sftpStore) PutFile(ctx context.Context, key, localPath string) error {
	remotePath, err := s.fullRemotePath(key)
	if err != nil {
		return err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	if err := sc.mkdirAll(path.Dir(remotePath)); err != nil {
		return err
	}
	// #nosec G304 -- caller-staged local artifact
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	tmpPath := remotePath + ".tmp"
	if err := sc.uploadStream(tmpPath, f); err != nil {
		return errors.Join(err, sc.remove(tmpPath))
	}
	return sc.rename(tmpPath, remotePath)
}

func (s *sftpStore) GetFile(ctx context.Context, key, localPath string) error {
	remotePath, err := s.fullRemotePath(key)
	if err != nil {
		return err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	handle, err := sc.open(remotePath, fxfRead)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := sc.closeHandle(handle); cErr != nil {
			return
		}
	}()
	if err := os.MkdirAll(filepathDir(localPath), 0o750); err != nil {
		return err
	}
	return atomicfile.WriteFunc(localPath, 0o600, func(w io.Writer) error {
		return sc.downloadHandle(handle, w)
	})
}

func (s *sftpStore) Head(ctx context.Context, key string) (RemoteObject, bool, error) {
	remotePath, err := s.fullRemotePath(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return RemoteObject{}, false, err
	}
	defer sc.Close()
	sz, mtime, ok, err := sc.stat(remotePath)
	if err != nil || !ok {
		return RemoteObject{}, ok, err
	}
	clean, err := SanitizeKey(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	return RemoteObject{Key: clean, SizeBytes: sz, LastModified: time.Unix(mtime, 0).UTC()}, true, nil
}

func (s *sftpStore) List(ctx context.Context, prefix string) ([]RemoteObject, error) {
	sc, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer sc.Close()
	trimPref := strings.Trim(strings.TrimSpace(prefix), "/")
	var out []RemoteObject
	if err := sc.walkTree(s.basePath, "", trimPref, &out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *sftpStore) Delete(ctx context.Context, key string) error {
	remotePath, err := s.fullRemotePath(key)
	if err != nil {
		return err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer sc.Close()
	err = sc.remove(remotePath)
	if errors.Is(err, errSFTPNotFound) {
		return nil
	}
	return err
}

var errSFTPNotFound = errors.New("backup: sftp file not found")

func appendSFTPString(dst []byte, s string) []byte {
	var lb [4]byte
	// #nosec G115 -- string length fits uint32
	binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
	dst = append(dst, lb[:]...)
	return append(dst, s...)
}

func readSFTPString(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, errors.New("backup: short sftp string")
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || len(b) < 4+n {
		return "", nil, errors.New("backup: truncated sftp string")
	}
	return string(b[4 : 4+n]), b[4+n:], nil
}

func parseSFTPStatus(body []byte) error {
	if len(body) < 4 {
		return errors.New("backup: invalid sftp status packet")
	}
	code := binary.BigEndian.Uint32(body[:4])
	if code == fxStatusOK {
		return nil
	}
	if code == fxStatusEOF {
		return io.EOF
	}
	if code == fxStatusNoSuchFile {
		return errSFTPNotFound
	}
	msg, _, err := readSFTPString(body[4:])
	if err != nil || msg == "" {
		msg = fmt.Sprintf("status code %d", code)
	}
	return fmt.Errorf("backup: sftp error: %s", msg)
}

func (c *sftpClient) mkdirAll(dir string) error {
	clean := path.Clean(dir)
	if clean == "." || clean == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	var cur strings.Builder
	for _, seg := range parts {
		cur.WriteString("/" + seg)
		_, _, ok, err := c.stat(cur.String())
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		var b []byte
		b = appendSFTPString(b, cur.String())
		b = append(b, 0, 0, 0, 0) // empty attrs
		rtype, rbody, err := c.roundTrip(fxpMkdir, b)
		if err != nil {
			return err
		}
		if rtype == fxpStatus {
			if sErr := parseSFTPStatus(rbody); sErr != nil {
				return sErr
			}
		}
	}
	return nil
}

func (c *sftpClient) stat(remotePath string) (size, mtime int64, ok bool, err error) {
	rtype, rbody, err := c.roundTrip(fxpStat, appendSFTPString(nil, remotePath))
	if err != nil {
		return 0, 0, false, err
	}
	if rtype == fxpStatus {
		sErr := parseSFTPStatus(rbody)
		if errors.Is(sErr, errSFTPNotFound) {
			return 0, 0, false, nil
		}
		return 0, 0, false, sErr
	}
	if rtype != fxpAttrs {
		return 0, 0, false, fmt.Errorf("backup: sftp unexpected stat reply %d", rtype)
	}
	sz, mt, _, _, _ := parseSFTPAttrs(rbody)
	return sz, mt, true, nil
}

func parseSFTPAttrs(b []byte) (size, mtime int64, isDir bool, rest []byte, ok bool) {
	if len(b) < 4 {
		return 0, 0, false, b, false
	}
	flags := binary.BigEndian.Uint32(b[:4])
	pos := b[4:]
	size, pos = consumeSFTPAttrSize(flags, pos)
	pos = consumeSFTPAttrUIDGID(flags, pos)
	isDir, pos = consumeSFTPAttrPerms(flags, pos)
	mtime, pos = consumeSFTPAttrTime(flags, pos)
	if flags&0x80000000 != 0 {
		pos = skipSFTPExtendedAttrs(pos)
	}
	return size, mtime, isDir, pos, true
}

func consumeSFTPAttrSize(flags uint32, pos []byte) (int64, []byte) {
	if flags&0x01 == 0 || len(pos) < 8 {
		return 0, pos
	}
	// #nosec G115 -- file sizes stay within int64 range
	return int64(binary.BigEndian.Uint64(pos[:8])), pos[8:]
}

func consumeSFTPAttrUIDGID(flags uint32, pos []byte) []byte {
	if flags&0x02 == 0 || len(pos) < 8 {
		return pos
	}
	return pos[8:]
}

func consumeSFTPAttrPerms(flags uint32, pos []byte) (bool, []byte) {
	if flags&0x04 == 0 || len(pos) < 4 {
		return false, pos
	}
	mode := binary.BigEndian.Uint32(pos[:4])
	return mode&0o170000 == 0o040000, pos[4:]
}

func consumeSFTPAttrTime(flags uint32, pos []byte) (int64, []byte) {
	if flags&0x08 == 0 || len(pos) < 8 {
		return 0, pos
	}
	return int64(binary.BigEndian.Uint32(pos[4:8])), pos[8:]
}

func skipSFTPExtendedAttrs(pos []byte) []byte {
	if len(pos) < 4 {
		return nil
	}
	n := int(binary.BigEndian.Uint32(pos[:4]))
	pos = pos[4:]
	for range n {
		_, p2, e1 := readSFTPString(pos)
		_, p3, e2 := readSFTPString(p2)
		if e1 != nil || e2 != nil {
			return nil
		}
		pos = p3
	}
	return pos
}

func (c *sftpClient) open(remotePath string, flags uint32) ([]byte, error) {
	var b []byte
	b = appendSFTPString(b, remotePath)
	var fb [4]byte
	binary.BigEndian.PutUint32(fb[:], flags)
	b = append(b, fb[:]...)
	b = append(b, 0, 0, 0, 0) // attrs
	rtype, rbody, err := c.roundTrip(fxpOpen, b)
	if err != nil {
		return nil, err
	}
	if rtype == fxpStatus {
		return nil, parseSFTPStatus(rbody)
	}
	h, _, err := readSFTPString(rbody)
	if err != nil {
		return nil, err
	}
	return []byte(h), nil
}

func (c *sftpClient) closeHandle(handle []byte) error {
	rtype, rbody, err := c.roundTrip(fxpClose, appendSFTPString(nil, string(handle)))
	if err != nil {
		return err
	}
	if rtype == fxpStatus {
		return parseSFTPStatus(rbody)
	}
	return nil
}

func (c *sftpClient) writeBytes(remotePath string, data []byte) error {
	return c.uploadStream(remotePath, bytes.NewReader(data))
}

func (c *sftpClient) uploadStream(remotePath string, r io.Reader) error {
	h, err := c.open(remotePath, fxfWrite|fxfCreat|fxfTrunc)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := c.closeHandle(h); cErr != nil {
			return
		}
	}()
	buf := make([]byte, sftpChunk)
	var off uint64
	for {
		n, rErr := r.Read(buf)
		if n > 0 {
			if wErr := c.writeChunk(h, off, buf[:n]); wErr != nil {
				return wErr
			}
			off += uint64(n)
		}
		if errors.Is(rErr, io.EOF) {
			return nil
		}
		if rErr != nil {
			return rErr
		}
	}
}

func (c *sftpClient) writeChunk(handle []byte, off uint64, chunk []byte) error {
	var b []byte
	b = appendSFTPString(b, string(handle))
	var ob [8]byte
	binary.BigEndian.PutUint64(ob[:], off)
	b = append(b, ob[:]...)
	b = appendSFTPString(b, string(chunk))
	rtype, rbody, err := c.roundTrip(fxpWrite, b)
	if err != nil {
		return err
	}
	if rtype == fxpStatus {
		return parseSFTPStatus(rbody)
	}
	return nil
}

func (c *sftpClient) downloadHandle(handle []byte, w io.Writer) error {
	var off uint64
	for {
		chunk, err := c.readChunk(handle, off, uint32(sftpChunk))
		if len(chunk) > 0 {
			if _, wErr := w.Write(chunk); wErr != nil {
				return wErr
			}
			off += uint64(len(chunk))
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (c *sftpClient) readChunk(handle []byte, off uint64, maxLen uint32) ([]byte, error) {
	var b []byte
	b = appendSFTPString(b, string(handle))
	var tail [12]byte
	binary.BigEndian.PutUint64(tail[:8], off)
	binary.BigEndian.PutUint32(tail[8:12], maxLen)
	b = append(b, tail[:]...)
	rtype, rbody, err := c.roundTrip(fxpRead, b)
	if err != nil {
		return nil, err
	}
	if rtype == fxpStatus {
		return nil, parseSFTPStatus(rbody)
	}
	if rtype != fxpData {
		return nil, fmt.Errorf("backup: sftp unexpected read reply %d", rtype)
	}
	data, _, err := readSFTPString(rbody)
	return []byte(data), err
}

func (c *sftpClient) rename(oldPath, newPath string) error {
	var b []byte
	b = appendSFTPString(b, oldPath)
	b = appendSFTPString(b, newPath)
	rtype, rbody, err := c.roundTrip(fxpRename, b)
	if err == nil && rtype == fxpStatus && parseSFTPStatus(rbody) == nil {
		return nil
	}
	if rmErr := c.remove(newPath); rmErr != nil && !errors.Is(rmErr, errSFTPNotFound) {
		return rmErr
	}
	rtype, rbody, err = c.roundTrip(fxpRename, b)
	if err != nil {
		return err
	}
	if rtype == fxpStatus {
		return parseSFTPStatus(rbody)
	}
	return nil
}

func (c *sftpClient) remove(remotePath string) error {
	rtype, rbody, err := c.roundTrip(fxpRemove, appendSFTPString(nil, remotePath))
	if err != nil {
		return err
	}
	if rtype == fxpStatus {
		return parseSFTPStatus(rbody)
	}
	return nil
}

type sftpDirEntry struct {
	name  string
	size  int64
	mtime int64
	isDir bool
}

func (c *sftpClient) readDirAll(dir string) ([]sftpDirEntry, error) {
	rtype, rbody, err := c.roundTrip(fxpOpendir, appendSFTPString(nil, dir))
	if err != nil {
		return nil, err
	}
	if rtype == fxpStatus {
		sErr := parseSFTPStatus(rbody)
		if errors.Is(sErr, errSFTPNotFound) {
			return nil, nil
		}
		return nil, sErr
	}
	hStr, _, err := readSFTPString(rbody)
	if err != nil {
		return nil, err
	}
	h := []byte(hStr)
	defer func() {
		if cErr := c.closeHandle(h); cErr != nil {
			return
		}
	}()
	return c.collectDirEntries(h)
}

func (c *sftpClient) collectDirEntries(h []byte) ([]sftpDirEntry, error) {
	var out []sftpDirEntry
	for {
		rtype, rbody, err := c.roundTrip(fxpReaddir, appendSFTPString(nil, string(h)))
		if err != nil {
			return nil, err
		}
		if rtype == fxpStatus {
			sErr := parseSFTPStatus(rbody)
			if errors.Is(sErr, io.EOF) {
				return out, nil
			}
			return nil, sErr
		}
		if rtype != fxpName {
			return nil, fmt.Errorf("backup: unexpected readdir reply %d", rtype)
		}
		entries, pErr := parseSFTPNameEntries(rbody)
		if pErr != nil {
			return nil, pErr
		}
		out = append(out, entries...)
	}
}

func parseSFTPNameEntries(b []byte) ([]sftpDirEntry, error) {
	if len(b) < 4 {
		return nil, errors.New("backup: short sftp name packet")
	}
	cnt := int(binary.BigEndian.Uint32(b[:4]))
	pos := b[4:]
	var out []sftpDirEntry
	for range cnt {
		shortName, p1, err := readSFTPString(pos)
		if err != nil {
			return nil, err
		}
		_, p2, err := readSFTPString(p1)
		if err != nil {
			return nil, err
		}
		sz, mt, isDir, rest, _ := parseSFTPAttrs(p2)
		pos = rest
		if shortName != "." && shortName != ".." {
			out = append(out, sftpDirEntry{name: shortName, size: sz, mtime: mt, isDir: isDir})
		}
	}
	return out, nil
}

func (c *sftpClient) walkTree(absDir, relPrefix, filterPrefix string, out *[]RemoteObject) error {
	entries, err := c.readDirAll(absDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.name, ".tmp") || strings.HasPrefix(e.name, ".") {
			continue
		}
		rel := e.name
		if relPrefix != "" {
			rel = relPrefix + "/" + e.name
		}
		full := path.Join(absDir, e.name)
		if e.isDir {
			if err := c.walkTree(full, rel, filterPrefix, out); err != nil {
				return err
			}
			continue
		}
		if filterPrefix != "" && !strings.HasPrefix(rel, filterPrefix) {
			continue
		}
		*out = append(*out, RemoteObject{Key: rel, SizeBytes: e.size, LastModified: time.Unix(e.mtime, 0).UTC()})
	}
	return nil
}

// ComputeSSHHostKeyLine formats an ssh.PublicKey into an authorized_keys string for tests and docs.
func ComputeSSHHostKeyLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}
