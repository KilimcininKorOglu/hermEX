package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"hermex/internal/directory"
)

type memSFTPServer struct {
	root   string
	host   string
	port   int
	pubKey ssh.PublicKey
	ln     net.Listener
	wg     sync.WaitGroup
}

func startMemSFTPServer(t *testing.T, wantUser, wantPass string) *memSFTPServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &memSFTPServer{
		root:   t.TempDir(),
		host:   host,
		port:   port,
		pubKey: signer.PublicKey(),
		ln:     ln,
	}
	srv.wg.Add(1)
	go srv.acceptLoop(cfg)
	t.Cleanup(func() {
		closeBodyQuiet(srv.ln)
		srv.wg.Wait()
	})
	return srv
}

func (m *memSFTPServer) acceptLoop(cfg *ssh.ServerConfig) {
	defer m.wg.Done()
	for {
		nc, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.serveConn(nc, cfg)
	}
}

func (m *memSFTPServer) serveConn(nc net.Conn, cfg *ssh.ServerConfig) {
	defer closeBodyQuiet(nc)
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer closeBodyQuiet(sc)
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			if rErr := newChan.Reject(ssh.UnknownChannelType, "unsupported"); rErr != nil {
				return
			}
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			return
		}
		go m.serveSession(ch, chReqs)
	}
}

func (m *memSFTPServer) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer closeBodyQuiet(ch)
	for req := range reqs {
		if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
			if req.WantReply {
				if err := req.Reply(true, nil); err != nil {
					return
				}
			}
			m.serveSFTP(ch)
			return
		}
		if req.WantReply {
			if err := req.Reply(false, nil); err != nil {
				return
			}
		}
	}
}

type mockSFTPSession struct {
	root    string
	ch      ssh.Channel
	files   map[string]*os.File
	dirs    map[string][]os.DirEntry
	nextHID int
}

func (m *memSFTPServer) serveSFTP(ch ssh.Channel) {
	ms := &mockSFTPSession{
		root:  m.root,
		ch:    ch,
		files: make(map[string]*os.File),
		dirs:  make(map[string][]os.DirEntry),
	}
	for {
		ptype, body, err := readRawSFTPPacket(ch)
		if err != nil {
			return
		}
		if ptype == fxpInit {
			var rep [5]byte
			rep[0] = fxpVersion
			binary.BigEndian.PutUint32(rep[1:5], sftpVersion3)
			if err := writeRawSFTPPacket(ch, rep[:]); err != nil {
				return
			}
			continue
		}
		if len(body) < 4 {
			return
		}
		id := binary.BigEndian.Uint32(body[:4])
		if err := ms.dispatch(ptype, id, body[4:]); err != nil {
			return
		}
	}
}

func (ms *mockSFTPSession) dispatch(ptype byte, id uint32, body []byte) error {
	handlers := map[byte]func(uint32, []byte) error{
		fxpMkdir:   ms.handleMkdir,
		fxpStat:    ms.handleStat,
		fxpOpen:    ms.handleOpen,
		fxpRead:    ms.handleRead,
		fxpWrite:   ms.handleWrite,
		fxpClose:   ms.handleClose,
		fxpOpendir: ms.handleOpendir,
		fxpReaddir: ms.handleReaddir,
		fxpRemove:  ms.handleRemove,
		fxpRename:  ms.handleRename,
	}
	if fn, ok := handlers[ptype]; ok {
		return fn(id, body)
	}
	return ms.replyStatus(id, 8, "unsupported")
}

func (ms *mockSFTPSession) handleMkdir(id uint32, body []byte) error {
	p, _, err := readSFTPString(body)
	if err != nil {
		return ms.replyStatus(id, 4, err.Error())
	}
	if mErr := os.MkdirAll(ms.realPath(p), 0o750); mErr != nil {
		return ms.replyStatus(id, 4, mErr.Error())
	}
	return ms.replyStatus(id, fxStatusOK, "")
}

func (ms *mockSFTPSession) handleRemove(id uint32, body []byte) error {
	p, _, rErr := readSFTPString(body)
	if rErr != nil {
		return ms.replyStatus(id, 4, rErr.Error())
	}
	if err := os.Remove(ms.realPath(p)); err != nil {
		if os.IsNotExist(err) {
			return ms.replyStatus(id, fxStatusNoSuchFile, "missing")
		}
		return ms.replyStatus(id, 4, err.Error())
	}
	return ms.replyStatus(id, fxStatusOK, "")
}

func (ms *mockSFTPSession) handleRename(id uint32, body []byte) error {
	o, rest, oErr := readSFTPString(body)
	n, _, nErr := readSFTPString(rest)
	if oErr != nil || nErr != nil {
		return ms.replyStatus(id, 4, "bad rename")
	}
	if rErr := os.Rename(ms.realPath(o), ms.realPath(n)); rErr != nil {
		return ms.replyStatus(id, 4, rErr.Error())
	}
	return ms.replyStatus(id, fxStatusOK, "")
}

func (ms *mockSFTPSession) realPath(p string) string {
	clean := path.Clean("/" + p)
	return filepath.Join(ms.root, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
}

func (ms *mockSFTPSession) replyStatus(id, code uint32, msg string) error {
	var b []byte
	b = append(b, fxpStatus)
	var hb [8]byte
	binary.BigEndian.PutUint32(hb[0:4], id)
	binary.BigEndian.PutUint32(hb[4:8], code)
	b = append(b, hb[:]...)
	b = appendSFTPString(b, msg)
	b = appendSFTPString(b, "en")
	return writeRawSFTPPacket(ms.ch, b)
}

func (ms *mockSFTPSession) handleStat(id uint32, body []byte) error {
	p, _, err := readSFTPString(body)
	if err != nil {
		return ms.replyStatus(id, 4, err.Error())
	}
	info, sErr := os.Stat(ms.realPath(p))
	if sErr != nil {
		if os.IsNotExist(sErr) {
			return ms.replyStatus(id, fxStatusNoSuchFile, "missing")
		}
		return ms.replyStatus(id, 4, sErr.Error())
	}
	var b []byte
	b = append(b, fxpAttrs)
	var idb [4]byte
	binary.BigEndian.PutUint32(idb[:], id)
	b = append(b, idb[:]...)
	b = appendMockAttrs(b, info)
	return writeRawSFTPPacket(ms.ch, b)
}

func (ms *mockSFTPSession) handleOpen(id uint32, body []byte) error {
	p, rest, err := readSFTPString(body)
	if err != nil {
		return ms.replyStatus(id, 4, err.Error())
	}
	flags := binary.BigEndian.Uint32(rest[:4])
	mode := os.O_RDONLY
	if flags&fxfWrite != 0 {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	// #nosec G304 -- test mock resolves paths inside t.TempDir()
	f, oErr := os.OpenFile(ms.realPath(p), mode, 0o600)
	if oErr != nil {
		return ms.replyStatus(id, fxStatusNoSuchFile, oErr.Error())
	}
	ms.nextHID++
	hid := strconv.Itoa(ms.nextHID)
	ms.files[hid] = f
	return ms.replyHandle(id, hid)
}

func (ms *mockSFTPSession) handleRead(id uint32, body []byte) error {
	hid, rest, err := readSFTPString(body)
	if err != nil {
		return ms.replyStatus(id, 4, err.Error())
	}
	off := int64(binary.BigEndian.Uint64(rest[:8]))
	ln := int(binary.BigEndian.Uint32(rest[8:12]))
	f, ok := ms.files[hid]
	if !ok {
		return ms.replyStatus(id, 4, "bad handle")
	}
	buf := make([]byte, ln)
	n, rErr := f.ReadAt(buf, off)
	if n > 0 {
		var b []byte
		b = append(b, fxpData)
		var idb [4]byte
		binary.BigEndian.PutUint32(idb[:], id)
		b = append(b, idb[:]...)
		b = appendSFTPString(b, string(buf[:n]))
		return writeRawSFTPPacket(ms.ch, b)
	}
	if rErr == io.EOF {
		return ms.replyStatus(id, fxStatusEOF, "eof")
	}
	return ms.replyStatus(id, 4, rErr.Error())
}

func (ms *mockSFTPSession) handleWrite(id uint32, body []byte) error {
	hid, rest, err := readSFTPString(body)
	if err != nil {
		return ms.replyStatus(id, 4, err.Error())
	}
	off := int64(binary.BigEndian.Uint64(rest[:8]))
	data, _, dErr := readSFTPString(rest[8:])
	if dErr != nil {
		return ms.replyStatus(id, 4, dErr.Error())
	}
	f, ok := ms.files[hid]
	if !ok {
		return ms.replyStatus(id, 4, "bad handle")
	}
	if _, wErr := f.WriteAt([]byte(data), off); wErr != nil {
		return ms.replyStatus(id, 4, wErr.Error())
	}
	return ms.replyStatus(id, fxStatusOK, "")
}

func (ms *mockSFTPSession) handleClose(id uint32, body []byte) error {
	hid, _, cErr := readSFTPString(body)
	if cErr != nil {
		return ms.replyStatus(id, 4, cErr.Error())
	}
	if f, ok := ms.files[hid]; ok {
		closeBodyQuiet(f)
		delete(ms.files, hid)
	}
	delete(ms.dirs, hid)
	return ms.replyStatus(id, fxStatusOK, "")
}

func (ms *mockSFTPSession) handleOpendir(id uint32, body []byte) error {
	p, _, pErr := readSFTPString(body)
	if pErr != nil {
		return ms.replyStatus(id, 4, pErr.Error())
	}
	entries, err := os.ReadDir(ms.realPath(p))
	if err != nil {
		return ms.replyStatus(id, fxStatusNoSuchFile, err.Error())
	}
	ms.nextHID++
	hid := strconv.Itoa(ms.nextHID)
	ms.dirs[hid] = entries
	return ms.replyHandle(id, hid)
}

func (ms *mockSFTPSession) handleReaddir(id uint32, body []byte) error {
	hid, _, hErr := readSFTPString(body)
	if hErr != nil {
		return ms.replyStatus(id, 4, hErr.Error())
	}
	entries, ok := ms.dirs[hid]
	if !ok || len(entries) == 0 {
		return ms.replyStatus(id, fxStatusEOF, "eof")
	}
	ms.dirs[hid] = nil
	var b []byte
	b = append(b, fxpName)
	var hb [8]byte
	binary.BigEndian.PutUint32(hb[0:4], id)
	binary.BigEndian.PutUint32(hb[4:8], uint32(len(entries)))
	b = append(b, hb[:]...)
	for _, e := range entries {
		info, iErr := e.Info()
		if iErr != nil {
			info = nil
		}
		b = appendSFTPString(b, e.Name())
		b = appendSFTPString(b, e.Name())
		b = appendMockAttrs(b, info)
	}
	return writeRawSFTPPacket(ms.ch, b)
}

func (ms *mockSFTPSession) replyHandle(id uint32, hid string) error {
	var b []byte
	b = append(b, fxpHandle)
	var idb [4]byte
	binary.BigEndian.PutUint32(idb[:], id)
	b = append(b, idb[:]...)
	b = appendSFTPString(b, hid)
	return writeRawSFTPPacket(ms.ch, b)
}

func appendMockAttrs(dst []byte, info os.FileInfo) []byte {
	var fb [4]byte
	if info == nil {
		return append(dst, fb[:]...)
	}
	binary.BigEndian.PutUint32(fb[:], 0x01|0x04|0x08)
	dst = append(dst, fb[:]...)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], uint64(info.Size()))
	dst = append(dst, sb[:]...)
	var mb [4]byte
	perm := uint32(0o100600)
	if info.IsDir() {
		perm = 0o040750
	}
	binary.BigEndian.PutUint32(mb[:], perm)
	dst = append(dst, mb[:]...)
	var tb [8]byte
	mt := uint32(info.ModTime().Unix())
	binary.BigEndian.PutUint32(tb[0:4], mt)
	binary.BigEndian.PutUint32(tb[4:8], mt)
	return append(dst, tb[:]...)
}

func readRawSFTPPacket(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func writeRawSFTPPacket(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func TestSFTPStoreHostKeyPinningAndTransfer(t *testing.T) {
	srv := startMemSFTPServer(t, "backup", "sftp-secret")
	pinned := ComputeSSHHostKeyLine(srv.pubKey)
	assertSFTPSecurityChecks(t, srv, pinned)

	st, err := NewObjectStore(directory.BackupTarget{
		Kind: "sftp", SFTPHost: srv.host, SFTPPort: srv.port, SFTPUser: "backup", SFTPPassword: "sftp-secret",
		SFTPPath: "/backups", SFTPHostKey: pinned, AllowInternal: true,
	})
	if err != nil {
		t.Fatalf("NewObjectStore(sftp): %v", err)
	}
	verifySFTPTransferOps(t, st)
}

func assertSFTPSecurityChecks(t *testing.T, srv *memSFTPServer, pinned string) {
	t.Helper()
	if _, err := NewObjectStore(directory.BackupTarget{
		Kind: "sftp", SFTPHost: srv.host, SFTPPort: srv.port, SFTPUser: "backup", SFTPPassword: "sftp-secret", AllowInternal: true,
	}); err == nil {
		t.Fatal("expected error when sftp_host_key is empty")
	}
	stSSRF, err := NewObjectStore(directory.BackupTarget{
		Kind: "sftp", SFTPHost: srv.host, SFTPPort: srv.port, SFTPUser: "backup", SFTPPassword: "sftp-secret",
		SFTPPath: "/backups", SFTPHostKey: pinned, AllowInternal: false,
	})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if err := stSSRF.Test(context.Background()); err == nil {
		t.Fatal("expected SSRF error dialing 127.0.0.1 with allow_internal=false")
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	stWrongKey, err := NewObjectStore(directory.BackupTarget{
		Kind: "sftp", SFTPHost: srv.host, SFTPPort: srv.port, SFTPUser: "backup", SFTPPassword: "sftp-secret",
		SFTPPath: "/backups", SFTPHostKey: ComputeSSHHostKeyLine(wrongSigner.PublicKey()), AllowInternal: true,
	})
	if err != nil {
		t.Fatalf("new store wrong key: %v", err)
	}
	if err := stWrongKey.Test(context.Background()); err == nil {
		t.Fatal("expected SSH host key mismatch failure")
	}
}

func verifySFTPTransferOps(t *testing.T, st ObjectStore) {
	t.Helper()
	ctx := context.Background()
	if err := st.Test(ctx); err != nil {
		t.Fatalf("Test: %v", err)
	}
	src := filepath.Join(t.TempDir(), "sftp-test.tar.zst")
	if err := os.WriteFile(src, []byte("sftp-payload-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PutFile(ctx, "pol/run1.tar.zst", src); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	verifySFTPListDownloadDelete(t, ctx, st)
}

func verifySFTPListDownloadDelete(t *testing.T, ctx context.Context, st ObjectStore) {
	t.Helper()
	items, err := st.List(ctx, "pol")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 1 || items[0].SizeBytes != 18 {
		t.Fatalf("List = %+v, want 1 item of 18 bytes", items)
	}
	dl := filepath.Join(t.TempDir(), "out.tar.zst")
	if err := st.GetFile(ctx, "pol/run1.tar.zst", dl); err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	got, err := os.ReadFile(dl)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "sftp-payload-bytes" {
		t.Fatalf("downloaded = %q", got)
	}
	if err := st.Delete(ctx, "pol/run1.tar.zst"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}
