package rpchttp

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/ndr"
	"hermex/internal/oxmapihttp"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/rop"
)

// EMSMDB interface identity ([MS-OXCRPC] 1.9): the store/ROP RPC interface.
var (
	// EMSMDBUUID is the EMSMDB interface UUID a4f1db00-ca47-1067-b31f-00dd010662da.
	EMSMDBUUID = mapi.GUID{
		Data1: 0xA4F1DB00, Data2: 0xCA47, Data3: 0x1067,
		Data4: [8]byte{0xB3, 0x1F, 0x00, 0xDD, 0x01, 0x06, 0x62, 0xDA},
	}
	// EMSMDBVersion is the interface version 0.81 (0x00510000).
	EMSMDBVersion uint32 = 0x00510000
)

// EMSMDB opnums dispatched by the interface ([MS-OXCRPC] 3.1.4).
const (
	opEcDoDisconnect     uint16 = 1
	opEcDoConnectEx      uint16 = 10
	opEcDoRpcExt2        uint16 = 11
	opEcDoAsyncConnectEx uint16 = 14
)

// MAPI result codes returned in the RPC result field.
const (
	ecSuccess        uint32 = 0
	ecResponseTooBig uint32 = 0x0000047D // the ROP response exceeds the offered buffer
)

// maxROPBuffer bounds the ROP response buffer the EcDoRpcExt2 codec can frame; it
// matches the oxmapihttp envelope's 32 KiB cap (its SizeActual is a uint16). A
// larger response is reported as ecResponseTooBig rather than silently truncated.
const maxROPBuffer = 0x8000

// serverVersion is the 3×uint16 server version reported in EcDoConnectEx
// ([MS-OXCRPC] 2.2.2.2.2). A plausible modern value; a real client only acts on
// it for feature negotiation, which a real-Outlook session would exercise.
var serverVersion = [3]uint16{0x000F, 0x0000, 0x0000}

// ContextHandle is the 20-byte DCE/RPC context handle ([C706]): a 4-byte
// attributes word plus a 16-byte GUID. EcDoConnectEx returns one to key the
// session; EcDoRpcExt2 and EcDoDisconnect carry it back.
type ContextHandle struct {
	HandleType uint32
	GUID       mapi.GUID
}

// emsmdbSession is the per-logon state keyed by the context handle: the
// authenticated identity, the connect code page, and the ROP object/handle table
// (the same session type the MAPI/HTTP Execute path drives). The ROP store opens
// lazily when the client's first EcDoRpcExt2 carries a RopLogon.
type emsmdbSession struct {
	user    string
	mailbox string
	cpid    uint32
	rop     *rop.Session
	waiting atomic.Bool // one outstanding EcDoAsyncWaitEx long-poll per session

	// lastSeen is stamped on every touch so an abandoned session can be
	// reclaimed. Only a clean EcDoDisconnect removes an entry otherwise, and a
	// client that crashes, sleeps or loses its network never sends one, leaving
	// its ROP session and the open mailbox store pinned for the process's life.
	// Guarded by EMSMDB.mu.
	lastSeen time.Time
}

// EMSMDB is the EMSMDB RPC interface stub: it manages logon sessions keyed by
// the context handle and routes the connect/disconnect opnums. Its Handle method
// is registered on a Dispatcher.
type EMSMDB struct {
	accounts      directory.Accounts
	Spool         *relay.Spool          // outbound relay queue for submitted mail; nil sends local-only
	Logger        *logging.Logger       // central activity log handed to each session's ROP layer; nil disables logging
	Router        *cluster.Router       // cluster router used by RopLogon to emit ecWrongServer redirects
	PublicFolders *publicfolder.Service // tenant-isolated public-folder service for public logons
	Hostname      string                // server FQDN advertised in RopGetOwningServers

	mu       sync.Mutex
	sessions map[mapi.GUID]*emsmdbSession
	seq      atomic.Uint32
}

// NewEMSMDB returns an EMSMDB stub backed by the directory (used to open the ROP
// store once EcDoRpcExt2 lands).
func NewEMSMDB(accounts directory.Accounts) *EMSMDB {
	return &EMSMDB{accounts: accounts, sessions: make(map[mapi.GUID]*emsmdbSession)}
}

// Handle is the IfaceHandler the dispatcher calls for an EMSMDB request.
func (e *EMSMDB) Handle(sess *Session, opnum uint16, stub []byte) ([]byte, uint32) {
	switch opnum {
	case opEcDoConnectEx:
		return e.connectEx(sess, stub)
	case opEcDoRpcExt2:
		return e.rpcExt2(sess.User, stub)
	case opEcDoAsyncConnectEx:
		return e.asyncConnectEx(sess.User, stub)
	case opEcDoDisconnect:
		return e.disconnect(sess.User, stub)
	default:
		return nil, ndr.FaultOpRngError
	}
}

// asyncConnectEx handles EcDoAsyncConnectEx (opnum 14): it converts a session
// context handle into an async context handle for the AsyncEMSMDB interface's
// EcDoAsyncWaitEx long-poll. The async handle is the same session GUID re-tagged
// with the async discriminator ([MS-OXCRPC] 3.1.4.4), so the async interface
// resolves it back to this session by the GUID. IN is the CXH; OUT is the ACXH and
// the result.
func (e *EMSMDB) asyncConnectEx(caller string, stub []byte) ([]byte, uint32) {
	cxh, err := pullCtxHandle(ndr.NewPull(stub))
	if err != nil {
		return nil, ndr.FaultNdr
	}
	if _, ok := e.lookup(caller, cxh.GUID); !ok {
		return nil, ndr.FaultContextMismatch
	}
	out := ndr.NewPush()
	pushCtxHandle(out, ContextHandle{HandleType: asyncHandleType, GUID: cxh.GUID})
	out.Uint32(ecSuccess)
	return out.Bytes(), 0
}

// rpcExt2 handles EcDoRpcExt2 (opnum 11): it unwraps the NDR parameters, runs
// the carried ROP buffer through the same decode/dispatch/encode path the
// MAPI/HTTP Execute uses (byte-for-byte the same buffer), and re-wraps the
// response. A response that overflows the codec or the client's buffer is
// reported as ecResponseTooBig rather than truncated.
func (e *EMSMDB) rpcExt2(caller string, stub []byte) ([]byte, uint32) {
	in, err := pullRpcExt2(stub)
	if err != nil {
		return nil, ndr.FaultNdr
	}
	s, ok := e.lookup(caller, in.cxh.GUID)
	if !ok {
		return nil, ndr.FaultContextMismatch
	}
	if len(in.pin) == 0 {
		return pushRpcExt2Out(in.cxh, oxmapihttp.EncodeExecute(nil, nil), ecSuccess), 0
	}
	reqRops, reqHandles, derr := oxmapihttp.DecodeExecute(in.pin)
	if derr != nil {
		return nil, ndr.FaultNdr
	}
	respRops, respHandles := s.rop.Dispatch(reqRops, reqHandles)
	if ropBufferSize(respRops, respHandles) > maxROPBuffer || ropBufferSize(respRops, respHandles)+8 > int(in.cbOut) {
		return pushRpcExt2Out(in.cxh, nil, ecResponseTooBig), 0
	}
	return pushRpcExt2Out(in.cxh, oxmapihttp.EncodeExecute(respRops, respHandles), ecSuccess), 0
}

// ropBufferSize is the wire size of the ROP region: RopSize + the ROP commands +
// the server-object handle table.
func ropBufferSize(rops []byte, handles []uint32) int {
	return 2 + len(rops) + 4*len(handles)
}

// mintHandle allocates a fresh context handle. The GUID is a per-session counter
// (unique for the server's lifetime); the client treats it as opaque.
func (e *EMSMDB) mintHandle() ContextHandle {
	n := e.seq.Add(1)
	return ContextHandle{GUID: mapi.GUID{Data1: n, Data4: [8]byte{'h', 'e', 'r', 'm', 'e', 'x', 0, 0}}}
}

// connectEx handles EcDoConnectEx (opnum 10): it validates the request, mints a
// context handle, records the session, and returns the connect response carrying
// the handle and the user's display name.
func (e *EMSMDB) connectEx(sess *Session, stub []byte) ([]byte, uint32) {
	in, err := pullConnectEx(stub)
	if err != nil {
		return nil, ndr.FaultNdr
	}
	cxh := e.mintHandle()
	e.mu.Lock()
	e.sessions[cxh.GUID] = &emsmdbSession{
		user:     sess.User,
		mailbox:  sess.Mailbox,
		cpid:     in.cpid,
		rop:      rop.NewSession(sess.Mailbox, e.accounts, sess.User, e.sessionOptions(in)...),
		lastSeen: time.Now(),
	}
	e.mu.Unlock()
	return pushConnectExOut(cxh, sess.User, ecSuccess), 0
}

func (e *EMSMDB) sessionOptions(in *connectExIn) []rop.SessionOption {
	opts := []rop.SessionOption{
		rop.WithSpool(e.Spool),
		rop.WithLogger(e.Logger),
		rop.WithClusterRouter(e.Router),
		rop.WithLocale(rop.Locale{CodePage: in.cpid, LCIDString: in.lcidString, LCIDSort: in.lcidSort}),
		rop.WithPublicFolders(e.PublicFolders),
		rop.WithHostname(e.Hostname),
	}
	if ar, ok := e.accounts.(directory.ArchiveResolver); ok {
		opts = append(opts, rop.WithArchiveResolver(ar))
	}
	return opts
}

// disconnect handles EcDoDisconnect (opnum 1): it frees the session and returns
// a zeroed context handle.
func (e *EMSMDB) disconnect(caller string, stub []byte) ([]byte, uint32) {
	h, err := pullCtxHandle(ndr.NewPull(stub))
	if err != nil {
		return nil, ndr.FaultNdr
	}
	s, ok := e.lookup(caller, h.GUID)
	if !ok {
		return nil, ndr.FaultContextMismatch
	}
	e.mu.Lock()
	if e.sessions[h.GUID] == s {
		s.rop.Close()
		delete(e.sessions, h.GUID)
	}
	e.mu.Unlock()
	out := ndr.NewPush()
	pushCtxHandle(out, ContextHandle{}) // zeroed on disconnect
	out.Uint32(ecSuccess)
	return out.Bytes(), 0
}

// lookup returns the session for a context handle, if live and opened by the
// calling account, stamping it as touched so the sweep only reclaims sessions the
// client has genuinely stopped using. A handle is a counter the client echoes
// back, so it proves nothing on its own: without the owner check any signed-in
// account could name another account's handle and run ROPs in that mailbox.
func (e *EMSMDB) lookup(caller string, g mapi.GUID) (*emsmdbSession, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, ok := e.sessions[g]
	if !ok || !strings.EqualFold(s.user, caller) {
		return nil, false
	}
	s.lastSeen = time.Now()
	return s, true
}

// Sweep closes and drops every session untouched for at least ttl, returning how
// many it reclaimed. A daemon runs it on a timer: a session holds an open mailbox
// store and its advisory lock, so an abandoned one costs memory and file
// descriptors and blocks the mailbox's maintenance sweeps until the process
// exits. A server that never calls this keeps every session, which is what the
// tests want.
func (e *EMSMDB) Sweep(now time.Time, ttl time.Duration) int {
	var expired []*emsmdbSession
	e.mu.Lock()
	for g, s := range e.sessions {
		if now.Sub(s.lastSeen) >= ttl {
			delete(e.sessions, g)
			expired = append(expired, s)
		}
	}
	e.mu.Unlock()
	// Closed outside the lock: closing a ROP session closes its mailbox store.
	for _, s := range expired {
		s.rop.Close()
	}
	return len(expired)
}

// pushCtxHandle marshals a context handle (attributes word + GUID, 4-aligned).
func pushCtxHandle(p *ndr.Push, h ContextHandle) {
	p.Uint32(h.HandleType)
	p.GUID(h.GUID)
}

// pullCtxHandle reads a context handle.
func pullCtxHandle(p *ndr.Pull) (ContextHandle, error) {
	var h ContextHandle
	var err error
	if h.HandleType, err = p.Uint32(); err != nil {
		return h, err
	}
	h.GUID, err = p.GUID()
	return h, err
}

// connectExIn is the decoded EcDoConnectEx request ([MS-OXCRPC] 2.2.2.2.1).
type connectExIn struct {
	userDN     string
	flags      uint32
	cpid       uint32
	lcidString uint32
	lcidSort   uint32
	clientVers [3]uint16
	timestamp  uint32
}

// pullConnectEx decodes the EcDoConnectEx request stub: the conformant-varying
// szUserDN string, the scalar parameters, and the (discarded) AUX-in buffer.
func pullConnectEx(stub []byte) (*connectExIn, error) {
	p := ndr.NewPull(stub)
	dn, err := pullUserDN(p)
	if err != nil {
		return nil, err
	}
	r := &connectExIn{userDN: dn}
	if err := pullConnectExScalars(p, r); err != nil {
		return nil, err
	}
	if err := skipAuxIn(p); err != nil {
		return nil, err
	}
	return r, nil // cb_auxin / cb_auxout follow but are not needed
}

// pullUserDN decodes the conformant-varying szUserDN string that opens the
// request stub.
func pullUserDN(p *ndr.Pull) (string, error) {
	size, err := p.Uint32() // max_count
	if err != nil {
		return "", err
	}
	offset, err := p.Uint32()
	if err != nil {
		return "", err
	}
	length, err := p.Uint32()
	if err != nil {
		return "", err
	}
	if offset != 0 || length > size || length > 1024 {
		return "", ndr.ErrFormat
	}
	dn, err := p.Raw(int(length))
	if err != nil {
		return "", err
	}
	return trimNUL(dn), nil
}

// pullConnectExScalars decodes the scalar parameters that follow the user DN,
// skipping the ones the server does not act on.
func pullConnectExScalars(p *ndr.Pull, r *connectExIn) error {
	var err error
	if r.flags, err = p.Uint32(); err != nil {
		return err
	}
	if err = skipUint32(p, 2); err != nil { // conmod, limit
		return err
	}
	if r.cpid, err = p.Uint32(); err != nil {
		return err
	}
	if r.lcidString, err = p.Uint32(); err != nil {
		return err
	}
	if r.lcidSort, err = p.Uint32(); err != nil {
		return err
	}
	if err = skipUint32(p, 1); err != nil { // cxr_link
		return err
	}
	if err = p.SkipAligned(2); err != nil { // cnvt_cps
		return err
	}
	for i := range r.clientVers {
		if r.clientVers[i], err = p.Uint16(); err != nil {
			return err
		}
	}
	r.timestamp, err = p.Uint32()
	return err
}

// skipUint32 discards n 32-bit fields the server does not act on.
func skipUint32(p *ndr.Pull, n int) error {
	for range n {
		if err := p.SkipAligned(4); err != nil {
			return err
		}
	}
	return nil
}

// skipAuxIn discards the AUX-in buffer: a conformant byte array plus a redundant
// length, neither of which v1 reads.
func skipAuxIn(p *ndr.Pull) error {
	auxSize, err := p.Uint32()
	if err != nil {
		return err
	}
	return p.Skip(int(auxSize))
}

// pushConnectExOut marshals the EcDoConnectEx response ([MS-OXCRPC] 2.2.2.2.2):
// the context handle, the polling parameters, the DN-prefix and display-name
// strings, the server/best versions, an empty AUX buffer, and the result.
func pushConnectExOut(cxh ContextHandle, displayName string, result uint32) []byte {
	p := ndr.NewPush()
	pushCtxHandle(p, cxh)
	p.Uint32(60000) // max_polls (ms)
	p.Uint32(60)    // max_retry
	p.Uint32(10)    // retry_delay
	p.Uint16(0)     // cxr
	pushConfString(p, "")
	pushConfString(p, displayName)
	for _, v := range serverVersion {
		p.Uint16(v)
	}
	for _, v := range serverVersion {
		p.Uint16(v)
	}
	p.Uint32(0)      // timestamp
	p.Uint32(0)      // AUX max_count
	p.Uint32(0)      // AUX offset
	p.Uint32(0)      // AUX actual_count
	p.Uint32(0)      // cb_auxout (redundant)
	p.Uint32(result) // err32
	return p.Bytes()
}

// pushConfString marshals a non-null unique-pointer conformant-varying string:
// the referent id, then max_count/offset/actual_count and the NUL-terminated
// bytes ([MS-OXCRPC] uses this for the DN-prefix and display-name fields).
func pushConfString(p *ndr.Push, s string) {
	p.UniquePtr(true)
	b := append([]byte(s), 0)
	// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
	n := uint32(len(b))
	p.Uint32(n) // max_count
	p.Uint32(0) // offset
	p.Uint32(n) // actual_count
	p.Raw(b)
}

// trimNUL returns the bytes up to the first NUL as a string.
func trimNUL(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// rpcExt2In is the decoded EcDoRpcExt2 request ([MS-OXCRPC] 2.2.2.3): the context
// handle, flags, the opaque ROP buffer, and the client's output-buffer size.
type rpcExt2In struct {
	cxh   ContextHandle
	flags uint32
	pin   []byte
	cbOut uint32
}

// pullRpcExt2 decodes the EcDoRpcExt2 request stub. The ROP buffer (pin) is a
// conformant byte array carried verbatim; the trailing AUX-in buffer and the
// redundant length words are read past but unused.
func pullRpcExt2(stub []byte) (*rpcExt2In, error) {
	p := ndr.NewPull(stub)
	r := &rpcExt2In{}
	var err error
	if r.cxh, err = pullCtxHandle(p); err != nil {
		return nil, err
	}
	if r.flags, err = p.Uint32(); err != nil {
		return nil, err
	}
	size, err := p.Uint32() // pin max_count
	if err != nil {
		return nil, err
	}
	if r.pin, err = p.Raw(int(size)); err != nil {
		return nil, err
	}
	cbIn, err := p.Uint32() // cb_in
	if err != nil {
		return nil, err
	}
	if cbIn != size {
		return nil, ndr.ErrFormat
	}
	if r.cbOut, err = p.Uint32(); err != nil {
		return nil, err
	}
	auxSize, err := p.Uint32() // AUX-in max_count
	if err != nil {
		return nil, err
	}
	if err = p.Skip(int(auxSize)); err != nil {
		return nil, err
	}
	return r, nil // cb_auxin / cb_auxout follow but are not needed
}

// pushRpcExt2Out marshals the EcDoRpcExt2 response ([MS-OXCRPC] 2.2.2.3): the
// echoed context handle, flags, the conformant ROP response buffer, an empty
// AUX-out buffer, the transfer time, and the result.
func pushRpcExt2Out(cxh ContextHandle, pout []byte, result uint32) []byte {
	p := ndr.NewPush()
	pushCtxHandle(p, cxh)
	p.Uint32(0) // flags
	// #nosec G115 -- a Go slice length; the buffer it measures is orders of magnitude below the field
	n := uint32(len(pout))
	p.Uint32(n) // cb_out max_count
	p.Uint32(0) // offset
	p.Uint32(n) // actual_count
	p.Raw(pout)
	p.Uint32(n)      // cb_out (redundant)
	p.Uint32(0)      // AUX max_count
	p.Uint32(0)      // AUX offset
	p.Uint32(0)      // AUX actual_count
	p.Uint32(0)      // cb_auxout (redundant)
	p.Uint32(0)      // trans_time
	p.Uint32(result) // err32
	return p.Bytes()
}
