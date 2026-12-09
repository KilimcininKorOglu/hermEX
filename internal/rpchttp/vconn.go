package rpchttp

import (
	"strings"
	"sync"

	"hermex/internal/mapi"
)

// Session is the per-virtual-connection state shared across the connection-
// oriented PDUs that arrive on the IN channel. The transport fills User and
// Mailbox from the HTTP authentication; the bind/dispatch engine attaches the
// presentation-context bindings and request-reassembly state. A session's PDUs
// are processed sequentially by the single IN-channel goroutine, so this state
// needs no locking.
type Session struct {
	User       string
	Mailbox    string
	RemoteAddr string // originating client address, for activity logging

	contexts   map[uint16]*registeredIface // context id -> bound interface
	assocGroup uint32
	maxFrag    int               // negotiated client max_recv_frag (response chunk bound)
	reasm      map[uint32][]byte // call id -> accumulated request stub (fragmented requests)

	// vc is the owning virtual connection, set once at creation; it is how a handler
	// that parks a long-poll (EcDoAsyncWaitEx) delivers its deferred reply on the OUT
	// channel. nil when there is no transport (direct handler unit tests). curCallID
	// and curContextID are the in-flight request's framing, stamped before each
	// handler call so a parked handler can frame its later reply to match.
	vc           *vconn
	curCallID    uint32
	curContextID uint16

	rpcSec          *rpcSecState
	secMu           sync.Mutex
	ephemeralNTHash *[16]byte
}

// vconn is one RPC-over-HTTP virtual connection: the rendezvous between the
// long-lived RPC_IN_DATA request (client→server PDUs) and the RPC_OUT_DATA
// request (server→client PDUs). The two HTTP requests find each other through
// the server's table by the connection cookie; out carries the PDUs the OUT
// channel streams back.
type vconn struct {
	key  string
	sess *Session

	out    chan []byte   // PDUs queued for the OUT channel to stream
	closed chan struct{} // closed once on teardown; unblocks both channels
	once   sync.Once

	mu         sync.Mutex
	inReady    bool
	outReady   bool
	c2Sent     bool
	windowSize uint32 // the OUT channel's receive window (from CONN/A1)
}

// markReady records that the named channel ("in" or "out") has attached and
// reports whether this call completed the pair (and CONN/C2 has not yet been
// queued), i.e. whether the caller should now emit CONN/C2.
func (vc *vconn) markReady(kind string) bool {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	if kind == "in" {
		vc.inReady = true
	} else {
		vc.outReady = true
	}
	if vc.inReady && vc.outReady && !vc.c2Sent {
		vc.c2Sent = true
		return true
	}
	return false
}

// send queues a PDU for the OUT channel, abandoning it if the connection has
// already torn down (so a producer never blocks on a dead channel).
func (vc *vconn) send(pdu []byte) {
	select {
	case vc.out <- pdu:
	case <-vc.closed:
	}
}

// close tears the virtual connection down exactly once, unblocking both
// channels' loops.
func (vc *vconn) close() {
	vc.once.Do(func() { close(vc.closed) })
}

// isClosed reports whether the virtual connection has already torn down. A closed
// connection stays in the table until its own teardown runs, so a channel joining
// by key must not take it.
func (vc *vconn) isClosed() bool {
	select {
	case <-vc.closed:
		return true
	default:
		return false
	}
}

// vconnKey is the table key both channels rendezvous on: the connection cookie,
// the proxied port and the host, lowercased, plus the authenticated user. The
// cookie is chosen by the client and authenticates nothing, so the user keeps
// another account that presents the same cookie out of this connection.
func vconnKey(connCookie mapi.GUID, host, port, user string) string {
	return strings.ToLower(connCookie.String() + ":" + port + ":" + host + ":" + user)
}

// maxVirtualConnections bounds how many virtual connections this daemon holds at
// once. The key is built from a client-supplied cookie, so without a ceiling a
// single caller can mint entries indefinitely, each carrying its own session and
// reassembly buffers. A real deployment's Outlook clients hold one or two each.
const maxVirtualConnections = 4096

// getOrCreate returns the virtual connection for key, creating it (with a fresh
// Session seeded from the authenticated identity and originating client address) on
// first use. A registered but already closed connection is replaced, because its
// channel loops have stopped and a joining channel would find a dead connection.
// It returns nil when the connection table is full, which the caller answers with a
// service-unavailable rather than admitting an unbounded table.
func (s *Server) getOrCreate(key, user, mailbox, remoteAddr string) *vconn {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, ok := s.conns[key]
	if ok && !existing.isClosed() {
		return existing
	}
	if !ok && len(s.conns) >= maxVirtualConnections {
		return nil
	}
	vc := newVconn(key, user, mailbox, remoteAddr)
	s.conns[key] = vc
	return vc
}

func (sess *Session) setEphemeralNTHash(h *[16]byte) {
	if sess == nil || h == nil {
		return
	}
	sess.secMu.Lock()
	cp := *h
	sess.ephemeralNTHash = &cp
	sess.secMu.Unlock()
}

// newVconn builds one virtual connection and its session.
func newVconn(key, user, mailbox, remoteAddr string) *vconn {
	vc := &vconn{
		key:    key,
		sess:   &Session{User: user, Mailbox: mailbox, RemoteAddr: remoteAddr},
		out:    make(chan []byte, 16),
		closed: make(chan struct{}),
	}
	vc.sess.vc = vc // the back-ref a parked long-poll uses to reply on the OUT channel
	return vc
}

// teardown closes the caller's virtual connection and removes it from the table.
// The table entry is dropped only when it still holds THIS connection: the IN and
// OUT channels tear down independently, so a client may already have registered a
// replacement under the same key, and deleting by key alone would kill it.
func (s *Server) teardown(key string, vc *vconn) {
	if vc == nil {
		return
	}
	s.mu.Lock()
	if s.conns[key] == vc {
		delete(s.conns, key)
	}
	s.mu.Unlock()
	vc.close()
}
