package milter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	gomilter "github.com/d--j/go-milter"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	maxMilterServerBodyBytes = 50 << 20
	milterServerReadTimeout  = 5 * time.Minute
	milterServerWriteTimeout = 30 * time.Second
)

// ServerPolicy holds compiled runtime policy for the Milter server listener.
type ServerPolicy struct {
	Enabled           bool
	AllowedNets       []*net.IPNet
	RunAntispam       bool
	RunAntivirus      bool
	RunDLP            bool
	RunAntiBEC        bool
	RunTransportRules bool
}

// ServerRequest describes one complete message evaluated by the Milter server.
type ServerRequest struct {
	ClientIP   net.IP
	HELO       string
	MailFrom   string
	Recipients []string
	Raw        []byte
}

// ServerHeader represents one header mutation requested by the server evaluator.
type ServerHeader struct {
	Name  string
	Value string
}

// ServerVerdict describes the decision and optional header mutations returned to Postfix/Sendmail.
type ServerVerdict struct {
	Action           string // VerdictAccept, VerdictReject, VerdictTempfail, VerdictDiscard
	SMTPCode         uint16
	SMTPReply        string
	QuarantineReason string
	AddHeaders       []ServerHeader
}

// Evaluator inspects a message according to the active ServerPolicy without delivering it.
type Evaluator interface {
	EvaluateMilter(pol ServerPolicy, req ServerRequest) ServerVerdict
}

// Server exposes hermEX security checks to external Postfix/Sendmail MTAs over Milter v6.
type Server struct {
	listener  net.Listener
	network   string
	address   string
	evaluator Evaluator
	logger    *logging.Logger
	policy    atomic.Pointer[ServerPolicy]
	srv       *gomilter.Server
}

// NewServer prepares a Milter v6 server on network/address backed by evaluator.
func NewServer(network, address string, evaluator Evaluator, logger *logging.Logger) *Server {
	s := &Server{
		network:   network,
		address:   address,
		evaluator: evaluator,
		logger:    logger,
	}
	s.policy.Store(&ServerPolicy{
		Enabled:           false,
		RunAntispam:       true,
		RunAntivirus:      true,
		RunDLP:            true,
		RunAntiBEC:        true,
		RunTransportRules: true,
	})
	s.srv = gomilter.NewServer(
		gomilter.WithMilter(func() gomilter.Milter {
			return &serverHandler{parent: s}
		}),
		gomilter.WithActions(gomilter.OptAddHeader|gomilter.OptQuarantine),
		gomilter.WithProtocols(gomilter.OptNoUnknown|gomilter.OptHeaderLeadingSpace|gomilter.OptSkip),
		gomilter.WithReadTimeout(milterServerReadTimeout),
		gomilter.WithWriteTimeout(milterServerWriteTimeout),
	)
	return s
}

// SetPolicy compiles and stores dynamic Milter server runtime settings atomically.
func (s *Server) SetPolicy(cfg directory.MilterServerSettings) error {
	nets := make([]*net.IPNet, 0, len(cfg.AllowedCIDRs))
	for _, raw := range cfg.AllowedCIDRs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("milter: invalid allowed CIDR %q: %w", c, err)
		}
		nets = append(nets, ipNet)
	}
	s.policy.Store(&ServerPolicy{
		Enabled:           cfg.Enabled,
		AllowedNets:       nets,
		RunAntispam:       cfg.RunAntispam,
		RunAntivirus:      cfg.RunAntivirus,
		RunDLP:            cfg.RunDLP,
		RunAntiBEC:        cfg.RunAntiBEC,
		RunTransportRules: cfg.RunTransportRules,
	})
	return nil
}

func (s *Server) currentPolicy() ServerPolicy {
	if p := s.policy.Load(); p != nil {
		return *p
	}
	return ServerPolicy{}
}

// Listen binds the configured TCP or Unix socket before Start.
func (s *Server) Listen() (net.Listener, error) {
	if s.network == directory.MilterNetUnix {
		if err := os.Remove(s.address); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("milter: remove stale unix socket %s: %w", s.address, err)
		}
	}
	ln, err := net.Listen(s.network, s.address)
	if err != nil {
		return nil, err
	}
	s.listener = ln
	return ln, nil
}

// Serve accepts connections on an already-bound listener until Close or Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	s.listener = ln
	return s.srv.Serve(ln)
}

// Start binds (if not yet bound) and serves Milter connections until Shutdown.
func (s *Server) Start() error {
	ln := s.listener
	if ln == nil {
		var err error
		ln, err = s.Listen()
		if err != nil {
			return err
		}
	}
	err := s.srv.Serve(ln)
	if errors.Is(err, gomilter.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Shutdown drains active Milter sessions within ctx's deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

type serverHandler struct {
	gomilter.NoOpMilter
	parent   *Server
	clientIP net.IP
	helo     string
	from     string
	rcpts    []string
	headers  []headerEntry
	body     []byte
	tooBig   bool
}

func (h *serverHandler) resetTxn() {
	h.from = ""
	h.rcpts = nil
	h.headers = nil
	h.body = nil
	h.tooBig = false
}

func (h *serverHandler) Connect(host, family string, port uint16, addr string, m gomilter.Modifier) (*gomilter.Response, error) {
	pol := h.parent.currentPolicy()
	if !pol.Enabled {
		return gomilter.RejectWithCodeAndReason(451, "4.3.2 Milter service disabled")
	}
	h.clientIP = net.ParseIP(strings.TrimSpace(addr))
	if len(pol.AllowedNets) > 0 && !ipAllowedByNets(h.clientIP, pol.AllowedNets) {
		return gomilter.RejectWithCodeAndReason(554, "5.7.1 client not allowed")
	}
	return gomilter.RespContinue, nil
}

func ipAllowedByNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (h *serverHandler) Helo(name string, m gomilter.Modifier) (*gomilter.Response, error) {
	h.helo = strings.TrimSpace(name)
	return gomilter.RespContinue, nil
}

func (h *serverHandler) MailFrom(from, esmtpArgs string, m gomilter.Modifier) (*gomilter.Response, error) {
	h.resetTxn()
	h.from = trimAngleAddr(from)
	return gomilter.RespContinue, nil
}

func (h *serverHandler) RcptTo(rcptTo, esmtpArgs string, m gomilter.Modifier) (*gomilter.Response, error) {
	if addr := trimAngleAddr(rcptTo); addr != "" {
		h.rcpts = append(h.rcpts, addr)
	}
	return gomilter.RespContinue, nil
}

func (h *serverHandler) Header(name, value string, m gomilter.Modifier) (*gomilter.Response, error) {
	h.headers = append(h.headers, headerEntry{name: name, value: value})
	return gomilter.RespContinue, nil
}

func (h *serverHandler) BodyChunk(chunk []byte, m gomilter.Modifier) (*gomilter.Response, error) {
	if len(h.body)+len(chunk) > maxMilterServerBodyBytes {
		h.tooBig = true
		return gomilter.RespSkip, nil
	}
	h.body = append(h.body, chunk...)
	return gomilter.RespContinue, nil
}

func (h *serverHandler) EndOfMessage(m gomilter.Modifier) (*gomilter.Response, error) {
	defer h.resetTxn()
	pol := h.parent.currentPolicy()
	if !pol.Enabled {
		return gomilter.RejectWithCodeAndReason(451, "4.3.2 Milter service disabled")
	}
	if h.tooBig {
		return gomilter.RejectWithCodeAndReason(552, "5.3.4 message size exceeds Milter limit")
	}
	if h.parent.evaluator == nil {
		return gomilter.RespAccept, nil
	}
	req := ServerRequest{
		ClientIP:   h.clientIP,
		HELO:       h.helo,
		MailFrom:   h.from,
		Recipients: append([]string(nil), h.rcpts...),
		Raw:        joinMessage(h.headers, h.body),
	}
	verdict := h.parent.evaluator.EvaluateMilter(pol, req)
	return h.applyServerVerdict(m, verdict)
}

func (h *serverHandler) applyServerVerdict(m gomilter.Modifier, v ServerVerdict) (*gomilter.Response, error) {
	for _, hdr := range v.AddHeaders {
		if err := m.AddHeader(hdr.Name, hdr.Value); err != nil {
			h.logWarn("milter.server.add_header_fail", err)
		}
	}
	if v.QuarantineReason != "" {
		if err := m.Quarantine(v.QuarantineReason); err != nil {
			h.logWarn("milter.server.quarantine_fail", err)
		}
	}
	return verdictToResponse(v)
}

func verdictToResponse(v ServerVerdict) (*gomilter.Response, error) {
	switch v.Action {
	case VerdictReject:
		code := v.SMTPCode
		if code < 500 || code > 599 {
			code = 550
		}
		reason := normalizeReplyText(v.SMTPReply, "5.7.1 message rejected")
		return gomilter.RejectWithCodeAndReason(code, reason)
	case VerdictTempfail:
		code := v.SMTPCode
		if code < 400 || code > 499 {
			code = 451
		}
		reason := normalizeReplyText(v.SMTPReply, "4.7.1 message deferred")
		return gomilter.RejectWithCodeAndReason(code, reason)
	case VerdictDiscard:
		return gomilter.RespDiscard, nil
	default:
		return gomilter.RespAccept, nil
	}
}

func (h *serverHandler) Abort(m gomilter.Modifier) error {
	h.resetTxn()
	return nil
}

func (h *serverHandler) logWarn(name string, err error) {
	if h.parent.logger == nil {
		return
	}
	h.parent.logger.Emit(logging.Event{
		Level: logging.LevelWarn, Subsystem: logging.MTA, Name: name, Err: err.Error(),
	})
}
