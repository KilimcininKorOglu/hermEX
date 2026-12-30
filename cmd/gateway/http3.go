package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"

	"github.com/quic-go/quic-go/http3"

	"hermex/internal/logging"
	"hermex/internal/serve"
)

// http3Manager dynamically starts and stops a QUIC HTTP/3 (RFC 9114) listener
// on the same UDP port as gateway_addr whenever http3_enabled toggles in DB.
type http3Manager struct {
	addr    string
	handler http.Handler
	tlsSrc  serve.TLSSource
	logger  *logging.Logger

	mu      sync.Mutex
	srv     *http3.Server
	pc      net.PacketConn
	started bool
	closed  bool
	wantOn  bool
	doneCh  chan struct{}
}

func newHTTP3Manager(addr string, handler http.Handler, tlsSrc serve.TLSSource, logger *logging.Logger) *http3Manager {
	return &http3Manager{
		addr:    addr,
		handler: handler,
		tlsSrc:  tlsSrc,
		logger:  logger,
		doneCh:  make(chan struct{}),
	}
}

func (m *http3Manager) Start() error {
	m.mu.Lock()
	m.started = true
	want := m.wantOn
	closed := m.closed
	m.mu.Unlock()
	if want && !closed {
		m.startListener()
	}
	<-m.doneCh
	return nil
}

func (m *http3Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	srv := m.srv
	pc := m.pc
	m.srv = nil
	m.pc = nil
	close(m.doneCh)
	m.mu.Unlock()
	return closeHTTP3(ctx, srv, pc)
}

func (m *http3Manager) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.wantOn = enabled
	started := m.started
	closed := m.closed
	running := m.srv != nil
	m.mu.Unlock()
	if closed || !started {
		return
	}
	if enabled && !running {
		m.startListener()
		return
	}
	if !enabled && running {
		m.stopListener()
	}
}

func (m *http3Manager) startListener() {
	if m.tlsSrc == nil || !m.tlsSrc.TLSEnabled() {
		return
	}
	tc, err := m.tlsSrc.TLSConfig()
	if err != nil {
		m.warn("http3.tls", err)
		return
	}
	h3TLS := buildHTTP3TLSConfig(tc)
	pc, err := net.ListenPacket("udp", m.addr)
	if err != nil {
		m.warn("http3.listen", err)
		return
	}
	srv := &http3.Server{
		Handler:   m.handler,
		TLSConfig: h3TLS,
	}
	m.mu.Lock()
	if m.closed || !m.wantOn || m.srv != nil {
		m.mu.Unlock()
		if cErr := pc.Close(); cErr != nil {
			m.warn("http3.close", cErr)
		}
		return
	}
	m.srv = srv
	m.pc = pc
	m.mu.Unlock()
	m.info("http3.start", logging.Fields{"addr": m.addr})
	go m.serve(srv, pc)
}

func (m *http3Manager) serve(srv *http3.Server, pc net.PacketConn) {
	if err := srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		m.warn("http3.serve", err)
	}
	m.mu.Lock()
	if m.srv == srv {
		m.srv = nil
		m.pc = nil
	}
	m.mu.Unlock()
}

func (m *http3Manager) stopListener() {
	m.mu.Lock()
	srv := m.srv
	pc := m.pc
	m.srv = nil
	m.pc = nil
	m.mu.Unlock()
	if err := closeHTTP3(context.Background(), srv, pc); err != nil {
		m.warn("http3.stop", err)
		return
	}
	m.info("http3.stop", logging.Fields{"addr": m.addr})
}

func closeHTTP3(ctx context.Context, srv *http3.Server, pc net.PacketConn) error {
	var err error
	if srv != nil {
		if sErr := srv.Shutdown(ctx); sErr != nil && !errors.Is(sErr, net.ErrClosed) {
			err = sErr
		}
	}
	if pc != nil {
		if cErr := pc.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) && err == nil {
			err = cErr
		}
	}
	return err
}

func (m *http3Manager) info(name string, fields logging.Fields) {
	if m.logger != nil {
		m.logger.Info(logging.Gateway, name, fields)
	}
}

func (m *http3Manager) warn(name string, err error) {
	if m.logger != nil {
		m.logger.Warn(logging.Gateway, name, logging.Fields{"addr": m.addr, "error": err.Error()})
	}
}

func buildHTTP3TLSConfig(tc *tls.Config) *tls.Config {
	return http3.ConfigureTLSConfig(&tls.Config{
		MinVersion:                  tls.VersionTLS13,
		GetCertificate:              tc.GetCertificate,
		GetConfigForClient:          tc.GetConfigForClient,
		GetEncryptedClientHelloKeys: tc.GetEncryptedClientHelloKeys,
		Certificates:                tc.Certificates,
		CurvePreferences:            tc.CurvePreferences,
		EncryptedClientHelloKeys:    tc.EncryptedClientHelloKeys,
	})
}

func altSvcPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "443"
	}
	return port
}
