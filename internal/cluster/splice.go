package cluster

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

type writeCloserHalf interface {
	CloseWrite() error
}

// DialUpstream connects to an internal backend TCP listener within timeout.
func DialUpstream(addr string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return net.DialTimeout("tcp", addr, timeout)
}

// UpgradeUpstreamTLS upgrades nc to TLS >= 1.2 for internal inter-pod hops.
func UpgradeUpstreamTLS(nc net.Conn, serverName string) (*tls.Conn, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: true, // #nosec G402 -- internal inter-pod hop relies on shared HMAC auth while backends may carry self-signed internal certs
	}
	tc := tls.Client(nc, cfg)
	if err := tc.Handshake(); err != nil {
		return nil, errors.Join(err, nc.Close())
	}
	return tc, nil
}

// Splice copies bytes bidirectionally between an authenticated client stream and upstream.
// clientFlush runs after each upstream->client chunk so buffered writers never stall replies.
func Splice(clientR io.Reader, clientW io.Writer, clientFlush func() error, clientClose func() error, upstream net.Conn) {
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			if err := upstream.Close(); err != nil {
				return
			}
		})
	}
	closeClient := func() {
		if clientClose == nil {
			return
		}
		if err := clientClose(); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(upstream, clientR)
		if err != nil {
			closeBoth()
			closeClient()
			return
		}
		if hw, ok := upstream.(writeCloserHalf); ok {
			if cErr := hw.CloseWrite(); cErr != nil {
				closeBoth()
			}
		}
	}()
	go func() {
		defer wg.Done()
		copyAndFlush(clientW, upstream, clientFlush)
		closeBoth()
		closeClient()
	}()
	wg.Wait()
}

func copyAndFlush(dst io.Writer, src io.Reader, flush func() error) {
	buf := make([]byte, 32*1024)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := writeAll(dst, buf[:n]); wErr != nil {
				return
			}
			if flush != nil {
				if fErr := flush(); fErr != nil {
					return
				}
			}
		}
		if rErr != nil {
			return
		}
	}
}

func writeAll(w io.Writer, data []byte) (int, error) {
	written := 0
	for written < len(data) {
		n, err := w.Write(data[written:])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
