// Package proxyproto parses HAProxy PROXY protocol v1 and v2 headers on
// incoming TCP listeners before TLS termination or protocol banners run.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// ModeOff disables PROXY protocol header parsing.
	ModeOff = "off"
	// ModeOptional parses PROXY headers from trusted proxies and falls back to raw TCP otherwise.
	ModeOptional = "optional"
	// ModeRequired rejects connections without a valid PROXY header from a trusted proxy.
	ModeRequired = "required"

	defaultHeaderTimeout   = 2 * time.Second
	defaultOptionalTimeout = 250 * time.Millisecond
	maxV1LineBytes         = 107
	maxV2ExtraBytes        = 4096
)

var v2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// Config governs PROXY protocol acceptance for a listener.
type Config struct {
	Mode              string
	TrustedProxies    []*net.IPNet
	ReadHeaderTimeout time.Duration
	OptionalTimeout   time.Duration
}

// ValidMode reports whether mode is empty or a supported PROXY protocol mode.
func ValidMode(mode string) bool {
	switch normalizeMode(mode) {
	case ModeOff, ModeOptional, ModeRequired:
		return true
	default:
		return false
	}
}

func normalizeMode(mode string) string {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		return ModeOff
	}
	return m
}

// ParseTrustedProxies converts IP literals and CIDR strings into normalized networks.
func ParseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("proxyproto: invalid CIDR %q: %w", entry, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return nil, fmt.Errorf("proxyproto: invalid IP %q", entry)
		}
		nets = append(nets, singleHostNet(ip))
	}
	return nets, nil
}

func singleHostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	v6 := ip.To16()
	return &net.IPNet{IP: v6, Mask: net.CIDRMask(128, 128)}
}

// WrapListener wraps ln to inspect incoming connections for PROXY protocol headers
// when cfg.Mode is optional or required.
func WrapListener(ln net.Listener, cfg Config) net.Listener {
	if normalizeMode(cfg.Mode) == ModeOff || ln == nil {
		return ln
	}
	cfg.Mode = normalizeMode(cfg.Mode)
	if cfg.ReadHeaderTimeout <= 0 {
		cfg.ReadHeaderTimeout = defaultHeaderTimeout
	}
	if cfg.OptionalTimeout <= 0 {
		cfg.OptionalTimeout = defaultOptionalTimeout
	}
	return &listener{Listener: ln, cfg: cfg}
}

type listener struct {
	net.Listener
	cfg Config
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		wrapped, ok := l.wrapConn(c)
		if !ok {
			closeQuiet(c)
			continue
		}
		return wrapped, nil
	}
}

func (l *listener) wrapConn(c net.Conn) (net.Conn, bool) {
	if !isTrustedPeer(c.RemoteAddr(), l.cfg.TrustedProxies) {
		return c, l.cfg.Mode == ModeOptional
	}
	return readProxyHeader(c, l.cfg)
}

func isTrustedPeer(addr net.Addr, nets []*net.IPNet) bool {
	if addr == nil || len(nets) == 0 {
		return false
	}
	ip := extractIP(addr)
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

func extractIP(addr net.Addr) net.IP {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return net.ParseIP(addr.String())
	}
	return net.ParseIP(host)
}

func readProxyHeader(c net.Conn, cfg Config) (net.Conn, bool) {
	timeout := cfg.ReadHeaderTimeout
	if cfg.Mode == ModeOptional {
		timeout = cfg.OptionalTimeout
	}
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, false
	}
	firstByte := make([]byte, 1)
	n, err := c.Read(firstByte)
	if err != nil || n == 0 {
		if cfg.Mode == ModeOptional && isTimeoutErr(err) {
			return c, clearDeadline(c)
		}
		return nil, false
	}
	if err := c.SetReadDeadline(time.Now().Add(cfg.ReadHeaderTimeout)); err != nil {
		return nil, false
	}
	return dispatchPrefix(c, firstByte[0], cfg.Mode == ModeOptional)
}

func dispatchPrefix(c net.Conn, first byte, optional bool) (net.Conn, bool) {
	switch first {
	case 'P':
		return readV1(c, first, optional)
	case 0x0D:
		return readV2(c, first, optional)
	default:
		if !optional {
			return nil, false
		}
		return &prefixedConn{Conn: c, buf: []byte{first}}, clearDeadline(c)
	}
}

func readV1(c net.Conn, first byte, optional bool) (net.Conn, bool) {
	buf := make([]byte, 0, maxV1LineBytes)
	buf = append(buf, first)
	var b [1]byte
	for len(buf) < maxV1LineBytes {
		n, err := c.Read(b[:])
		if n > 0 {
			buf = append(buf, b[0])
			if optional && !matchesV1Prefix(buf) {
				return &prefixedConn{Conn: c, buf: buf}, clearDeadline(c)
			}
			if hasCRLF(buf) {
				return buildV1Conn(c, string(buf[:len(buf)-2]))
			}
		}
		if err != nil {
			return handleV1ReadErr(c, buf, optional, err)
		}
	}
	return nil, false
}

func hasCRLF(buf []byte) bool {
	return len(buf) >= 2 && buf[len(buf)-2] == '\r' && buf[len(buf)-1] == '\n'
}

func handleV1ReadErr(c net.Conn, buf []byte, optional bool, err error) (net.Conn, bool) {
	if optional && isTimeoutErr(err) && !strings.HasPrefix(string(buf), "PROXY ") {
		return &prefixedConn{Conn: c, buf: buf}, clearDeadline(c)
	}
	return nil, false
}

func matchesV1Prefix(buf []byte) bool {
	const pfx = "PROXY "
	if len(buf) <= len(pfx) {
		return strings.HasPrefix(pfx, string(buf))
	}
	return strings.HasPrefix(string(buf), pfx)
}

func buildV1Conn(c net.Conn, line string) (net.Conn, bool) {
	if !strings.HasPrefix(line, "PROXY ") || !clearDeadline(c) {
		return nil, false
	}
	parts := strings.Split(line, " ")
	if len(parts) < 2 {
		return nil, false
	}
	if parts[1] == "UNKNOWN" {
		return c, true
	}
	return parseV1Endpoints(c, parts)
}

func parseV1Endpoints(c net.Conn, parts []string) (net.Conn, bool) {
	if (parts[1] != "TCP4" && parts[1] != "TCP6") || len(parts) != 6 {
		return nil, false
	}
	srcIP, dstIP := net.ParseIP(parts[2]), net.ParseIP(parts[3])
	srcPort, err1 := parsePort(parts[4])
	dstPort, err2 := parsePort(parts[5])
	if !validV1Family(parts[1], srcIP, dstIP) || err1 != nil || err2 != nil {
		return nil, false
	}
	return &prefixedConn{
		Conn:   c,
		remote: &net.TCPAddr{IP: srcIP, Port: srcPort},
		local:  &net.TCPAddr{IP: dstIP, Port: dstPort},
	}, true
}

func validV1Family(proto string, src, dst net.IP) bool {
	if src == nil || dst == nil {
		return false
	}
	if proto == "TCP4" {
		return src.To4() != nil && dst.To4() != nil
	}
	return src.To4() == nil && dst.To4() == nil
}

func parsePort(raw string) (int, error) {
	p, err := strconv.Atoi(raw)
	if err != nil || p < 0 || p > 65535 {
		return 0, errors.New("proxyproto: invalid port")
	}
	return p, nil
}

func readV2(c net.Conn, first byte, optional bool) (net.Conn, bool) {
	sigBuf := make([]byte, len(v2Signature))
	sigBuf[0] = first
	if err := readFullOrMatch(c, sigBuf, 1, optional); err != nil {
		var mismatch *sigMismatchError
		if optional && errors.As(err, &mismatch) {
			return &prefixedConn{Conn: c, buf: mismatch.read}, clearDeadline(c)
		}
		return nil, false
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, false
	}
	return parseV2Header(c, hdr)
}

type sigMismatchError struct {
	read []byte
}

func (e *sigMismatchError) Error() string { return "not proxy v2 signature" }

func readFullOrMatch(c net.Conn, sig []byte, pos int, optional bool) error {
	for pos < len(sig) {
		n, err := c.Read(sig[pos:])
		if n > 0 {
			if mismatch := checkV2Slice(sig, pos, n, optional); mismatch != nil {
				return mismatch
			}
			pos += n
		}
		if err != nil {
			if optional && isTimeoutErr(err) {
				return &sigMismatchError{read: sig[:pos]}
			}
			return err
		}
	}
	return nil
}

func checkV2Slice(sig []byte, pos, n int, optional bool) error {
	for i := pos; i < pos+n; i++ {
		if sig[i] != v2Signature[i] {
			if optional {
				return &sigMismatchError{read: sig[:pos+n]}
			}
			return errors.New("proxyproto: invalid v2 signature")
		}
	}
	return nil
}

func parseV2Header(c net.Conn, hdr [4]byte) (net.Conn, bool) {
	verCmd := hdr[0]
	if (verCmd & 0xF0) != 0x20 {
		return nil, false
	}
	cmd := verCmd & 0x0F
	fam := hdr[1]
	addrLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if addrLen > maxV2ExtraBytes {
		return nil, false
	}
	payload := make([]byte, addrLen)
	if _, err := io.ReadFull(c, payload); err != nil {
		return nil, false
	}
	if !clearDeadline(c) {
		return nil, false
	}
	if cmd == 0x00 {
		return c, true // LOCAL command keeps socket addresses
	}
	if cmd != 0x01 {
		return nil, false
	}
	return decodeV2Addrs(c, fam, payload)
}

func decodeV2Addrs(c net.Conn, fam byte, payload []byte) (net.Conn, bool) {
	switch fam {
	case 0x11, 0x12: // AF_INET STREAM/DGRAM
		if len(payload) < 12 {
			return nil, false
		}
		srcIP := append(net.IP(nil), payload[0:4]...)
		dstIP := append(net.IP(nil), payload[4:8]...)
		srcPort := int(binary.BigEndian.Uint16(payload[8:10]))
		dstPort := int(binary.BigEndian.Uint16(payload[10:12]))
		return &prefixedConn{
			Conn:   c,
			remote: &net.TCPAddr{IP: srcIP, Port: srcPort},
			local:  &net.TCPAddr{IP: dstIP, Port: dstPort},
		}, true
	case 0x21, 0x22: // AF_INET6 STREAM/DGRAM
		if len(payload) < 36 {
			return nil, false
		}
		srcIP := append(net.IP(nil), payload[0:16]...)
		dstIP := append(net.IP(nil), payload[16:32]...)
		srcPort := int(binary.BigEndian.Uint16(payload[32:34]))
		dstPort := int(binary.BigEndian.Uint16(payload[34:36]))
		return &prefixedConn{
			Conn:   c,
			remote: &net.TCPAddr{IP: srcIP, Port: srcPort},
			local:  &net.TCPAddr{IP: dstIP, Port: dstPort},
		}, true
	case 0x00: // AF_UNSPEC
		return c, true
	default:
		return nil, false
	}
}

type prefixedConn struct {
	net.Conn
	buf    []byte
	remote net.Addr
	local  net.Addr
}

func (p *prefixedConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (p *prefixedConn) RemoteAddr() net.Addr {
	if p.remote != nil {
		return p.remote
	}
	return p.Conn.RemoteAddr()
}

func (p *prefixedConn) LocalAddr() net.Addr {
	if p.local != nil {
		return p.local
	}
	return p.Conn.LocalAddr()
}

func clearDeadline(c net.Conn) bool {
	return c.SetReadDeadline(time.Time{}) == nil
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func closeQuiet(c net.Conn) {
	if err := c.Close(); err != nil {
		return
	}
}
