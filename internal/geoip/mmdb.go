// Package geoip resolves IP addresses to coarse location labels using an
// optional local MaxMind DB (.mmdb) file. It never performs network requests.
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"strings"
	"sync"
)

const (
	dataSepLen    = 16
	maxMetaScan   = 128 * 1024
	maxMMDBBytes  = 256 * 1024 * 1024
	maxDecodeDeep = 16
)

var metaMarker = []byte("\xab\xcd\xefMaxMind.com")

// Location holds the resolved location label and ISO country code for an IP.
type Location struct {
	Label       string
	CountryCode string
}

// Resolver caches a single parsed MMDB file and reloads it on path/mtime/size changes.
type Resolver struct {
	mu      sync.RWMutex
	path    string
	modUnix int64
	size    int64
	db      *mmdb
}

var defaultResolver Resolver

// Lookup resolves ipStr using mmdbPath when non-empty and valid, otherwise
// falls back to IP scope classification (local, private, public, unknown).
func Lookup(mmdbPath, ipStr string) (Location, error) {
	return defaultResolver.Lookup(mmdbPath, ipStr)
}

// Lookup resolves ipStr using the resolver's cached MMDB file or IP scope fallback.
func (r *Resolver) Lookup(mmdbPath, ipStr string) (Location, error) {
	scope := ClassifyIP(ipStr)
	cleanPath := strings.TrimSpace(mmdbPath)
	if cleanPath == "" {
		return Location{Label: scope}, nil
	}
	addr, ok := parseAddr(ipStr)
	if !ok {
		return Location{Label: "unknown"}, nil
	}
	db, err := r.load(cleanPath)
	if err != nil {
		return Location{Label: scope}, err
	}
	rec, found, err := db.lookup(addr)
	if err != nil {
		return Location{Label: scope}, err
	}
	if !found {
		return Location{Label: scope}, nil
	}
	loc := extractLocation(rec)
	if loc.Label == "" {
		loc.Label = scope
	}
	return loc, nil
}

// ClassifyIP returns a privacy-safe scope label when no MMDB location matches.
func ClassifyIP(ipStr string) string {
	addr, ok := parseAddr(ipStr)
	if !ok {
		return "unknown"
	}
	if addr.IsLoopback() || addr.IsUnspecified() {
		return "local"
	}
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "private"
	}
	return "public"
}

// IPPrefix returns an IPv4 /24 or IPv6 /48 prefix string for device fingerprinting.
func IPPrefix(ipStr string) string {
	addr, ok := parseAddr(ipStr)
	if !ok {
		return ""
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return addr.String()
	}
	return p.Masked().String()
}

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ValidateMMDB verifies that data holds a readable MaxMind DB header and metadata.
func ValidateMMDB(data []byte) error {
	if len(data) == 0 || len(data) > maxMMDBBytes {
		return errors.New("geoip: invalid mmdb payload size")
	}
	_, err := parseMMDB(data)
	return err
}

// Reload parses path from disk and atomically replaces the cached MMDB handle.
func Reload(path string) error {
	return defaultResolver.Reload(path)
}

// Reload parses path from disk and atomically replaces the resolver's cached MMDB handle.
func (r *Resolver) Reload(path string) error {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return errors.New("geoip: empty mmdb path")
	}
	fi, err := os.Stat(cleanPath)
	if err != nil {
		return err
	}
	if fi.IsDir() || fi.Size() > maxMMDBBytes {
		return errors.New("geoip: invalid mmdb file")
	}
	// #nosec G304 -- cleanPath is an operator-configured GeoIP MMDB path validated by stat and size cap
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return err
	}
	db, err := parseMMDB(data)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.path = cleanPath
	r.modUnix = fi.ModTime().UnixNano()
	r.size = fi.Size()
	r.db = db
	r.mu.Unlock()
	return nil
}

func (r *Resolver) load(path string) (*mmdb, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() || fi.Size() > maxMMDBBytes {
		return nil, errors.New("geoip: invalid mmdb file")
	}
	mod := fi.ModTime().UnixNano()
	sz := fi.Size()

	r.mu.RLock()
	if r.path == path && r.modUnix == mod && r.size == sz && r.db != nil {
		db := r.db
		r.mu.RUnlock()
		return db, nil
	}
	r.mu.RUnlock()

	// #nosec G304 -- path is the operator-configured GeoIP MMDB path
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	db, err := parseMMDB(data)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.path = path
	r.modUnix = mod
	r.size = sz
	r.db = db
	r.mu.Unlock()
	return db, nil
}

type mmdb struct {
	data       []byte
	nodeCount  uint32
	recordSize uint16
	nodeBytes  uint64
	ipVersion  uint16
	treeSize   uint64
	dataStart  uint64
}

func parseMMDB(data []byte) (*mmdb, error) {
	scanStart := 0
	if len(data) > maxMetaScan {
		scanStart = len(data) - maxMetaScan
	}
	idx := bytes.LastIndex(data[scanStart:], metaMarker)
	if idx < 0 {
		return nil, errors.New("geoip: mmdb metadata marker not found")
	}
	// #nosec G115 -- scanStart, idx, and metaMarker length are non-negative slice offsets
	metaStart := uint64(scanStart + idx + len(metaMarker))
	val, _, err := decodeValue(data, metaStart, metaStart, 0)
	if err != nil {
		return nil, fmt.Errorf("geoip: decode metadata: %w", err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("geoip: mmdb metadata is not a map")
	}
	return buildMMDB(data, meta)
}

func buildMMDB(data []byte, meta map[string]any) (*mmdb, error) {
	nc := toUint64(meta["node_count"])
	rs := toUint64(meta["record_size"])
	iv := toUint64(meta["ip_version"])
	if nc == 0 || (rs != 24 && rs != 28 && rs != 32) || (iv != 4 && iv != 6) {
		return nil, errors.New("geoip: unsupported mmdb header values")
	}
	if nc > math.MaxUint32 {
		return nil, errors.New("geoip: node_count exceeds uint32")
	}
	nodeBytes := rs * 2 / 8
	treeSize := nc * nodeBytes
	dataStart := treeSize + dataSepLen
	if dataStart > uint64(len(data)) {
		return nil, errors.New("geoip: truncated mmdb search tree")
	}
	return &mmdb{
		data:      data,
		nodeCount: uint32(nc),
		// #nosec G115 -- rs is validated to 24, 28, or 32 above
		recordSize: uint16(rs),
		nodeBytes:  nodeBytes,
		// #nosec G115 -- iv is validated to 4 or 6 above
		ipVersion: uint16(iv),
		treeSize:  treeSize,
		dataStart: dataStart,
	}, nil
}

func (db *mmdb) lookup(addr netip.Addr) (map[string]any, bool, error) {
	bits := db.searchBits(addr)
	if len(bits) == 0 {
		return nil, false, nil
	}
	var node uint64
	for _, bit := range bits {
		if node >= uint64(db.nodeCount) {
			break
		}
		node = db.readNode(node, bit)
	}
	if node <= uint64(db.nodeCount) {
		return nil, false, nil
	}
	offset := db.treeSize + (node - uint64(db.nodeCount))
	if offset >= uint64(len(db.data)) {
		return nil, false, errors.New("geoip: data pointer out of bounds")
	}
	val, _, err := decodeValue(db.data, db.dataStart, offset, 0)
	if err != nil {
		return nil, false, err
	}
	rec, ok := val.(map[string]any)
	return rec, ok, nil
}

func (db *mmdb) searchBits(addr netip.Addr) []byte {
	if db.ipVersion == 4 {
		if !addr.Is4() {
			return nil
		}
		raw := addr.As4()
		return expandBits(raw[:])
	}
	if addr.Is4() {
		raw := addr.As4()
		var buf [16]byte
		copy(buf[12:], raw[:])
		return expandBits(buf[:])
	}
	raw := addr.As16()
	return expandBits(raw[:])
}

func expandBits(raw []byte) []byte {
	out := make([]byte, len(raw)*8)
	for i, b := range raw {
		for j := range 8 {
			out[i*8+j] = (b >> uint(7-j)) & 1
		}
	}
	return out
}

func (db *mmdb) readNode(node uint64, bit byte) uint64 {
	off := node * db.nodeBytes
	switch db.recordSize {
	case 24:
		pos := off + uint64(bit)*3
		return uint64(db.data[pos])<<16 | uint64(db.data[pos+1])<<8 | uint64(db.data[pos+2])
	case 28:
		mid := uint64(db.data[off+3])
		if bit == 0 {
			return ((mid & 0xf0) << 20) | uint64(db.data[off])<<16 | uint64(db.data[off+1])<<8 | uint64(db.data[off+2])
		}
		return ((mid & 0x0f) << 24) | uint64(db.data[off+4])<<16 | uint64(db.data[off+5])<<8 | uint64(db.data[off+6])
	default:
		pos := off + uint64(bit)*4
		return uint64(binary.BigEndian.Uint32(db.data[pos : pos+4]))
	}
}

func decodeValue(buf []byte, base, pos uint64, depth int) (any, uint64, error) {
	if depth > maxDecodeDeep || pos >= uint64(len(buf)) {
		return nil, pos, errors.New("geoip: invalid data offset or depth")
	}
	ctrl := buf[pos]
	pos++
	typeNum := int(ctrl >> 5)
	if typeNum == 1 {
		return decodePointer(buf, base, pos, ctrl, depth+1)
	}
	if typeNum == 0 {
		if pos >= uint64(len(buf)) {
			return nil, pos, errors.New("geoip: truncated extended type")
		}
		typeNum = int(buf[pos]) + 7
		pos++
	}
	size, nextPos, err := decodeSize(buf, pos, uint64(ctrl&0x1f))
	if err != nil {
		return nil, pos, err
	}
	return decodeTyped(buf, base, nextPos, typeNum, size, depth+1)
}

func decodePointer(buf []byte, base, pos uint64, ctrl byte, depth int) (any, uint64, error) {
	pSize := int((ctrl>>3)&0x03) + 1
	if pos+uint64(pSize) > uint64(len(buf)) {
		return nil, pos, errors.New("geoip: truncated pointer")
	}
	head := uint64(ctrl & 0x07)
	var ptr uint64
	switch pSize {
	case 1:
		ptr = (head << 8) | uint64(buf[pos])
	case 2:
		ptr = ((head << 16) | uint64(buf[pos])<<8 | uint64(buf[pos+1])) + 2048
	case 3:
		ptr = ((head << 24) | uint64(buf[pos])<<16 | uint64(buf[pos+1])<<8 | uint64(buf[pos+2])) + 526336
	default:
		ptr = uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
	}
	target := base + ptr
	val, _, err := decodeValue(buf, base, target, depth)
	return val, pos + uint64(pSize), err
}

func decodeSize(buf []byte, pos, raw uint64) (uint64, uint64, error) {
	if raw < 29 {
		return raw, pos, nil
	}
	extra := raw - 28
	if pos+extra > uint64(len(buf)) {
		return 0, pos, errors.New("geoip: truncated size")
	}
	switch raw {
	case 29:
		return 29 + uint64(buf[pos]), pos + 1, nil
	case 30:
		return 285 + uint64(buf[pos])<<8 + uint64(buf[pos+1]), pos + 2, nil
	default:
		return 65821 + uint64(buf[pos])<<16 + uint64(buf[pos+1])<<8 + uint64(buf[pos+2]), pos + 3, nil
	}
}

func decodeTyped(buf []byte, base, pos uint64, typeNum int, size uint64, depth int) (any, uint64, error) {
	switch typeNum {
	case 2:
		if pos+size > uint64(len(buf)) {
			return nil, pos, errors.New("geoip: truncated string")
		}
		return string(buf[pos : pos+size]), pos + size, nil
	case 5, 6, 9, 10:
		return decodeUint(buf, pos, size)
	case 7:
		return decodeMap(buf, base, pos, size, depth)
	case 11:
		return decodeArray(buf, base, pos, size, depth)
	case 14:
		return size != 0, pos, nil
	default:
		if pos+size > uint64(len(buf)) {
			return nil, pos, errors.New("geoip: truncated scalar")
		}
		return nil, pos + size, nil
	}
}

func decodeUint(buf []byte, pos, size uint64) (uint64, uint64, error) {
	if size > 16 || pos+size > uint64(len(buf)) {
		return 0, pos, errors.New("geoip: invalid uint size")
	}
	var out uint64
	for i := range size {
		out = (out << 8) | uint64(buf[pos+i])
	}
	return out, pos + size, nil
}

func decodeMap(buf []byte, base, pos, count uint64, depth int) (map[string]any, uint64, error) {
	if count > 4096 {
		return nil, pos, errors.New("geoip: map exceeds entry limit")
	}
	m := make(map[string]any, count)
	for range count {
		kVal, next, err := decodeValue(buf, base, pos, depth)
		if err != nil {
			return nil, next, err
		}
		key, ok := kVal.(string)
		if !ok {
			return nil, next, errors.New("geoip: map key is not string")
		}
		vVal, next2, err := decodeValue(buf, base, next, depth)
		if err != nil {
			return nil, next2, err
		}
		m[key] = vVal
		pos = next2
	}
	return m, pos, nil
}

func decodeArray(buf []byte, base, pos, count uint64, depth int) ([]any, uint64, error) {
	if count > 4096 {
		return nil, pos, errors.New("geoip: array exceeds entry limit")
	}
	arr := make([]any, 0, count)
	for range count {
		vVal, next, err := decodeValue(buf, base, pos, depth)
		if err != nil {
			return nil, next, err
		}
		arr = append(arr, vVal)
		pos = next
	}
	return arr, pos, nil
}

func toUint64(v any) uint64 {
	u, ok := v.(uint64)
	if !ok {
		return 0
	}
	return u
}

func extractLocation(rec map[string]any) Location {
	country := nestedMap(rec, "country")
	if len(country) == 0 {
		country = nestedMap(rec, "registered_country")
	}
	code := ""
	if rawCode, ok := country["iso_code"].(string); ok {
		code = rawCode
	}
	countryName := pickName(nestedMap(country, "names"))
	cityName := pickName(nestedMap(nestedMap(rec, "city"), "names"))
	label := countryName
	if cityName != "" && countryName != "" {
		label = cityName + ", " + countryName
	} else if cityName != "" {
		label = cityName
	}
	return Location{Label: strings.TrimSpace(label), CountryCode: strings.ToUpper(strings.TrimSpace(code))}
}

func nestedMap(m map[string]any, key string) map[string]any {
	sub, ok := m[key].(map[string]any)
	if !ok {
		return nil
	}
	return sub
}

func pickName(names map[string]any) string {
	if en, ok := names["en"].(string); ok && en != "" {
		return en
	}
	for _, v := range names {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return ""
}
