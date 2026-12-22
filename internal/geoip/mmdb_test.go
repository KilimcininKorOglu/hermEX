package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func encodeMMDBStr(s string) []byte {
	b := []byte(s)
	var out []byte
	out = append(out, encodeMMDBCtrl(2, len(b))...)
	return append(out, b...)
}

func encodeMMDBUint32(v uint32) []byte {
	raw := []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	return append(encodeMMDBCtrl(6, len(raw)), raw...)
}

func encodeMMDBUint16(v uint16) []byte {
	raw := []byte{byte(v >> 8), byte(v)}
	return append(encodeMMDBCtrl(5, len(raw)), raw...)
}

func encodeMMDBCtrl(typeNum, size int) []byte {
	return []byte{byte((typeNum << 5) | size)}
}

func buildTestMMDB(t *testing.T) string {
	t.Helper()
	// Single root node (node_count=1, record_size=24):
	// bit 0 -> data offset 0 (Istanbul, Turkey), bit 1 -> node_count (miss).
	var buf []byte
	// Left record = 1 + 16 + 0 = 17, right record = 1 (not found).
	buf = append(buf, 0, 0, 17, 0, 0, 1)
	buf = append(buf, make([]byte, dataSepLen)...)
	// Data section: { "city": { "names": { "en": "Istanbul" } }, "country": { "iso_code": "TR", "names": { "en": "Turkey" } } }
	buf = append(buf, encodeMMDBCtrl(7, 2)...)
	buf = append(buf, encodeMMDBStr("city")...)
	buf = append(buf, encodeMMDBCtrl(7, 1)...)
	buf = append(buf, encodeMMDBStr("names")...)
	buf = append(buf, encodeMMDBCtrl(7, 1)...)
	buf = append(buf, encodeMMDBStr("en")...)
	buf = append(buf, encodeMMDBStr("Istanbul")...)
	buf = append(buf, encodeMMDBStr("country")...)
	buf = append(buf, encodeMMDBCtrl(7, 2)...)
	buf = append(buf, encodeMMDBStr("iso_code")...)
	buf = append(buf, encodeMMDBStr("TR")...)
	buf = append(buf, encodeMMDBStr("names")...)
	buf = append(buf, encodeMMDBCtrl(7, 1)...)
	buf = append(buf, encodeMMDBStr("en")...)
	buf = append(buf, encodeMMDBStr("Turkey")...)

	buf = append(buf, metaMarker...)
	buf = append(buf, encodeMMDBCtrl(7, 3)...)
	buf = append(buf, encodeMMDBStr("node_count")...)
	buf = append(buf, encodeMMDBUint32(1)...)
	buf = append(buf, encodeMMDBStr("record_size")...)
	buf = append(buf, encodeMMDBUint16(24)...)
	buf = append(buf, encodeMMDBStr("ip_version")...)
	buf = append(buf, encodeMMDBUint16(4)...)

	p := filepath.Join(t.TempDir(), "test.mmdb")
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClassifyAndPrefix(t *testing.T) {
	cases := []struct {
		ip     string
		scope  string
		prefix string
	}{
		{"127.0.0.1:443", "local", "127.0.0.0/24"},
		{"10.20.30.40", "private", "10.20.30.0/24"},
		{"192.168.1.99", "private", "192.168.1.0/24"},
		{"8.8.8.8", "public", "8.8.8.0/24"},
		{"2001:db8:abcd:1234::1", "public", "2001:db8:abcd::/48"},
		{"::ffff:198.51.100.7", "public", "198.51.100.0/24"},
		{"not-an-ip", "unknown", ""},
	}
	for _, tc := range cases {
		if got := ClassifyIP(tc.ip); got != tc.scope {
			t.Errorf("ClassifyIP(%q) = %q, want %q", tc.ip, got, tc.scope)
		}
		if got := IPPrefix(tc.ip); got != tc.prefix {
			t.Errorf("IPPrefix(%q) = %q, want %q", tc.ip, got, tc.prefix)
		}
	}
}

func TestResolverMMDBLookupAndFallback(t *testing.T) {
	path := buildTestMMDB(t)
	var r Resolver

	loc, err := r.Lookup(path, "1.2.3.4")
	if err != nil {
		t.Fatalf("Lookup hit err: %v", err)
	}
	if loc.Label != "Istanbul, Turkey" || loc.CountryCode != "TR" {
		t.Fatalf("Lookup hit = %+v, want Istanbul, Turkey / TR", loc)
	}

	miss, err := r.Lookup(path, "203.0.113.5")
	if err != nil {
		t.Fatalf("Lookup miss err: %v", err)
	}
	if miss.Label != "public" || miss.CountryCode != "" {
		t.Fatalf("Lookup miss = %+v, want public", miss)
	}

	fallback, err := r.Lookup(filepath.Join(t.TempDir(), "missing.mmdb"), "10.0.0.5")
	if err == nil {
		t.Fatal("expected error for missing mmdb path")
	}
	if fallback.Label != "private" {
		t.Fatalf("fallback label = %q, want private", fallback.Label)
	}
}
