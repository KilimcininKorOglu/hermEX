package oxcmail

import (
	"strings"
	"testing"

	"hermex/internal/mapi"
)

func TestIRMHeaderImportExportRoundTrip(t *testing.T) {
	ids := map[mapi.PropertyName]uint16{}
	names := map[uint16]mapi.PropertyName{}
	next := uint16(0x8100)
	resolve := func(create bool, req []mapi.PropertyName) ([]uint16, error) {
		out := make([]uint16, len(req))
		for i, n := range req {
			id, ok := ids[n]
			if !ok && create {
				id = next
				next++
				ids[n] = id
				names[id] = n
			}
			out[i] = id
		}
		return out, nil
	}
	lookup := func(id uint16) (mapi.PropertyName, bool, error) {
		n, ok := names[id]
		return n, ok, nil
	}
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Protected\r\n" +
		"X-Hermex-IRM-Template: 00000000-0000-0000-0000-000000000000\r\n" +
		"X-Hermex-IRM-Owner: alice@acme.test\r\n" +
		"X-Hermex-IRM-Expires: 2030-01-01T00:00:00Z\r\n\r\nBody\r\n")
	msg, err := Import(raw, Options{Resolver: resolve})
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	exported, err := Export(msg, Options{PropName: lookup})
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	out := string(exported)
	for _, want := range []string{
		"X-Hermex-IRM-Template: 00000000-0000-0000-0000-000000000000",
		"X-Hermex-IRM-Owner: alice@acme.test",
		"X-Hermex-IRM-Expires: 2030-01-01T00:00:00Z",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("exported MIME missing %q:\n%s", want, out)
		}
	}
}
