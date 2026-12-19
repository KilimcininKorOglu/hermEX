package voting

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// msOxomsg45Vector is the exact 209-byte PidLidVerbStream payload from
// [MS-OXOMSG] section 4.5 ("Yes", "No", "Maybe", SendBehavior=2 prompt).
const msOxomsg45Vector = "" +
	"02010300000004000000035965730849" +
	"504d2e4e6f7465000359657300000000" +
	"00000000000100000002000000020000" +
	"0001000000ffffffff04000000024e6f" +
	"0849504d2e4e6f746500024e6f000000" +
	"00000000000001000000020000000200" +
	"000002000000ffffffff04000000054d" +
	"617962650849504d2e4e6f746500054d" +
	"61796265000000000000000000010000" +
	"00020000000200000003000000ffffff" +
	"ff040103590065007300035900650073" +
	"00024e006f00024e006f00054d006100" +
	"790062006500054d0061007900620065" +
	"00"

func TestVerbStreamMatchesSpecVector45(t *testing.T) {
	want, err := hex.DecodeString(msOxomsg45Vector)
	if err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	opts := []Option{
		{ID: 1, Label: "Yes", SendBehavior: SendBehaviorPrompt},
		{ID: 2, Label: "No", SendBehavior: SendBehaviorPrompt},
		{ID: 3, Label: "Maybe", SendBehavior: SendBehaviorPrompt},
	}
	got, err := EncodeVerbStream(opts)
	if err != nil {
		t.Fatalf("EncodeVerbStream: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encoded mismatch:\ngot  (%d): %x\nwant (%d): %x", len(got), got, len(want), want)
	}
	decoded, err := DecodeVerbStream(want)
	if err != nil || len(decoded) != 3 || decoded[0].Label != "Yes" || decoded[2].ID != 3 || decoded[2].SendBehavior != SendBehaviorPrompt {
		t.Fatalf("DecodeVerbStream = (%+v, %v)", decoded, err)
	}
}

func TestVerbStreamTurkishUnicodeAndUnknownVerbType(t *testing.T) {
	opts, err := NormalizeOptions([]string{"Şartlı Onay", "Reddet", "şartlı onay"}, SendBehaviorAuto, 10, 40)
	if err != nil || len(opts) != 2 {
		t.Fatalf("NormalizeOptions = (%+v, %v)", opts, err)
	}
	blob, err := EncodeVerbStream(opts)
	if err != nil {
		t.Fatalf("EncodeVerbStream: %v", err)
	}
	assertUnknownVerbSkipped(t, blob)
	all, err := DecodeVerbStream(blob)
	if err != nil || len(all) != 2 || all[0].Label != "Şartlı Onay" || all[0].SendBehavior != SendBehaviorAuto {
		t.Fatalf("DecodeVerbStream Unicode = (%+v, %v)", all, err)
	}
}

func assertUnknownVerbSkipped(t *testing.T, blob []byte) {
	t.Helper()
	blob[6] = 0x09
	decoded, err := DecodeVerbStream(blob)
	if err != nil || len(decoded) != 1 || decoded[0].Label != "Reddet" {
		t.Fatalf("DecodeVerbStream filtered = (%+v, %v)", decoded, err)
	}
	blob[6] = 0x04
}

func TestVerbStreamRejectsHostilePayloads(t *testing.T) {
	cases := [][]byte{
		{},
		{0x02, 0x01, 0x01},
		{0x99, 0x01, 0x01, 0x00, 0x00, 0x00},
		{0x02, 0x01, 0x00, 0x00, 0x00, 0x00},
		{0x02, 0x01, 0xFF, 0xFF, 0xFF, 0xFF},
		{0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x05, 'A'},
	}
	for i := range cases {
		if _, err := DecodeVerbStream(cases[i]); err == nil {
			t.Fatalf("case %d: expected error for malformed stream", i)
		}
	}
	if _, err := NormalizeOptions([]string{"Good", "Bad\r\nHeader"}, SendBehaviorPrompt, 10, 40); err == nil {
		t.Fatal("expected CRLF rejection")
	}
	if _, err := NormalizeOptions([]string{"One"}, SendBehaviorPrompt, 10, 40); err == nil {
		t.Fatal("expected minimum two-option rejection")
	}
}

func TestHeadersRoundTripAndSpoofStrip(t *testing.T) {
	opts := []Option{{ID: 1, Label: "Onayla", SendBehavior: SendBehaviorAuto}, {ID: 2, Label: "Reddet", SendBehavior: SendBehaviorAuto}}
	base := []byte("From: a@example.test\r\nSubject: Test\r\nX-Hermex-Voting-Response: fake\r\n\r\nBody")
	withOpts := AddVotingHeaders(base, opts)
	if strings.Contains(string(withOpts), "fake") {
		t.Fatalf("existing header was not stripped: %s", withOpts)
	}
	parsed := ParseOptionsHeader(EncodeOptionsHeader(opts), SendBehaviorAuto)
	if len(parsed) != 2 || parsed[0].Label != "Onayla" {
		t.Fatalf("ParseOptionsHeader = %+v", parsed)
	}
	withResp := AddResponseHeader(withOpts, "Onayla")
	if got := ParseResponseHeader(EncodeResponseHeader("Onayla")); got != "Onayla" {
		t.Fatalf("ParseResponseHeader = %q", got)
	}
	if !strings.Contains(string(withResp), HeaderResponse+":") {
		t.Fatalf("missing response header: %s", withResp)
	}
}
