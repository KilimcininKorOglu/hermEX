package sasl

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseXOAUTH2(t *testing.T) {
	valid := "user=alice@example.com\x01auth=Bearer eyJ.abc.def\x01\x01"
	c, ok := ParseXOAUTH2(valid)
	if !ok || c.User != "alice@example.com" || c.Token != "eyJ.abc.def" {
		t.Fatalf("ParseXOAUTH2(valid) = %+v, %v", c, ok)
	}
	c2, ok := ParseXOAUTH2("user=bob@example.com\x01auth=bearer tok=123\x01\x01")
	if !ok || c2.User != "bob@example.com" || c2.Token != "tok=123" {
		t.Fatalf("ParseXOAUTH2(case+equals) = %+v, %v", c2, ok)
	}
	assertXOAUTH2Refusals(t)
}

func assertXOAUTH2Refusals(t *testing.T) {
	t.Helper()
	bad := []string{
		"",
		"user=alice@example.com\x01auth=Bearer tok\x01",
		"user=alice@example.com\x01auth=Basic dXNlcjpw\x01\x01",
		"user=\x01auth=Bearer tok\x01\x01",
		"user=alice@example.com\x01auth=Bearer \x01\x01",
		"auth=Bearer tok\x01\x01",
		"user=alice@example.com\x01\x01",
		"user=alice@example.com\x01auth=Bearer a b\x01\x01",
	}
	for _, in := range bad {
		if got, ok := ParseXOAUTH2(in); ok {
			t.Errorf("ParseXOAUTH2(%q) = %+v, want refusal", in, got)
		}
	}
}

func TestParseOAUTHBEARERValid(t *testing.T) {
	rfcExample := "n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmT\x01\x01"
	c, ok := ParseOAUTHBEARER(rfcExample)
	if !ok || c.User != "user@example.com" || c.Host != "server.example.com" || c.Port != 143 || c.Token != "vF9dft4qmT" {
		t.Fatalf("ParseOAUTHBEARER(RFC example) = %+v, %v", c, ok)
	}
	withEscape := "n,a=a=3Db=2Cc@example.com,\x01auth=BeArEr tok123\x01x-unknown=ignored\x01\x01"
	c2, ok := ParseOAUTHBEARER(withEscape)
	if !ok || c2.User != "a=b,c@example.com" || c2.Token != "tok123" {
		t.Fatalf("ParseOAUTHBEARER(escape) = %+v, %v", c2, ok)
	}
}

func TestParseOAUTHBEARERProbe(t *testing.T) {
	probe := "n,a=user@example.com,\x01host=server.example.com\x01port=143\x01auth=\x01\x01"
	cProbe, okProbe := ParseOAUTHBEARER(probe)
	if okProbe || !cProbe.Discovery {
		t.Fatalf("ParseOAUTHBEARER(probe) = %+v, %v; want ok=false Discovery=true", cProbe, okProbe)
	}
}

func TestParseOAUTHBEARERRefusals(t *testing.T) {
	bad := []string{
		"",
		"x,\x01auth=Bearer tok\x01\x01",
		"n,a=bad=99,\x01auth=Bearer tok\x01\x01",
		"n,\x01host=mail.test\x01port=99999\x01auth=Bearer tok\x01\x01",
		"n,\x01auth=Basic foo\x01\x01",
		"n,\x01auth=Bearer tok\x01",
		"n,a=u@x,\x01host=\x01auth=Bearer t\x01\x01",
	}
	for _, in := range bad {
		if got, ok := ParseOAUTHBEARER(in); ok {
			t.Errorf("ParseOAUTHBEARER(%q) = %+v, want refusal", in, got)
		}
	}
}

func decodeB64JSON(t *testing.T, b64 string) map[string]string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode error challenge: %v", err)
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal error challenge: %v", err)
	}
	return obj
}

func TestFormatOAuthErrors(t *testing.T) {
	obB64, ok := FormatOAUTHBEARERError("invalid_token", "openid email imap", "https://mail.example.com/.well-known/openid-configuration")
	if !ok {
		t.Fatal("FormatOAUTHBEARERError failed")
	}
	obObj := decodeB64JSON(t, obB64)
	if obObj["status"] != "invalid_token" || !strings.Contains(obObj["openid-configuration"], ".well-known/openid-configuration") {
		t.Fatalf("unexpected OAUTHBEARER JSON: %v", obObj)
	}

	xoB64, ok := FormatXOAUTH2Error("401", "https://mail.example.com/")
	if !ok {
		t.Fatal("FormatXOAUTH2Error failed")
	}
	xoObj := decodeB64JSON(t, xoB64)
	if xoObj["status"] != "401" || xoObj["schemes"] != "Bearer" {
		t.Fatalf("unexpected XOAUTH2 JSON: %v", xoObj)
	}
}
