package webmailapi

import (
	"reflect"
	"testing"
)

func TestExtractMailAuth(t *testing.T) {
	cases := []struct {
		name    string
		servID  string
		headers string
		want    *mailAuthJSON
	}{
		{
			name:    "own authserv-id pass",
			servID:  "mail.hermex.test",
			headers: "Authentication-Results: mail.hermex.test; spf=pass smtp.mailfrom=a@google.com; dkim=pass header.d=google.com; dmarc=pass header.from=google.com\r\n",
			want:    &mailAuthJSON{SPF: "pass", DKIM: "pass", DKIMDomain: "google.com", DMARC: "pass"},
		},
		{
			name:    "forged foreign authserv-id ignored",
			servID:  "mail.hermex.test",
			headers: "Authentication-Results: evil.example; spf=pass; dkim=pass header.d=bank.example; dmarc=pass\r\n",
			want:    nil,
		},
		{
			name:   "mixed headers picks own only",
			servID: "mail.hermex.test",
			headers: "Authentication-Results: mail.hermex.test; spf=fail; dkim=none; dmarc=fail\r\n" +
				"Authentication-Results: external.relay; spf=pass; dkim=pass header.d=spoof.example; dmarc=pass\r\n",
			want: &mailAuthJSON{SPF: "fail", DKIM: "none", DMARC: "fail"},
		},
		{
			name:    "empty authserv-id fails closed",
			servID:  "",
			headers: "Authentication-Results: mail.hermex.test; dkim=pass header.d=google.com\r\n",
			want:    nil,
		},
		{
			name:    "multiple dkim prefers pass",
			servID:  "mail.hermex.test",
			headers: "Authentication-Results: mail.hermex.test; dkim=fail header.d=bad.example; dkim=pass header.d=good.example; dmarc=pass\r\n",
			want:    &mailAuthJSON{DKIM: "pass", DKIMDomain: "good.example", DMARC: "pass"},
		},
		{
			name:    "bimi verdict included",
			servID:  "mail.hermex.test",
			headers: "Authentication-Results: mail.hermex.test; spf=pass; dkim=pass header.d=brand.example; dmarc=pass; bimi=pass header.d=brand.example\r\n",
			want:    &mailAuthJSON{SPF: "pass", DKIM: "pass", DKIMDomain: "brand.example", DMARC: "pass", BIMI: "pass"},
		},
	}

	for idx := range cases {
		tc := cases[idx]
		raw := []byte(tc.headers + "From: s@example.com\r\nSubject: x\r\n\r\nhi\r\n")
		got := extractMailAuth(raw, tc.servID)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestMailAuthDetailEndpoint(t *testing.T) {
	ownRaw := "Authentication-Results: mail.hermex.test; spf=pass smtp.mailfrom=a@google.com; dkim=pass header.d=google.com; dmarc=pass\r\n" +
		"From: s@google.com\r\nSubject: verified\r\n\r\nhi\r\n"
	ownDetail := readDetail(t, ownRaw)
	got, ok := ownDetail["auth"].(map[string]any)
	if !ok {
		t.Fatalf("missing auth object in mail detail: %v", ownDetail["auth"])
	}
	wantAuth := map[string]any{
		"spf":        "pass",
		"dkim":       "pass",
		"dkimDomain": "google.com",
		"dmarc":      "pass",
	}
	if !reflect.DeepEqual(got, wantAuth) {
		t.Fatalf("auth = %v, want %v", got, wantAuth)
	}

	forgedRaw := "Authentication-Results: attacker.example; spf=pass; dkim=pass header.d=bank.example; dmarc=pass\r\n" +
		"From: phish@bank.example\r\nSubject: forged\r\n\r\nhi\r\n"
	forgedDetail := readDetail(t, forgedRaw)
	if forgedDetail["auth"] != nil {
		t.Fatalf("forged foreign header surfaced auth = %v, want nil", forgedDetail["auth"])
	}
}
