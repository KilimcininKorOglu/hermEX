package contactdedup

import (
	"encoding/base64"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type fakeGAL struct {
	profiles map[string]GALProfile
}

func (f fakeGAL) LookupByEmails(_ string, _ []string) (map[string]GALProfile, error) {
	return f.profiles, nil
}

func TestEnrichScanAndApplyRespectExistingFieldsAndSafeURLs(t *testing.T) {
	st := openTestStore(t)
	cid := makeContact(t, st, int64(mapi.PrivateFIDContacts), "", []string{"bob@corp.test"}, mapi.PropertyValues{
		{Tag: mapi.PrCompanyName, Value: "Existing Corp"},
	})
	if _, err := st.CreateMessage(int64(mapi.PrivateFIDInbox), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Note"},
		{Tag: mapi.PrSenderEmailAddress, Value: "bob@corp.test"},
		{Tag: mapi.PrSenderName, Value: "Bob\r\nDemir"},
		{Tag: mapi.PrBody, Value: "Selam,\n\n--\nBob Demir\nMobile: +90 555 222 33 44\nWeb: https://bob.example.com\njavascript:alert(1)"},
	}}); err != nil {
		t.Fatalf("seed inbox mail: %v", err)
	}
	photo := base64.StdEncoding.EncodeToString([]byte("PNGPHOTO"))
	gal := fakeGAL{profiles: map[string]GALProfile{
		"bob@corp.test": {
			Email:      "bob@corp.test",
			Company:    "Should Not Overwrite",
			Department: "Engineering",
			JobTitle:   "Lead",
			WebPage:    "javascript:alert(9)",
			PhotoB64:   photo,
		},
	}}
	scanRes, err := ScanEnrichment(st, "alice@corp.test", gal, EnrichScanOptions{AllowGAL: true, AllowMail: true, MaxMessages: 50})
	if err != nil {
		t.Fatalf("ScanEnrichment: %v", err)
	}
	if len(scanRes.Suggestions) != 1 || scanRes.Suggestions[0].ContactID != cid {
		t.Fatalf("unexpected suggestions: %+v", scanRes.Suggestions)
	}
	assertEnrichFields(t, scanRes.Suggestions[0].Changes)

	assertAppliedEnrichment(t, st, cid, scanRes.Suggestions[0].Changes)
}

func assertAppliedEnrichment(t *testing.T, st *objectstore.Store, cid int64, changes []EnrichFieldChange) {
	t.Helper()
	applyRes, err := ApplyEnrichment(st, []EnrichApplyItem{{ContactID: cid, Changes: changes}})
	if err != nil {
		t.Fatalf("ApplyEnrichment: %v", err)
	}
	if applyRes.UpdatedContacts != 1 || applyRes.UpdatedFields < 4 {
		t.Fatalf("applyRes = %+v", applyRes)
	}
	msg, err := st.OpenMessage(cid)
	if err != nil {
		t.Fatalf("open contact: %v", err)
	}
	if msgStr(msg, mapi.PrCompanyName) != "Existing Corp" {
		t.Fatalf("existing company overwritten: %q", msgStr(msg, mapi.PrCompanyName))
	}
	if msgStr(msg, mapi.PrDisplayName) != "Bob Demir" || msgStr(msg, mapi.PrDepartmentName) != "Engineering" {
		t.Fatalf("expected GAL/mail fields applied, name=%q dept=%q", msgStr(msg, mapi.PrDisplayName), msgStr(msg, mapi.PrDepartmentName))
	}
}

func assertEnrichFields(t *testing.T, changes []EnrichFieldChange) {
	t.Helper()
	got := map[string]string{}
	for _, ch := range changes {
		got[ch.Field] = ch.Value
	}
	if _, exists := got["company"]; exists {
		t.Fatalf("must not suggest overwriting existing company: %+v", changes)
	}
	if got["department"] != "Engineering" || got["mobile_phone"] != "+90 555 222 33 44" {
		t.Fatalf("missing expected enrichments: %+v", got)
	}
	if got["web_page"] != "https://bob.example.com" {
		t.Fatalf("unsafe or wrong web_page: %q", got["web_page"])
	}
}
