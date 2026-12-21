package ews

import (
	"net/http"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestUpdateItemAutoResolveRetainsHigherSensitivityAndReportsConflictResults(t *testing.T) {
	t.Cleanup(func() { objectstore.RegisterItemVersionResolver(nil) })
	objectstore.RegisterItemVersionResolver(func(string) objectstore.ItemVersionPolicy {
		return objectstore.ItemVersionPolicy{
			Enabled:             true,
			IncludePersonal:     true,
			MaxRevisionsPerItem: 10,
			RetentionDays:       30,
		}
	})

	ts, dir := seededWithMessage(t, "Subject: Sensitive\r\n\r\nBody\r\n")
	fiResp, fi := soapPost(t, ts, findItemReq("inbox"), true)
	wantEq(t, "FindItem status", fiResp.StatusCode, http.StatusOK)
	itemID := itemIDRE.FindStringSubmatch(fi)[1]

	// Read an initial stale ChangeKey, then elevate Sensitivity and advance CN directly.
	st, msgs := inboxUIDs(t, dir)
	staleCK := changeKey(st, msgs[0].ID)
	if err := st.SetMessageProperties(msgs[0].ID, mapi.PropertyValues{
		{Tag: mapi.PrSensitivity, Value: int32(3)}, // Confidential
	}); err != nil {
		mustCloseStore(t, st)
		t.Fatalf("elevate sensitivity: %v", err)
	}
	mustCloseStore(t, st)

	req := wrapRequest(`<UpdateItem ConflictResolution="AutoResolve" xmlns="` + nsMessages + `">` +
		`<ItemChanges><t:ItemChange xmlns:t="` + nsTypes + `">` +
		`<t:ItemId Id="` + itemID + `" ChangeKey="` + staleCK + `"/>` +
		`<t:Updates>` +
		`<t:SetItemField><t:FieldURI FieldURI="item:Sensitivity"/>` +
		`<t:Message><t:Sensitivity>Normal</t:Sensitivity></t:Message></t:SetItemField>` +
		`<t:SetItemField><t:FieldURI FieldURI="item:Subject"/>` +
		`<t:Message><t:Subject>Merged Subject</t:Subject></t:Message></t:SetItemField>` +
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	resp, out := soapPost(t, ts, req, true)
	wantEq(t, "UpdateItem AutoResolve status", resp.StatusCode, http.StatusOK)
	if !strings.Contains(out, `ResponseClass="Success"`) {
		t.Fatalf("expected Success response, got: %s", out)
	}
	if !strings.Contains(out, `<t:ConflictResults><t:Count>1</t:Count></t:ConflictResults>`) &&
		!strings.Contains(out, `<ConflictResults><Count>1</Count></ConflictResults>`) {
		t.Fatalf("expected ConflictResults Count=1, got: %s", out)
	}

	st2, msgs2 := inboxUIDs(t, dir)
	defer mustCloseStore(t, st2)
	pv, err := st2.GetMessageProperties(msgs2[0].ID, mapi.PrSensitivity, mapi.PrSubject)
	if err != nil {
		t.Fatalf("read merged props: %v", err)
	}
	sens, ok := pv.Get(mapi.PrSensitivity)
	if !ok || sens.(int32) != 3 {
		t.Fatalf("expected higher stored Sensitivity=3 to be retained, got %v (ok=%v)", sens, ok)
	}
	subj, ok := pv.Get(mapi.PrSubject)
	if !ok || subj.(string) != "Merged Subject" {
		t.Fatalf("expected subject merge to apply, got %v (ok=%v)", subj, ok)
	}
}
