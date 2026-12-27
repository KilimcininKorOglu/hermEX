package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

func TestWebmailDistListMSOXOCNTCAndRoundTrip(t *testing.T) {
	// Source: MS-OXOCNTC 2.2.2 + RFC 6350 KIND:group + Webmail contacts contract.
	// Verifies canonical MAPI properties written on create/update, PrBody notes preserved
	// when omitted on partial update, opaque WrappedEntryId preserved, legacy JSON readable
	// without leaking into notes/export, and KIND:group export.
	srv, token, box := webmailArchiveTestEnv(t)
	createdID := assertWebmailDistListCreateAndExport(t, srv, token, box)
	assertWebmailDistListPreservesOutlookState(t, srv, token, box, createdID)
	assertWebmailDistListLegacyFallback(t, srv, token, box)
}

func webmailCookieReq(method, path, token, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

func assertWebmailDistListCreateAndExport(t *testing.T, srv *Server, token, box string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, webmailCookieReq(http.MethodPost, "/api/v1/contacts", token,
		`{"name":"Sync Team","is_group":true,"notes":"Initial notes","categories":["Ops"],"member_entries":[{"name":"Alice Kaya","email":"alice@hermex.test"}]}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("create group status = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Contact contactJSON `json:"contact"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Contact.ID == "" {
		t.Fatalf("create parse err=%v body=%s", err, rec.Body.String())
	}
	expRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(expRec, webmailCookieReq(http.MethodGet, "/api/v1/contacts/"+out.Contact.ID+"/vcard", token, ""))
	if expRec.Code != http.StatusOK {
		t.Fatalf("export group status = %d", expRec.Code)
	}
	vcf := expRec.Body.String()
	for _, want := range []string{"KIND:group", "FN:Sync Team", `MEMBER;CN="Alice Kaya":mailto:alice@hermex.test`, "NOTE:Initial notes", "CATEGORIES:Ops"} {
		if !strings.Contains(vcf, want) {
			t.Fatalf("exported group vCard missing %q:\n%s", want, vcf)
		}
	}
	return out.Contact.ID
}

func assertWebmailDistListPreservesOutlookState(t *testing.T, srv *Server, token, box, groupID string) {
	t.Helper()
	wrapped := []byte{0, 0, 0, 0, 0xC0, 0x91, 0xAD, 0xD3, 0x55}
	objID := seedWebmailWrappedGroup(t, box, wrapped)

	updRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(updRec, webmailCookieReq(http.MethodPut, "/api/v1/contacts/"+groupID, token,
		`{"name":"Sync Team Renamed","is_group":true,"members":["alice@hermex.test","bob@hermex.test"]}`))
	if updRec.Code != http.StatusOK {
		t.Fatalf("update group status = %d body=%s", updRec.Code, updRec.Body.String())
	}

	st2, err := objectstore.OpenExisting(box)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestWebmailStore(t, st2)
	after, err := st2.OpenMessage(objID)
	if err != nil {
		t.Fatal(err)
	}
	if note := propString(after, mapi.PrBody); note != "Outlook preserved note" {
		t.Fatalf("Outlook note lost on partial Webmail update: %q", note)
	}
	got := oxvcard.ReadDistListMembers(after, oxvcard.Options{Resolver: st2.GetNamedPropIDs})
	if len(got) != 2 || !bytes.Equal(got[0].EntryID, wrapped) || got[0].Name != "Alice Kaya" {
		t.Fatalf("WrappedEntryId/name lost on partial Webmail update: %+v", got)
	}
}

func seedWebmailWrappedGroup(t *testing.T, box string, wrapped []byte) int64 {
	t.Helper()
	st, err := objectstore.OpenExisting(box)
	if err != nil {
		t.Fatal(err)
	}
	defer closeTestWebmailStore(t, st)
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	objs, lErr := st.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if lErr != nil || len(objs) != 1 {
		t.Fatalf("contacts count = %d err=%v", len(objs), lErr)
	}
	msg, oErr := st.OpenMessage(objs[0].ID)
	if oErr != nil {
		t.Fatal(oErr)
	}
	ms := oxvcard.ReadDistListMembers(msg, opt)
	ms[0].EntryID = wrapped
	if wErr := oxvcard.WriteDistListProps(msg, opt, "Sync Team", ms, nil); wErr != nil {
		t.Fatal(wErr)
	}
	msg.Props.Set(mapi.PrBody, "Outlook preserved note")
	if sErr := st.SetMessageProperties(objs[0].ID, msg.Props); sErr != nil {
		t.Fatal(sErr)
	}
	return objs[0].ID
}

func assertWebmailDistListLegacyFallback(t *testing.T, srv *Server, token, box string) {
	t.Helper()
	st, err := objectstore.OpenExisting(box)
	if err != nil {
		t.Fatal(err)
	}
	id, cErr := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
			{Tag: mapi.PrSubject, Value: "Legacy Group"},
			{Tag: mapi.PrBody, Value: `{"members":["legacy@hermex.test"]}`},
		},
	})
	closeTestWebmailStore(t, st)
	if cErr != nil || id <= 0 {
		t.Fatalf("seed legacy group err=%v", cErr)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, webmailCookieReq(http.MethodGet, "/api/v1/contacts", token, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("list contacts = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "legacy@hermex.test") || strings.Contains(rec.Body.String(), `{\"members\"`) {
		t.Fatalf("legacy group leaked raw JSON or missed member: %s", rec.Body.String())
	}
}
