package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type fakeDedupDir struct {
	directory.StaticAccounts
	settings directory.ContactDedupSettings
	found    bool
	records  []directory.ContactMergeRecord
}

func (f *fakeDedupDir) GetContactDedupSettings() (directory.ContactDedupSettings, bool, error) {
	if !f.found {
		return directory.DefaultContactDedupSettings(), false, nil
	}
	return f.settings, true, nil
}

func (f *fakeDedupDir) CreateContactMergeRecord(rec directory.ContactMergeRecord) (int64, error) {
	rec.ID = int64(len(f.records) + 1)
	f.records = append(f.records, rec)
	return rec.ID, nil
}

func (f *fakeDedupDir) ListContactMergeRecords(mailbox string, _ int) ([]directory.ContactMergeRecord, error) {
	out := []directory.ContactMergeRecord{}
	for i := range f.records {
		if strings.EqualFold(f.records[i].MailboxEmail, mailbox) {
			r := f.records[i]
			r.SnapshotJSON = ""
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeDedupDir) GetContactMergeRecordForMailbox(id int64, mailbox string) (directory.ContactMergeRecord, bool, error) {
	for i := range f.records {
		if f.records[i].ID == id && strings.EqualFold(f.records[i].MailboxEmail, mailbox) {
			return f.records[i], true, nil
		}
	}
	return directory.ContactMergeRecord{}, false, nil
}

func (f *fakeDedupDir) MarkContactMergeUndone(id int64, mailbox string) (bool, error) {
	for i := range f.records {
		if f.records[i].ID == id && strings.EqualFold(f.records[i].MailboxEmail, mailbox) && !f.records[i].Undone {
			f.records[i].Undone = true
			return true, nil
		}
	}
	return false, nil
}

func TestWebmailContactDedupScanMergeUndoAndPolicyDisable(t *testing.T) {
	dir := t.TempDir()
	id1, id2 := seedWebmailDupContacts(t, dir)
	accs := &fakeDedupDir{
		StaticAccounts: directory.StaticAccounts{"alice@webmail.test": {Password: "pw", MailboxPath: dir}},
		settings:       directory.DefaultContactDedupSettings(),
		found:          true,
	}
	secret := []byte("01234567890123456789012345678901")
	srv := NewServer(accs, accs, nil, "localhost", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{
		Email:   "alice@webmail.test",
		Mailbox: dir,
		Jti:     "test-jti",
		Exp:     time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	assertWebmailDedupFlow(t, srv, tok, accs, id1, id2)
}

func seedWebmailDupContacts(t *testing.T, dir string) (int64, int64) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	ids, err := st.GetNamedPropIDs(true, []mapi.PropertyName{mapi.NameEmail1Address})
	if err != nil {
		t.Fatalf("named props: %v", err)
	}
	emTag := mapi.MakeTag(ids[0], mapi.PtUnicode)
	id1, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada Lovelace"},
		{Tag: emTag, Value: "ada@webmail.test"},
	}})
	if err != nil {
		t.Fatalf("seed 1: %v", err)
	}
	id2, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada L"},
		{Tag: emTag, Value: "ada@webmail.test"},
		{Tag: mapi.PrCompanyName, Value: "Webmail Co"},
	}})
	if err != nil {
		t.Fatalf("seed 2: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return id1, id2
}

func assertWebmailDedupFlow(t *testing.T, srv *Server, tok string, accs *fakeDedupDir, id1, id2 int64) {
	t.Helper()
	scanRec := callDedupJSON(srv, tok, http.MethodPost, "/api/v1/contacts/dedup/scan", `{}`)
	if scanRec.Code != http.StatusOK || !strings.Contains(scanRec.Body.String(), `"clusters":[{`) {
		t.Fatalf("scan status=%d body=%s", scanRec.Code, scanRec.Body.String())
	}
	mergeBody, err := json.Marshal(map[string]any{"primary_id": id1, "secondary_ids": []int64{id2}})
	if err != nil {
		t.Fatalf("marshal merge: %v", err)
	}
	mergeRec := callDedupJSON(srv, tok, http.MethodPost, "/api/v1/contacts/dedup/merge", string(mergeBody))
	if mergeRec.Code != http.StatusOK || !strings.Contains(mergeRec.Body.String(), `"history_id":1`) {
		t.Fatalf("merge status=%d body=%s", mergeRec.Code, mergeRec.Body.String())
	}
	undoRec := callDedupJSON(srv, tok, http.MethodPost, "/api/v1/contacts/dedup/undo/"+strconv.Itoa(1), `{}`)
	if undoRec.Code != http.StatusOK {
		t.Fatalf("undo status=%d body=%s", undoRec.Code, undoRec.Body.String())
	}
	accs.settings.Enabled = false
	offRec := callDedupJSON(srv, tok, http.MethodPost, "/api/v1/contacts/dedup/scan", `{}`)
	if offRec.Code != http.StatusForbidden {
		t.Fatalf("disabled policy must return 403, got %d", offRec.Code)
	}
}

func callDedupJSON(srv *Server, tok, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}
