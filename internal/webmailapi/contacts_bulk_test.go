package webmailapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/avtest"
	"hermex/internal/contactio"
)

func TestBulkContactsExportVCFAndCSV(t *testing.T) {
	do := apiDo(t)

	wantStatus(t, "create ada", do(http.MethodPost, "/api/v1/contacts",
		`{"name":"Ada Lovelace","email":"ada@analytical.test","mobilePhone":"+44 20 7946 0001","anniversary":"1835-07-08","office":"Lab 1"}`), http.StatusOK)
	wantStatus(t, "create group", do(http.MethodPost, "/api/v1/contacts",
		`{"name":"Science","is_group":true,"members":["ada@analytical.test","alan@analytical.test"]}`), http.StatusOK)

	rec := do(http.MethodGet, "/api/v1/contacts/export", "")
	wantStatus(t, "export v4", rec, http.StatusOK)
	wantEq(t, "export cache-control", rec.Header().Get("Cache-Control"), "no-store")
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/vcard") {
		t.Fatalf("content-type = %q, want text/vcard", ct)
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), `filename="contacts.vcf"`) {
		t.Errorf("unexpected Content-Disposition: %q", rec.Header().Get("Content-Disposition"))
	}
	body := rec.Body.String()
	wantEq(t, "exported vCard count", strings.Count(body, "BEGIN:VCARD"), 2)
	wantContains(t, "exported v4 group", body, "KIND:group")
	wantContains(t, "exported v4 member", body, "MEMBER:mailto:alan@analytical.test")

	csvRec := do(http.MethodGet, "/api/v1/contacts/export?format=csv", "")
	wantStatus(t, "export csv", csvRec, http.StatusOK)
	if ct := csvRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("csv content-type = %q, want text/csv", ct)
	}
	wantContains(t, "csv contact", csvRec.Body.String(), "ada@analytical.test")
	if strings.Contains(csvRec.Body.String(), "Science") {
		t.Errorf("csv unexpectedly contains distribution list Science")
	}

	// Unsupported format/version must be refused with 400.
	wantStatus(t, "bad export format", do(http.MethodGet, "/api/v1/contacts/export?format=xml", ""), http.StatusBadRequest)
	wantStatus(t, "bad export version", do(http.MethodGet, "/api/v1/contacts/export?format=vcf&version=9.0", ""), http.StatusBadRequest)
}

func TestBulkContactsImportMultipartRawAndAuth(t *testing.T) {
	srv, token, mbox := importHarness(t)
	if mbox == "" {
		t.Fatal("expected provisioned mailbox")
	}
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/contacts/export", nil))
	wantStatus(t, "unauth export", unauthRec, http.StatusUnauthorized)

	unauthImp := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthImp, httptest.NewRequest(http.MethodPost, "/api/v1/contacts/import", strings.NewReader("Display Name,E-mail Address\r\nA,a@b.c\r\n")))
	wantStatus(t, "unauth import", unauthImp, http.StatusUnauthorized)

	// 1. Multipart CSV dry-run, then real import.
	csvBytes := []byte("\xEF\xBB\xBFAd;Soyad;E-posta Adresi;Cep Telefonu\r\nAli;Yılmaz;ali@import.test;+90 532 111 2233\r\n")
	dryRec := postMultipartContacts(t, srv, token, "contacts.csv", csvBytes, map[string]string{
		"duplicate_policy": "skip", "dry_run": "1",
	})
	wantStatus(t, "dry import", dryRec, http.StatusOK)
	drySum := decodeSummary(t, dryRec)
	wantEq(t, "dry run flag", drySum.DryRun, true)
	wantEq(t, "dry created", drySum.Created, 1)

	realRec := postMultipartContacts(t, srv, token, "contacts.csv", csvBytes, map[string]string{
		"duplicate_policy": "skip",
	})
	wantStatus(t, "real import", realRec, http.StatusOK)
	wantEq(t, "real created", decodeSummary(t, realRec).Created, 1)

	// 2. Skip policy skips duplicate, update policy updates it, create adds copy.
	dupVCard := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ali Updated\r\nEMAIL:ali@import.test\r\nEND:VCARD\r\n"
	skipRec := postRawContacts(t, srv, token, "/api/v1/contacts/import?duplicate_policy=skip", "text/vcard", dupVCard)
	wantEq(t, "skip dup", decodeSummary(t, skipRec).Skipped, 1)

	updRec := postRawContacts(t, srv, token, "/api/v1/contacts/import?duplicate_policy=update", "text/vcard", dupVCard)
	wantEq(t, "update dup", decodeSummary(t, updRec).Updated, 1)

	crtRec := postRawContacts(t, srv, token, "/api/v1/contacts/import?duplicate_policy=create", "text/vcard", dupVCard)
	wantEq(t, "create dup", decodeSummary(t, crtRec).Created, 1)

	// 3. Malformed payload and invalid policy return 400.
	badRec := postRawContacts(t, srv, token, "/api/v1/contacts/import?duplicate_policy=bogus", "text/vcard", dupVCard)
	wantStatus(t, "bad policy", badRec, http.StatusBadRequest)
}

func TestBulkContactsImportClamAVRejectsInfectedPayloadAndPhoto(t *testing.T) {
	withScanner(t, avtest.Infected)
	srv, token, mbox := importHarness(t)
	if mbox == "" {
		t.Fatal("expected provisioned mailbox")
	}

	// Payload-level AV scan rejects upload when clamd reports infected.
	csvPayload := []byte("Display Name,E-mail Address\r\nTest,test@virus.invalid\r\n")
	rec := postMultipartContacts(t, srv, token, "contacts.csv", csvPayload, nil)
	wantStatus(t, "infected upload rejected", rec, http.StatusBadRequest)

	// Embedded photo also undergoes AV scan when present.
	b64 := base64.StdEncoding.EncodeToString([]byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"))
	vcf := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Photo Virus\r\nEMAIL:pv@virus.invalid\r\nPHOTO:data:image/jpeg;base64," + b64 + "\r\nEND:VCARD\r\n"
	photoRec := postMultipartContacts(t, srv, token, "photo.vcf", []byte(vcf), nil)
	wantStatus(t, "infected photo rejected", photoRec, http.StatusBadRequest)
}

func postMultipartContacts(t *testing.T, srv *Server, token, filename string, data []byte, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mustNoErr(t, "write field", mw.WriteField(k, v))
	}
	fw, err := mw.CreateFormFile("file", filename)
	mustNoErr(t, "create form file", err)
	n, err := fw.Write(data)
	mustNoErr(t, "write payload", err)
	wantEq(t, "bytes written", n, len(data))
	mustNoErr(t, "close multipart", mw.Close())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/contacts/import", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func postRawContacts(t *testing.T, srv *Server, token, target, ct, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeSummary(t *testing.T, rec *httptest.ResponseRecorder) contactio.ImportSummary {
	t.Helper()
	var sum contactio.ImportSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatalf("decode ImportSummary (%s): %v", rec.Body.String(), err)
	}
	return sum
}
