package oxvcard

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func TestExportImportCSVRoundTripAndFormulaShield(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	msg, err := Import([]byte(sampleVCard), opt)
	mustNoErr(t, err, "import sample")
	// Add extended fields plus a formula-like prefix to verify CWE-1236 neutralization.
	msg.Props.Set(mapi.PrBusinessTelephoneNumber, "+90 212 555 0100")
	msg.Props.Set(mapi.PrOfficeLocation, "=SUM(1,1)")
	distList := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
		{Tag: mapi.PrSubject, Value: "Skip Group"},
	}}

	raw, err := ExportCSV([]*oxcmail.Message{msg, distList}, opt)
	mustNoErr(t, err, "export csv")
	if !bytes.HasPrefix(raw, []byte("\xEF\xBB\xBF")) {
		t.Error("CSV export missing UTF-8 BOM")
	}
	if !strings.Contains(string(raw), "\r\n") {
		t.Error("CSV export must use CRLF per RFC 4180")
	}
	if strings.Contains(string(raw), "Skip Group") {
		t.Error("CSV export must skip IPM.DistList records")
	}
	if !strings.Contains(string(raw), "'+90 212 555 0100") || !strings.Contains(string(raw), "'=SUM(1,1)") {
		t.Errorf("CSV export missing CWE-1236 neutralization: %s", raw)
	}

	items, err := ImportCSV(raw, opt)
	mustNoErr(t, err, "re-import csv")
	if len(items) != 1 || items[0].Error != "" {
		t.Fatalf("re-import items = %+v", items)
	}
	got := items[0].Message
	wantEq(t, str(got, mapi.PrDisplayName), "Ada Lovelace", "csv round-trip FN")
	wantEq(t, str(got, mapi.PrBusinessTelephoneNumber), "+90 212 555 0100", "csv round-trip phone")
	wantEq(t, str(got, mapi.PrOfficeLocation), "=SUM(1,1)", "csv round-trip formula unescaped on import")
	wantEq(t, namedVal(t, r, got, mapi.NameEmail1Address), "ada@work.test", "csv round-trip email")
	wantEq(t, items[0].ExplicitUID, "ada-0001", "csv round-trip uid")
}

func TestImportCSVGoogleAndTurkishSemicolon(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}

	googleCSV := strings.Join([]string{
		"Given Name,Family Name,E-mail 1 - Type,E-mail 1 - Value,Phone 1 - Type,Phone 1 - Value,Organization 1 - Name,Organization 1 - Title,Organization 1 - Department,Address 1 - Type,Address 1 - Street,Address 1 - City",
		"Ali,Veli,Work,ali@google.test,Mobile,+90 532 111 2233,Teknoloji A.Ş.,Mühendis,Ar-Ge,Work,Büyükdere Cd,İstanbul",
	}, "\n")
	gItems, err := ImportCSV([]byte(googleCSV), opt)
	mustNoErr(t, err, "import google csv")
	wantEq(t, len(gItems), 1, "google count")
	wantEq(t, str(gItems[0].Message, mapi.PrDisplayName), "Ali Veli", "google FN")
	wantEq(t, str(gItems[0].Message, mapi.PrMobileTelephoneNumber), "+90 532 111 2233", "google mobile")
	wantEq(t, namedVal(t, r, gItems[0].Message, mapi.NameWorkAddressCity), "İstanbul", "google work city")

	trCSV := "\xEF\xBB\xBFAd;Soyad;E-posta Adresi;Cep Telefonu;Şirket;Ünvan;Doğum Günü;Kategoriler\r\n" +
		"Ayşe;Kaya;ayse@sirket.test;+90 533 000 0000;Örnek A.Ş.;Müdür;1990-05-14;\"VIP, İş\"\r\n" +
		";;;;;;;\r\n" +
		";;;;;;1990-01-01;\r\n"
	trItems, err := ImportCSV([]byte(trCSV), opt)
	mustNoErr(t, err, "import turkish semicolon csv")
	if len(trItems) != 2 {
		t.Fatalf("got %d rows (blank row should be skipped, bad row kept), want 2", len(trItems))
	}
	wantEq(t, str(trItems[0].Message, mapi.PrDisplayName), "Ayşe Kaya", "tr FN")
	wantEq(t, namedVal(t, r, trItems[0].Message, mapi.NameEmail1Address), "ayse@sirket.test", "tr email")
	if trItems[1].Error == "" {
		t.Error("row missing name/email expected error")
	}
}

func TestImportCSVRejectsEmpty(t *testing.T) {
	opt := Options{Resolver: newResolver().resolve}
	for _, raw := range []string{"", "First Name,Last Name\n"} {
		if _, err := ImportCSV([]byte(raw), opt); err == nil {
			t.Errorf("expected error for %q", raw)
		}
	}
}
