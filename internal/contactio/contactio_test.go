package contactio

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxvcard"
)

func openTestStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	})
	return st
}

func createSampleContacts(t *testing.T, st *objectstore.Store) {
	t.Helper()
	vcf := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\n" +
		"EMAIL:ada@analytical.test\r\nTEL;TYPE=cell:+44 20 7946 0001\r\n" +
		"ANNIVERSARY:1835-07-08\r\nX-MS-OFFICE:Lab 2\r\n" +
		"PHOTO:data:image/png;base64,iVBORw0KGgo=\r\nUID:ada-uid\r\nEND:VCARD\r\n"
	msg, err := oxvcard.Import([]byte(vcf), oxvcard.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("import ada: %v", err)
	}
	msg.Props.Set(mapi.PropTag(0x3A43001F), "chess") // PidTagHobbies (preserved on update)
	if _, err := st.CreateMessage(mapi.PrivateFIDContacts, msg); err != nil {
		t.Fatalf("create ada: %v", err)
	}
	grp := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
		{Tag: mapi.PrSubject, Value: "Engineering"},
		{Tag: mapi.PrBody, Value: `{"members":["ada@analytical.test","bob@analytical.test"]}`},
	}}
	if _, err := st.CreateMessage(mapi.PrivateFIDContacts, grp); err != nil {
		t.Fatalf("create group: %v", err)
	}
}

func TestExportV4V3CSVAndRoundTrip(t *testing.T) {
	src := openTestStore(t)
	createSampleContacts(t, src)

	v4 := mustExportFormat(t, src, "vcf", "4.0", "text/vcard; charset=utf-8", "vcf", 2)
	if !strings.Contains(string(v4), "KIND:group") || !strings.Contains(string(v4), "MEMBER:mailto:bob@analytical.test") {
		t.Errorf("v4 export missing KIND:group/MEMBER: %s", v4)
	}
	v3 := mustExportFormat(t, src, "vcf", "3.0", "text/vcard; charset=utf-8", "vcf", 2)
	if !strings.Contains(string(v3), "VERSION:3.0") {
		t.Errorf("v3 export missing VERSION:3.0: %s", v3)
	}
	csvData := mustExportFormat(t, src, "csv", "", "text/csv; charset=utf-8; header=present", "csv", 1)
	if strings.Contains(string(csvData), "Engineering") {
		t.Error("CSV export should exclude IPM.DistList")
	}
	assertRoundTripImport(t, v4)
}

func mustExportFormat(t *testing.T, st *objectstore.Store, format, version, wantCT, wantExt string, wantN int) []byte {
	t.Helper()
	res, err := Export(st, format, version)
	if err != nil || res.ContentType != wantCT || res.Ext != wantExt || res.Count != wantN {
		t.Fatalf("export %s/%s = (%s, %s, n=%d, err=%v)", format, version, res.ContentType, res.Ext, res.Count, err)
	}
	return res.Data
}

func assertRoundTripImport(t *testing.T, vcf []byte) {
	t.Helper()
	dst := openTestStore(t)
	sum, err := Import(dst, vcf, ImportOptions{DuplicatePolicy: "skip"})
	if err != nil {
		t.Fatalf("import v4 into dst: %v", err)
	}
	if sum.Created != 2 || sum.Skipped != 0 || sum.Failed != 0 {
		t.Fatalf("dst import summary = %+v, want 2 created", sum)
	}
	objs, err := dst.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil || len(objs) != 2 {
		t.Fatalf("dst objects = %d, err=%v", len(objs), err)
	}
}

func TestImportDuplicatePoliciesAndPreservation(t *testing.T) {
	st := openTestStore(t)
	createSampleContacts(t, st)
	batch := []byte(strings.Join([]string{
		"BEGIN:VCARD",
		"VERSION:4.0",
		"FN:Ada Updated",
		"EMAIL:ada@analytical.test",
		"TEL;TYPE=cell:+44 20 7946 9999",
		"UID:ada-uid",
		"END:VCARD",
		"BEGIN:VCARD",
		"VERSION:4.0",
		"FN:Ada Batch Dup",
		"EMAIL:newuser@analytical.test",
		"END:VCARD",
		"BEGIN:VCARD",
		"VERSION:4.0",
		"FN:Ada Batch Dup Two",
		"EMAIL:newuser@analytical.test",
		"END:VCARD",
		"BEGIN:VCARD",
		"VERSION:4.0",
		"KIND:group",
		"FN:Engineering",
		"MEMBER:mailto:carol@analytical.test",
		"END:VCARD",
	}, "\r\n") + "\r\n")

	assertDryRunSkip(t, st, batch)
	assertRealUpdate(t, st, batch)
	assertCreateDuplicates(t, st, batch)
}

func assertDryRunSkip(t *testing.T, st *objectstore.Store, batch []byte) {
	t.Helper()
	dry, err := Import(st, batch, ImportOptions{DuplicatePolicy: "skip", DryRun: true})
	if err != nil {
		t.Fatalf("dry skip: %v", err)
	}
	if !dry.DryRun || dry.Total != 4 || dry.Created != 1 || dry.Skipped != 3 || dry.Failed != 0 {
		t.Fatalf("dry skip = %+v, want total=4 created=1 skipped=3", dry)
	}
	objs, err := st.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil || len(objs) != 2 {
		t.Fatalf("dry run modified store: %d objects, err=%v", len(objs), err)
	}
}

func assertRealUpdate(t *testing.T, st *objectstore.Store, batch []byte) {
	t.Helper()
	upd, err := Import(st, batch, ImportOptions{DuplicatePolicy: "update"})
	if err != nil {
		t.Fatalf("real update: %v", err)
	}
	if upd.Total != 4 || upd.Updated != 3 || upd.Created != 1 || upd.Failed != 0 {
		t.Fatalf("real update = %+v, want total=4 updated=3 created=1", upd)
	}
	assertAdaPreservedPhotoAndHobby(t, st)
}

func assertCreateDuplicates(t *testing.T, st *objectstore.Store, batch []byte) {
	t.Helper()
	cr, err := Import(st, batch, ImportOptions{DuplicatePolicy: "create"})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if cr.Created != 4 || cr.Updated != 0 || cr.Skipped != 0 {
		t.Fatalf("create policy = %+v, want created=4", cr)
	}
}

func assertAdaPreservedPhotoAndHobby(t *testing.T, st *objectstore.Store) {
	t.Helper()
	objs, err := st.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil {
		t.Fatalf("list objects: %v", err)
	}
	foundAda := false
	for _, o := range objs {
		msg, err := st.OpenMessage(o.ID)
		if err != nil {
			continue
		}
		if propStr(msg, mapi.PrDisplayName) == "Ada Updated" || propStr(msg, mapi.PrDisplayName) == "Ada Batch Dup Two" {
			if hobby := propStr(msg, mapi.PropTag(0x3A43001F)); hobby == "chess" {
				foundAda = true
				if _, data, has := objectstore.ContactPhotoAttachment(msg); !has || len(data) == 0 {
					t.Error("update dropped existing contact photo")
				}
			}
		}
	}
	if !foundAda {
		t.Error("expected updated Ada record retaining PidTagHobbies=chess")
	}
}

func TestImportPhotoScanAndLimitAndValidation(t *testing.T) {
	st := openTestStore(t)
	badPayload := base64.StdEncoding.EncodeToString([]byte("VIRUS"))
	vcf := "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Infected\r\nEMAIL:bad@test\r\nPHOTO:data:image/png;base64," + badPayload + "\r\nEND:VCARD\r\n"
	sum, err := Import(st, []byte(vcf), ImportOptions{
		Format: "vcf",
		ScanPhoto: func(data []byte) bool {
			return bytes.Contains(data, []byte("VIRUS"))
		},
	})
	if err != nil {
		t.Fatalf("scan import err: %v", err)
	}
	if sum.Failed != 1 || sum.Created != 0 {
		t.Fatalf("infected photo summary = %+v, want failed=1", sum)
	}

	if _, err := Export(st, "xml", ""); err == nil {
		t.Error("expected error on unsupported export format")
	}
	if _, err := Export(st, "vcf", "2.1"); err == nil {
		t.Error("expected error on unsupported export vcard version")
	}
	if _, err := Import(st, []byte("FN:x"), ImportOptions{DuplicatePolicy: "invalid"}); err == nil {
		t.Error("expected error on invalid duplicate policy")
	}

	var many strings.Builder
	many.WriteString("Display Name,E-mail Address\r\n")
	for i := range MaxImportContacts + 1 {
		fmt.Fprintf(&many, "User %d,u%d@test.invalid\r\n", i, i)
	}
	if _, err := Import(st, []byte(many.String()), ImportOptions{Format: "csv"}); err == nil {
		t.Error("expected error when batch exceeds MaxImportContacts")
	}
}
