package objectstore

import (
	"errors"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func TestFXExportUploadMail(t *testing.T) {
	st := openTestEventStore(t)
	raw := []byte("From: sender@example.org\r\nTo: alice@hermex.test\r\nSubject: FX Mail Original\r\nMessage-ID: <fx1@example.org>\r\n\r\nHello FastTransfer.")
	orig, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), FlagSeen)
	mustNoObjErr(t, "append mail", err)

	fxBytes, err := st.ExportMessageFX(orig.ID)
	mustNoObjErr(t, "export fx", err)
	created, err := st.UploadMessageFX(int64(mapi.PrivateFIDSentItems), 0, UploadCreateNew, false, fxBytes)
	mustNoObjErr(t, "upload create new mail", err)
	if created.ID == orig.ID || created.UID == 0 {
		t.Fatalf("CreateNew mail = %+v, want new indexed copy", created)
	}
	sentMsgs, err := st.ListMessages(int64(mapi.PrivateFIDSentItems))
	if err != nil || len(sentMsgs) != 1 {
		t.Fatalf("ListMessages SentItems = %d, err=%v", len(sentMsgs), err)
	}
}

func TestFXExportUploadContactAndErrors(t *testing.T) {
	st := openTestEventStore(t)
	conID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
			{Tag: mapi.PrDisplayName, Value: "FX Contact"},
		},
	})
	mustNoObjErr(t, "create contact", err)

	conFX, err := st.ExportMessageFX(conID)
	mustNoObjErr(t, "export contact fx", err)
	upCon, err := st.UploadMessageFX(int64(mapi.PrivateFIDContacts), conID, UploadUpdateOrCreate, false, conFX)
	mustNoObjErr(t, "update or create contact", err)
	if upCon.ID != conID {
		t.Fatalf("UpdateOrCreate got %d, want %d", upCon.ID, conID)
	}
	badRes, wrongErr := st.UploadMessageFX(int64(mapi.PrivateFIDInbox), conID, UploadUpdate, false, conFX)
	if !errors.Is(wrongErr, ErrNotFound) || badRes.ID != 0 {
		t.Fatalf("Update across folders got res=%+v err=%v, want ErrNotFound", badRes, wrongErr)
	}
}

func TestFXUploadAssociated(t *testing.T) {
	st := openTestEventStore(t)
	raw := []byte("From: sender@example.org\r\nTo: alice@hermex.test\r\nSubject: FAI Source\r\n\r\nBody")
	orig, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoObjErr(t, "append", err)

	fxBytes, err := st.ExportMessageFX(orig.ID)
	mustNoObjErr(t, "export", err)
	faiRes, err := st.UploadMessageFX(int64(mapi.PrivateFIDInbox), 0, UploadCreateNew, true, fxBytes)
	mustNoObjErr(t, "upload associated", err)

	faiObjs, err := st.ListFolderObjectsByState(int64(mapi.PrivateFIDInbox), 0, 1)
	if err != nil || len(faiObjs) != 1 || faiObjs[0].ID != faiRes.ID {
		t.Fatalf("associated upload not listed in FAI state: %+v, err=%v", faiObjs, err)
	}
}
