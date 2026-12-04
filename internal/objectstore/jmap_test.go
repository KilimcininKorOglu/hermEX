package objectstore

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func TestJMAPBlobSaveGetCopyAndPrune(t *testing.T) {
	st := openSieveTestStore(t)

	blob, err := st.SaveJMAPBlob("b1", "text/plain", []byte("hello jmap"), 2000)
	mustSieveNoErr(t, "SaveJMAPBlob", err)
	if blob.SizeBytes != 10 {
		t.Fatalf("blob.SizeBytes = %d, want 10", blob.SizeBytes)
	}
	got, err := st.GetJMAPBlob("b1", 1500)
	mustSieveNoErr(t, "GetJMAPBlob before expiry", err)
	if !bytes.Equal(got.Data, []byte("hello jmap")) {
		t.Fatalf("got.Data = %q", got.Data)
	}
	if _, err := st.GetJMAPBlob("b1", 2500); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetJMAPBlob expired = %v, want ErrNotFound", err)
	}
	copied, err := st.CopyJMAPBlob("b1", "b2", 3000)
	mustSieveNoErr(t, "CopyJMAPBlob", err)
	if copied.BlobID != "b2" || !bytes.Equal(copied.Data, []byte("hello jmap")) {
		t.Fatalf("CopyJMAPBlob = %+v", copied)
	}
	pruned, err := st.PruneExpiredJMAPBlobs(2500)
	mustSieveNoErr(t, "PruneExpiredJMAPBlobs", err)
	if pruned != 1 {
		t.Fatalf("PruneExpiredJMAPBlobs = %d, want 1", pruned)
	}
}

func TestJMAPSubmissionAndStateLog(t *testing.T) {
	st := openSieveTestStore(t)
	s0, err := st.JMAPTypeState("EmailSubmission")
	mustSieveNoErr(t, "JMAPTypeState initial", err)
	sub, err := st.CreateJMAPSubmission(JMAPSubmission{
		ID:                 "sub-1",
		IdentityID:         "id-1",
		EmailID:            "M1",
		ThreadID:           "T1",
		EnvelopeFrom:       "alice@hermex.test",
		EnvelopeToJSON:     `[{"email":"bob@hermex.test"}]`,
		SendAt:             1700000000,
		UndoStatus:         "final",
		DeliveryStatusJSON: `{"bob@hermex.test":{"delivered":"yes"}}`,
	})
	mustSieveNoErr(t, "CreateJMAPSubmission", err)
	mustSieveNoErr(t, "UpdateJMAPSubmission", st.UpdateJMAPSubmission(sub.ID, "canceled", sub.DeliveryStatusJSON))
	got, err := st.GetJMAPSubmission(sub.ID)
	mustSieveNoErr(t, "GetJMAPSubmission", err)
	if got.UndoStatus != "canceled" {
		t.Fatalf("got.UndoStatus = %q", got.UndoStatus)
	}
	s1 := assertJMAPStateChange(t, st, "EmailSubmission", s0, []string{sub.ID}, nil)
	mustSieveNoErr(t, "DeleteJMAPSubmission", st.DeleteJMAPSubmission(sub.ID))
	assertJMAPStateChange(t, st, "EmailSubmission", s1, nil, []string{sub.ID})
}

func assertJMAPStateChange(t *testing.T, st *Store, entityType string, since int64, wantCr, wantDst []string) int64 {
	t.Helper()
	next, cr, upd, dst, more, err := st.JMAPChangesSince(entityType, since, 10)
	mustSieveNoErr(t, "JMAPChangesSince", err)
	if more || next <= since || len(upd) != 0 {
		t.Fatalf("JMAPChangesSince = (next=%d more=%v upd=%v)", next, more, upd)
	}
	if !slices.Equal(cr, wantCr) || !slices.Equal(dst, wantDst) {
		t.Fatalf("changes = (cr=%v dst=%v), want (cr=%v dst=%v)", cr, dst, wantCr, wantDst)
	}
	return next
}
