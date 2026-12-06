package objectstore

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func buildTestFlatePDF(t *testing.T, text string) []byte {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write([]byte("BT /F1 12 Tf (" + text + ") Tj ET")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var pdf []byte
	pdf = append(pdf, "%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n"...)
	pdf = append(pdf, zbuf.Bytes()...)
	pdf = append(pdf, "\nendstream\nendobj\n%%EOF\n"...)
	return pdf
}

func seedFTSTestFixtures(t *testing.T, s *Store) (int64, MessageInfo, MessageInfo) {
	t.Helper()
	subFID, err := s.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	childFID, err := s.CreateFolder(&subFID, "Q4-Budget")
	if err != nil {
		t.Fatalf("CreateFolder child: %v", err)
	}

	raw1 := appendMultipartMessage(t, "alice@example.test", "bob@example.test", "cc-peer@example.test", "Yıllık Rapor",
		"Merhaba, Türkçe gövde çağrı metni burada.",
		"budget-notes.txt", "text/plain", []byte("İçerikte gizli kelime: ZebraPlan"))
	info1, err := s.AppendMessage(childFID, raw1, time.Unix(1710000000, 0), FlagSeen)
	if err != nil {
		t.Fatalf("AppendMessage 1: %v", err)
	}
	if err := s.SetCategories(info1.ID, []string{"VIP Client", "Önemli"}); err != nil {
		t.Fatalf("SetCategories: %v", err)
	}

	pdfBytes := buildTestFlatePDF(t, "SecretPDFToken2026")
	raw2 := appendMultipartMessage(t, "carol@other.test", "bob@example.test", "", "Fatura Ekli",
		"Lütfen ekteki PDF dosyasını inceleyin.",
		"invoice-2026.pdf", "application/pdf", pdfBytes)
	info2, err := s.AppendMessage(mapi.PrivateFIDInbox, raw2, time.Unix(1720000000, 0), 0)
	if err != nil {
		t.Fatalf("AppendMessage 2: %v", err)
	}
	return childFID, info1, info2
}

func TestFTS5CategoriesAttachmentsAndRecipients(t *testing.T) {
	s := openSeededStore(t)
	ctx := context.Background()
	_, info1, info2 := seedFTSTestFixtures(t, s)

	assertSearchHitID(t, s, ctx, "turkish category", SearchQuery{Categories: []string{"Önemli"}, WantSnippet: true}, info1.ID)
	assertSearchHitID(t, s, ctx, "txt content", SearchQuery{Attachments: []string{"ZebraPlan"}}, info1.ID)
	assertSearchHitID(t, s, ctx, "pdf content", SearchQuery{Attachments: []string{"SecretPDFToken2026"}}, info2.ID)
	assertSearchHitID(t, s, ctx, "pdf name", SearchQuery{Attachments: []string{"invoice-2026.pdf"}}, info2.ID)
	assertSearchHitID(t, s, ctx, "cc filter", SearchQuery{Cc: []string{"cc-peer@example.test"}}, info1.ID)

	res, err := s.SearchMessages(ctx, SearchQuery{General: []string{"govde", "rapor"}, WantSnippet: true})
	if err != nil || len(res.Hits) != 1 || res.Hits[0].Message.ID != info1.ID {
		t.Fatalf("multi-word AND diacritic search = %+v, err=%v", res.Hits, err)
	}
	if !strings.Contains(strings.ToLower(res.Hits[0].Snippet), "gövde") {
		t.Fatalf("snippet missing matched term: %q", res.Hits[0].Snippet)
	}
}

func TestFTS5DatesNegationAndHostileQueries(t *testing.T) {
	s := openSeededStore(t)
	ctx := context.Background()
	_, info1, info2 := seedFTSTestFixtures(t, s)

	afterTime := time.Unix(1715000000, 0)
	assertSearchHitID(t, s, ctx, "after filter", SearchQuery{After: &afterTime}, info2.ID)
	assertSearchHitID(t, s, ctx, "negated turkish category", SearchQuery{NotCategories: []string{"Önemli"}}, info2.ID)
	assertSearchHitID(t, s, ctx, "not cc filter", SearchQuery{To: []string{"bob@example.test"}, NotCc: []string{"cc-peer@example.test"}}, info2.ID)

	// Confirm info1 is omitted when Negating "VIP Client".
	negCat, err := s.SearchMessages(ctx, SearchQuery{General: []string{"@"}, NotCategories: []string{"VIP Client"}})
	if err != nil || len(negCat.Hits) != 1 || negCat.Hits[0].Message.ID != info2.ID {
		t.Fatalf("negated category = %+v (want %d), err=%v", negCat.Hits, info2.ID, err)
	}
	if len(negCat.Hits[0].Labels) != 0 && info1.ID == negCat.Hits[0].Message.ID {
		t.Fatalf("unexpected info1 in negated result")
	}

	for _, hostile := range []string{"%", "_", "' OR 1=1--", `"unclosed`, "NEAR(a b)", "()", "*"} {
		hRes, hErr := s.SearchMessages(ctx, SearchQuery{General: []string{hostile}})
		if hErr != nil || len(hRes.Hits) != 0 {
			t.Fatalf("hostile query %q = (%d hits, %v), want (0, nil)", hostile, len(hRes.Hits), hErr)
		}
	}
}

func TestFTS5CategoryUpdatesSoftDeleteAndRecover(t *testing.T) {
	s := openSeededStore(t)
	ctx := context.Background()
	childFID, info1, _ := seedFTSTestFixtures(t, s)

	if err := s.SetCategories(info1.ID, []string{"YeniEtiket"}); err != nil {
		t.Fatalf("SetCategories update: %v", err)
	}
	assertSearchHitCount(t, s, ctx, SearchQuery{Categories: []string{"VIP Client"}}, 0)
	assertSearchHitID(t, s, ctx, "updated category", SearchQuery{Categories: []string{"YeniEtiket"}}, info1.ID)

	if err := s.SoftDeleteMessage(childFID, info1.UID); err != nil {
		t.Fatalf("SoftDeleteMessage: %v", err)
	}
	assertSearchHitCount(t, s, ctx, SearchQuery{General: []string{"ZebraPlan"}}, 0)
	recInfo, err := s.RecoverMessage(childFID, info1.ID)
	if err != nil {
		t.Fatalf("RecoverMessage: %v", err)
	}
	assertSearchHitUID(t, s, ctx, SearchQuery{General: []string{"ZebraPlan"}}, recInfo.UID)
}

func assertSearchHitUID(t *testing.T, s *Store, ctx context.Context, q SearchQuery, wantUID uint32) {
	t.Helper()
	res, err := s.SearchMessages(ctx, q)
	if err != nil || len(res.Hits) != 1 || res.Hits[0].Message.UID != wantUID {
		t.Fatalf("hits = %+v (want UID %d), err=%v", res.Hits, wantUID, err)
	}
}

func TestFTS5BackfillRebuildAndDatabaseRecover(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	raw := []byte("From: a@test.local\r\nTo: b@test.local\r\nSubject: Kurtarma Konusu\r\n\r\nKurtarmaMetni99\r\n")
	if _, err := s.AppendMessage(mapi.PrivateFIDInbox, raw, time.Unix(1710000000, 0), 0); err != nil {
		t.Fatal(err)
	}
	verifyBackfillAndRebuild(t, s, ctx)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := RecoverDatabase(filepath.Join(dir, indexDBName)); err != nil {
		t.Fatalf("RecoverDatabase with FTS5 failed: %v", err)
	}
	s2, err := OpenExisting(dir)
	if err != nil {
		t.Fatalf("OpenExisting after recover failed: %v", err)
	}
	defer mustCloseStore(t, s2)
	assertSearchHitCount(t, s2, ctx, SearchQuery{General: []string{"KurtarmaMetni99"}}, 1)
}

func verifyBackfillAndRebuild(t *testing.T, s *Store, ctx context.Context) {
	t.Helper()
	if err := s.clearFTSIndex(); err != nil {
		t.Fatal(err)
	}
	assertSearchStats(t, s, 1, 1)
	assertCountErr(t, "BackfillSearchIndex", s.BackfillSearchIndex, ctx, 1)
	assertCountErr(t, "second BackfillSearchIndex", s.BackfillSearchIndex, ctx, 0)
	assertCountErr(t, "RebuildSearchIndex", s.RebuildSearchIndex, ctx, 1)
}

func assertSearchStats(t *testing.T, s *Store, wantTotal, wantPending int) {
	t.Helper()
	stats, err := s.SearchIndexStats()
	if err != nil || stats.TotalMessages != wantTotal || stats.PendingMessages != wantPending {
		t.Fatalf("stats = %+v, want total=%d pending=%d, err=%v", stats, wantTotal, wantPending, err)
	}
}

func assertCountErr(t *testing.T, name string, fn func(context.Context) (int, error), ctx context.Context, want int) {
	t.Helper()
	n, err := fn(ctx)
	if err != nil || n != want {
		t.Fatalf("%s = (%d, %v), want (%d, nil)", name, n, err, want)
	}
}

func assertSearchHitID(t *testing.T, s *Store, ctx context.Context, label string, q SearchQuery, wantID int64) {
	t.Helper()
	res, err := s.SearchMessages(ctx, q)
	if err != nil || len(res.Hits) != 1 || res.Hits[0].Message.ID != wantID {
		t.Fatalf("%s = %+v (want ID %d), err=%v", label, res.Hits, wantID, err)
	}
}

func assertSearchHitCount(t *testing.T, s *Store, ctx context.Context, q SearchQuery, want int) {
	t.Helper()
	res, err := s.SearchMessages(ctx, q)
	if err != nil || len(res.Hits) != want {
		t.Fatalf("hits = %d, want %d, err=%v", len(res.Hits), want, err)
	}
}

func mustCloseStore(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Errorf("close store: %v", err)
	}
}

func appendMultipartMessage(t *testing.T, from, to, cc, subject, body, attName, attCT string, attData []byte) []byte {
	t.Helper()
	b := "hermex-fts-boundary-1"
	var out []byte
	out = append(out, ("From: " + from + "\r\nTo: " + to + "\r\n")...)
	if cc != "" {
		out = append(out, ("Cc: " + cc + "\r\n")...)
	}
	out = append(out, ("Subject: " + subject + "\r\nMIME-Version: 1.0\r\n")...)
	out = append(out, ("Content-Type: multipart/mixed; boundary=\"" + b + "\"\r\n\r\n")...)
	out = append(out, ("--" + b + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")...)
	out = append(out, ("--" + b + "\r\nContent-Type: " + attCT + "; name=\"" + attName + "\"\r\n")...)
	out = append(out, ("Content-Disposition: attachment; filename=\"" + attName + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")...)
	out = append(out, base64.StdEncoding.EncodeToString(attData)...)
	out = append(out, ("\r\n--" + b + "--\r\n")...)
	return out
}

func TestMoveMessagePreservesCategoriesAndFTS(t *testing.T) {
	st, err := Open(t.TempDir())
	mustNoErr(t, "open", err)
	t.Cleanup(func() { mustClose(t, st) })

	inbox := int64(mapi.PrivateFIDInbox)
	customFID, err := st.CreateFolder(nil, "Projects")
	mustNoErr(t, "create folder", err)

	info, err := st.AppendMessage(inbox,
		[]byte("From: a@hermex.test\r\nTo: b@hermex.test\r\nSubject: Category Move Check\r\n\r\nbody\r\n"),
		time.Now(), 0)
	mustNoErr(t, "append", err)
	wantCats := []string{"VIPSearch"}
	mustNoErr(t, "set categories", st.SetCategories(info.ID, wantCats))

	moved, err := st.MoveMessage(inbox, info.UID, customFID)
	mustNoErr(t, "move", err)

	gotCats, err := st.GetCategories(moved.ID)
	mustNoErr(t, "get moved categories", err)
	if !slices.Equal(gotCats, wantCats) {
		t.Fatalf("moved GetCategories = %v, want %v", gotCats, wantCats)
	}

	res, err := st.SearchMessages(context.Background(), SearchQuery{
		FolderIDs:  []int64{customFID},
		Categories: wantCats,
	})
	mustNoErr(t, "search moved category", err)
	if len(res.Hits) != 1 || res.Hits[0].Message.ID != moved.ID {
		t.Fatalf("SearchMessages category after move = %+v, want 1 hit", res.Hits)
	}
}
