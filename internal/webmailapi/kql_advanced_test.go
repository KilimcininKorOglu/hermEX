package webmailapi

import (
	"slices"
	"testing"
	"time"
)

func assertTimePtr(t *testing.T, label string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil || !got.Equal(want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
}

func assertInt64Ptr(t *testing.T, label string, got *int64, want int64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %d", label, want)
	}
	if *got != want {
		t.Fatalf("%s = %d, want %d", label, *got, want)
	}
}

func assertBoolPtr(t *testing.T, label string, got *bool, want bool) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
}

func assertSliceEq(t *testing.T, label string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}
}

func TestParseKQL_AdvancedDatesAndSizes(t *testing.T) {
	loc := time.FixedZone("TRT", 3*3600)
	now := time.Date(2026, 7, 15, 14, 30, 0, 0, loc)

	q1 := parseKQLAt("after:2026-07-01 before:2026-07-10 larger:10KB smaller:2MB", now, loc)
	assertTimePtr(t, "q1.After", q1.After, time.Date(2026, 7, 1, 0, 0, 0, 0, loc).UTC())
	assertTimePtr(t, "q1.Before", q1.Before, time.Date(2026, 7, 10, 0, 0, 0, 0, loc).UTC())
	assertInt64Ptr(t, "q1.MinSize", q1.MinSize, 10*1024+1)
	assertInt64Ptr(t, "q1.MaxSize", q1.MaxSize, 2*1024*1024-1)

	q2 := parseKQLAt("received:yesterday size>=500K size<=1G", now, loc)
	yestStart := time.Date(2026, 7, 14, 0, 0, 0, 0, loc).UTC()
	yestEnd := time.Date(2026, 7, 15, 0, 0, 0, 0, loc).UTC()
	assertTimePtr(t, "q2.After", q2.After, yestStart)
	assertTimePtr(t, "q2.Before", q2.Before, yestEnd)
	assertInt64Ptr(t, "q2.MinSize", q2.MinSize, 500*1024)
	assertInt64Ptr(t, "q2.MaxSize", q2.MaxSize, 1024*1024*1024)

	q3 := parseKQLAt("received:today", now, loc)
	assertTimePtr(t, "q3.After", q3.After, time.Date(2026, 7, 15, 0, 0, 0, 0, loc).UTC())
}

func TestParseKQL_AdvancedFieldsAndNegations(t *testing.T) {
	raw := `from:alice@hermex.test cc:carol@hermex.test bcc:audit@hermex.test ` +
		`category:"Önemli Fatura" attachment:report.pdf has:attachment is:starred ` +
		`in:Projects/Q4 -in:spam -from:bot@hermex.test -spamword "exact phrase"`
	q := parseKQL(raw)

	assertSliceEq(t, "From", q.From, []string{"alice@hermex.test"})
	assertSliceEq(t, "Cc", q.Cc, []string{"carol@hermex.test"})
	assertSliceEq(t, "Bcc", q.Bcc, []string{"audit@hermex.test"})
	assertSliceEq(t, "Category", q.Category, []string{"önemli fatura"})
	assertSliceEq(t, "Attachment", q.Attachment, []string{"report.pdf"})
	assertSliceEq(t, "In", q.In, []string{"projects/q4"})
	assertSliceEq(t, "ExcludeIn", q.ExcludeIn, []string{"spam"})
	assertSliceEq(t, "NotFrom", q.NotFrom, []string{"bot@hermex.test"})
	assertSliceEq(t, "NotGeneral", q.NotGeneral, []string{"spamword"})
	assertSliceEq(t, "General", q.General, []string{"exact phrase"})
	assertBoolPtr(t, "HasAtt", q.HasAtt, true)
	assertBoolPtr(t, "Starred", q.Starred, true)

	qAll := parseKQL("in:all -is:starred -has:attachment")
	if !qAll.IncludeAll {
		t.Fatal("expected IncludeAll for in:all")
	}
	assertBoolPtr(t, "qAll.Starred", qAll.Starred, false)
	assertBoolPtr(t, "qAll.HasAtt", qAll.HasAtt, false)
}
