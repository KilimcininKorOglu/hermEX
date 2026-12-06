package objectstore

import (
	"slices"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestSearchFolderFTSPrefilterAndFallback(t *testing.T) {
	s, fid := searchStore(t)
	inbox := int64(mapi.PrivateFIDInbox)

	rawHit := []byte("From: a@hermex.test\r\nTo: b@hermex.test\r\nSubject: Quarterly Budget\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nAnnual audit report ready.\r\n")
	rawBodyMiss := []byte("From: a@hermex.test\r\nTo: b@hermex.test\r\nSubject: Quarterly Lunch\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nSandwich menu.\r\n")
	hitID := mustAppendMessage(t, s, inbox, rawHit, time.Now(), 0).ID
	missID := mustAppendMessage(t, s, inbox, rawBodyMiss, time.Now(), 0).ID
	if err := s.SetCategories(hitID, []string{"FinanceVIP"}); err != nil {
		t.Fatalf("SetCategories: %v", err)
	}

	kwTag, err := s.KeywordsPropTag()
	if err != nil {
		t.Fatalf("KeywordsPropTag: %v", err)
	}
	andRes := RuleAll(RuleSubjectContains("quarterly"), RuleBodyContains("audit"), RuleCategoryIs(kwTag, "financevip"))
	mustNoErr(t, "set AND criteria", s.SetSearchCriteria(fid, SearchCriteria{
		Restriction: &andRes,
		Scope:       []int64{inbox},
		Flags:       mapi.SearchRestart,
	}))
	if got := searchIDs(t, s, fid); !slices.Equal(got, []int64{hitID}) {
		t.Fatalf("AND+Category results = %v, want [%d]", got, hitID)
	}

	// ResOr cannot use single-branch FTS prefiltering; fallback keeps both hits.
	orRes := RuleAny(RuleSubjectContains("quarterly"), RuleBodyContains("sandwich"))
	mustNoErr(t, "set OR criteria", s.SetSearchCriteria(fid, SearchCriteria{
		Restriction: &orRes,
		Scope:       []int64{inbox},
		Flags:       mapi.SearchRestart,
	}))
	if got := searchIDs(t, s, fid); !slices.Equal(got, []int64{hitID, missID}) {
		t.Fatalf("OR fallback results = %v, want [%d %d]", got, hitID, missID)
	}
}
