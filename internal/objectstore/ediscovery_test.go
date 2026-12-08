package objectstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"hermex/internal/kql"
	"hermex/internal/mapi"
)

func TestCopyOnWriteVersionsAndSoftDeleteProtection(t *testing.T) {
	s := openSeededStore(t)
	defer RegisterHoldResolver(nil)

	RegisterHoldResolver(func(storeDir string, doc kql.Document) HoldDecision {
		if storeDir == s.dir && strings.Contains(strings.ToLower(doc.Subject), "secret") {
			return HoldDecision{Protected: true, QueryHold: true}
		}
		return HoldDecision{}
	})

	raw := []byte("From: alice@hermesdns.com\r\nTo: bob@hermesdns.com\r\nSubject: Project Secret Original\r\n\r\noriginal body\r\n")
	info := mustAppendMessage(t, s, mapi.PrivateFIDInbox, raw, time.Unix(1700000000, 0), 0)

	// Substantive edit triggers Copy-on-Write version snapshot before overwriting.
	err := s.ModifyMessageProperties(info.ID, mapi.PropertyValues{
		{Tag: mapi.PrSubject, Value: "Edited Benign Subject"},
		{Tag: mapi.PrBody, Value: "scrubbed body"},
	})
	mustNoErr(t, "edit held message", err)

	versions, err := s.ListByDeletedState(DeletedStateVersion, 50)
	mustNoErr(t, "list versions", err)
	if len(versions) != 1 {
		t.Fatalf("versions count = %d, want 1", len(versions))
	}
	wantEq(t, "version original id", versions[0].VersionOf, info.ID)
	wantEq(t, "version preserved subject", versions[0].Subject, "Project Secret Original")

	// Read-only flag toggle must not generate redundant versions.
	mustNoErr(t, "toggle read", s.ModifyMessageProperties(info.ID, mapi.PropertyValues{
		{Tag: mapi.PrRead, Value: true},
	}))
	versionsAfterRead, err := s.ListByDeletedState(DeletedStateVersion, 50)
	mustNoErr(t, "list versions after read", err)
	wantEq(t, "no redundant version on read toggle", len(versionsAfterRead), 1)

	// Move live message to Purges/DiscoveryHolds and verify folder delete does NOT downgrade it to Deletions (1).
	subFID, err := s.CreateFolder(nil, "HoldFolder")
	mustNoErr(t, "create folder", err)
	msg2 := mustAppendMessage(t, s, subFID, raw, time.Unix(1700000100, 0), 0)
	mustNoErr(t, "soft delete msg2", s.SoftDeleteMessage(subFID, msg2.UID))
	mustNoErr(t, "purge to discovery hold", s.PurgeToDiscoveryHold(subFID, msg2.ID))
	mustNoErr(t, "delete folder with discovery hold item", s.DeleteFolder(subFID))

	disc, err := s.ListByDeletedState(DeletedStateDiscoveryHold, 50)
	mustNoErr(t, "list discovery holds", err)
	if len(disc) != 1 || disc[0].MessageID != msg2.ID {
		t.Fatalf("discovery hold item was downgraded or lost: %+v", disc)
	}
}

func TestSearchEDiscoveryAcrossStatesAndExportEML(t *testing.T) {
	s := openSeededStore(t)
	defer RegisterHoldResolver(nil)
	RegisterHoldResolver(func(string, kql.Document) HoldDecision {
		return HoldDecision{Protected: true}
	})

	liveMsg := mustAppendMessage(t, s, mapi.PrivateFIDInbox,
		[]byte("From: alice@hermesdns.com\r\nTo: bob@hermesdns.com\r\nSubject: Live Contract NDA\r\n\r\nNDA draft v1\r\n"),
		time.Unix(1700001000, 0), 0)
	mustNoErr(t, "edit live item to create version", s.ModifyMessageProperties(liveMsg.ID, mapi.PropertyValues{
		{Tag: mapi.PrSubject, Value: "Live Contract Edited"},
		{Tag: mapi.PrNormalizedSubject, Value: "Live Contract Edited"},
	}))

	purgedMsg := mustAppendMessage(t, s, mapi.PrivateFIDInbox,
		[]byte("From: charlie@hermesdns.com\r\nTo: bob@hermesdns.com\r\nSubject: Purged Contract NDA\r\n\r\nsecret terms\r\n"),
		time.Unix(1700002000, 0), 0)
	mustNoErr(t, "soft delete purged", s.SoftDeleteMessage(mapi.PrivateFIDInbox, purgedMsg.UID))
	mustNoErr(t, "purge to hold", s.PurgeToHold(mapi.PrivateFIDInbox, purgedMsg.ID))

	// Search must find edited live, original version ("NDA" in deleted original subject), AND purged item.
	res, err := s.SearchEDiscovery(context.Background(), EDiscoverySearchOpts{
		Query:              `subject:(Contract OR NDA) AND participants:bob@hermesdns.com`,
		IncludeRecoverable: true,
		IncludeVersions:    true,
	})
	mustNoErr(t, "search ediscovery", err)
	if res.TotalMatched != 3 {
		t.Fatalf("TotalMatched = %d, want 3 (live+version+purged); items=%+v", res.TotalMatched, res.Items)
	}

	raw, err := s.ExportEDiscoveryEML(liveMsg.ID)
	mustNoErr(t, "export live eml", err)
	if !strings.Contains(string(raw), "Live Contract Edited") {
		t.Fatalf("expected live subject in exported EML, got: %s", string(raw))
	}
}
