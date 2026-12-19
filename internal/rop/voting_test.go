package rop

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/voting"
)

func TestDeliverComposedWithVotingSplitsLocalExternal(t *testing.T) {
	aliceStore := openROPTestStore(t, "alice")
	bobStore := openROPTestStore(t, "bob")
	opts := []voting.Option{
		{ID: 1, Label: "Approve", SendBehavior: voting.SendBehaviorAuto},
		{ID: 2, Label: "Reject", SendBehavior: voting.SendBehaviorAuto},
	}
	vp, err := voting.BuildStreamProps(aliceStore, opts)
	if err != nil {
		t.Fatalf("BuildStreamProps: %v", err)
	}
	var props mapi.PropertyValues
	props.Set(mapi.PrSubject, "Release Vote")
	props.Set(mapi.PrBody, "Please vote.")
	props.Set(mapi.PrInternetMessageID, "<rop-vote@hermex.test>")
	props = append(props, vp...)
	msg := &oxcmail.Message{Props: props}
	if !oxcmail.HasRichMAPIProps(msg, aliceStore.ExportOptions()) {
		t.Fatal("expected HasRichMAPIProps true for PidLidVerbStream")
	}
	assertROPVotingPlainAndTNEF(t, aliceStore, bobStore, msg)
}

func openROPTestStore(t *testing.T, name string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), name))
	if err != nil {
		t.Fatalf("open %s store: %v", name, err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close %s store: %v", name, cErr)
		}
	})
	return st
}

func assertROPVotingPlainAndTNEF(t *testing.T, aliceStore, bobStore *objectstore.Store, msg *oxcmail.Message) {
	t.Helper()
	plainRaw, err := oxcmail.Export(msg, aliceStore.ExportOptions())
	if err != nil {
		t.Fatalf("Export plain: %v", err)
	}
	plainWithHdr := decoratePlainVotingHeaders(plainRaw, readVotingSubmitMeta(aliceStore, msg, []string{"bob@hermex.test", "ext@example.org"}))
	if !strings.Contains(string(plainWithHdr), voting.HeaderOptions+":") {
		t.Fatalf("missing fallback voting header: %s", plainWithHdr)
	}
	richOpt := aliceStore.ExportOptions()
	richOpt.TNEF = true
	richRaw, err := oxcmail.Export(msg, richOpt)
	if err != nil {
		t.Fatalf("Export TNEF: %v", err)
	}
	imported, err := oxcmail.Import(richRaw, oxcmail.Options{
		ForeignResolver: bobStore.GetForeignNamedPropIDs,
		ArrivalTime:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("Import TNEF: %v", err)
	}
	streamTag, _, _, _, rErr := voting.ResolveVerbTags(bobStore, false)
	if rErr != nil || streamTag == 0 || !imported.Props.Has(streamTag) {
		t.Fatalf("TNEF round-trip missing PidLidVerbStream (tag=%#x err=%v)", streamTag, rErr)
	}
}
