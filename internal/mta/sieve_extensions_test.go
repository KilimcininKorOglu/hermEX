package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/sieve"
)

type extFakeSieveDir struct {
	*fakeSieveDir
	globalScripts map[string]string
	serverMeta    map[string]string
}

func (e *extFakeSieveDir) ResolveSieveGlobalScript(_, name string) (directory.SieveGlobalScript, bool, error) {
	sc, ok := e.globalScripts[name]
	return directory.SieveGlobalScript{Name: name, Script: sc}, ok, nil
}

func (e *extFakeSieveDir) GetIMAPServerMetadata(entry string) (string, bool, error) {
	v, ok := e.serverMeta[entry]
	return v, ok, nil
}

func TestMTASieveSpamTestVirusTestAndSpamBackscatterGuard(t *testing.T) {
	accounts, mbox, st := setupSieveTestAccount(t, "alice@hermex.test")
	defer func() { mustNoErr(t, "close store", st.Close()) }()

	_, err := st.EnsureFolderPath("HighSpam")
	mustNoErr(t, "EnsureFolderPath", err)
	cleanFID, err := st.EnsureFolderPath("CleanScanned")
	mustNoErr(t, "EnsureFolderPath CleanScanned", err)

	installSieveScript(t, st, "spamfilter", `
require ["spamtestplus", "virustest", "relational", "comparator-i;ascii-numeric", "vacation", "fileinto"];
if spamtest :value "ge" :comparator "i;ascii-numeric" "7" {
	vacation "Never reply to spam";
	fileinto "HighSpam";
}
if virustest :is "1" {
	fileinto "CleanScanned";
}
`)
	_, sends := captureOutboundHooks(t)
	raw := []byte("From: spammer@bad.example\r\nTo: alice@hermex.test\r\nSubject: Offer\r\n\r\nhi\r\n")

	err = deliverWithMeta(accounts, "spammer@bad.example", "alice@hermex.test", mbox, raw, time.Now(), int64(mapi.PrivateFIDJunk), deliveryMeta{
		spam:  sieve.SpamInfo{Tested: true, Score: 12, Threshold: 8, Spam: true},
		virus: sieve.VirusInfo{Tested: true, Level: 1},
	})
	mustNoErr(t, "deliverWithMeta high spam", err)
	if len(*sends) != 0 {
		t.Fatalf("expected spam vacation to be suppressed, got %d outbound sends", len(*sends))
	}
	highFID, ok, err := st.ResolveFolderPath("HighSpam")
	mustNoErr(t, "ResolveFolderPath", err)
	if !ok || folderMessageCount(t, st, highFID) != 1 || folderMessageCount(t, st, cleanFID) != 1 {
		t.Fatalf("expected HighSpam=1 CleanScanned=1, got %d/%d", folderMessageCount(t, st, highFID), folderMessageCount(t, st, cleanFID))
	}

	// Medium spam staying via ImplicitKeep remains in PrivateFIDJunk.
	err = deliverWithMeta(accounts, "spammer@bad.example", "alice@hermex.test", mbox, raw, time.Now(), int64(mapi.PrivateFIDJunk), deliveryMeta{
		spam:  sieve.SpamInfo{Tested: true, Score: 8, Threshold: 8, Spam: true},
		virus: sieve.VirusInfo{Tested: false, Level: 0},
	})
	mustNoErr(t, "deliverWithMeta implicit keep junk", err)
	if got := folderMessageCount(t, st, int64(mapi.PrivateFIDJunk)); got != 1 {
		t.Fatalf("expected implicit keep to keep message in Junk, got %d", got)
	}
}

func TestMTASieveIncludeGlobalAndDuplicateDelivery(t *testing.T) {
	accounts, mbox, st := setupSieveTestAccount(t, "alice@hermex.test")
	defer func() { mustNoErr(t, "close store", st.Close()) }()

	_, err := st.EnsureFolderPath("Dupes")
	mustNoErr(t, "EnsureFolderPath Dupes", err)
	_, err = st.EnsureFolderPath("GlobalFiled")
	mustNoErr(t, "EnsureFolderPath GlobalFiled", err)

	dir := &extFakeSieveDir{
		fakeSieveDir:  newFakeSieveDir(directory.SieveRuleModeSieveFirst),
		globalScripts: map[string]string{"corp": `require ["fileinto"]; fileinto "GlobalFiled";`},
		serverMeta:    map[string]string{},
	}
	EnableSieve(dir, nil)
	defer EnableSieve(nil, nil)

	installSieveScript(t, st, "main", `
require ["duplicate", "include", "fileinto"];
if duplicate :handle "mta" :seconds 300 {
	fileinto "Dupes";
	stop;
}
include :global "corp";
`)
	raw := []byte("From: bob@example.com\r\nTo: alice@hermex.test\r\nMessage-ID: <mta-dup-1@example.com>\r\nSubject: Hi\r\n\r\nhello\r\n")
	now := time.Unix(1700000000, 0).UTC()

	mustNoErr(t, "deliver 1", deliver(accounts, "bob@example.com", "alice@hermex.test", mbox, raw, now, int64(mapi.PrivateFIDInbox)))
	mustNoErr(t, "deliver 2", deliver(accounts, "bob@example.com", "alice@hermex.test", mbox, raw, now.Add(10*time.Second), int64(mapi.PrivateFIDInbox)))

	gFID, _, err := st.ResolveFolderPath("GlobalFiled")
	mustNoErr(t, "ResolveFolderPath GlobalFiled", err)
	dFID, _, err := st.ResolveFolderPath("Dupes")
	mustNoErr(t, "ResolveFolderPath Dupes", err)
	if folderMessageCount(t, st, gFID) != 1 || folderMessageCount(t, st, dFID) != 1 {
		t.Fatalf("counts GlobalFiled=%d Dupes=%d, want 1/1", folderMessageCount(t, st, gFID), folderMessageCount(t, st, dFID))
	}
}
