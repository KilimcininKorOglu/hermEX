package mta

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"hermex/internal/antibec"
	"hermex/internal/directory"
	"hermex/internal/mapi"
)

type fakeAntiBECDir struct {
	domains  []directory.DomainInfo
	policy   directory.AntiBECPolicy
	vips     []directory.AntiBECVIP
	dirVIPs  []directory.AntiBECVIP
	events   []directory.AntiBECEvent
	webhooks []directory.WebhookEvent
	quarMeta []directory.QuarantineEntry
	quarRaw  map[int64][]byte
	nextQuar int64
}

func (f *fakeAntiBECDir) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	for i := range f.domains {
		if strings.EqualFold(f.domains[i].Name, domain) {
			return f.domains[i].ID, f.domains[i].OrgID, true, nil
		}
	}
	return 0, 0, false, nil
}

func (f *fakeAntiBECDir) ListDomains() ([]directory.DomainInfo, error) {
	return f.domains, nil
}

func (f *fakeAntiBECDir) EffectiveAntiBECPolicy(domainID, orgID int64) (directory.AntiBECPolicy, error) {
	return f.policy, nil
}

func (f *fakeAntiBECDir) EffectiveAntiBECVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error) {
	return f.vips, nil
}

func (f *fakeAntiBECDir) ListAntiBECDirectoryVIPs(domainID, orgID int64) ([]directory.AntiBECVIP, error) {
	return f.dirVIPs, nil
}

func (f *fakeAntiBECDir) RecordAntiBECEvent(ev directory.AntiBECEvent) (int64, error) {
	f.events = append(f.events, ev)
	return int64(len(f.events)), nil
}

func (f *fakeAntiBECDir) EmitWebhookEvent(ev directory.WebhookEvent) {
	f.webhooks = append(f.webhooks, ev)
}

func (f *fakeAntiBECDir) QuarantineMessage(e directory.QuarantineEntry) (int64, error) {
	f.nextQuar++
	f.quarMeta = append(f.quarMeta, e)
	return f.nextQuar, nil
}

func (f *fakeAntiBECDir) SaveQuarantinePayload(id int64, body []byte, createdAt int64) error {
	if f.quarRaw == nil {
		f.quarRaw = map[int64][]byte{}
	}
	f.quarRaw[id] = append([]byte(nil), body...)
	return nil
}

func (f *fakeAntiBECDir) GetAVQuarantineSettings() (directory.AVQuarantineSettings, error) {
	return directory.AVQuarantineSettings{RetainDays: 14}, nil
}

func newFakeAntiBECDir(vipAction, lookAction string) *fakeAntiBECDir {
	pol := directory.DefaultAntiBECPolicy()
	pol.ExternalBannerEnabled = true
	pol.ExternalSubjectPrefix = "[EXT]"
	pol.VIPAction = vipAction
	pol.LookalikeAction = lookAction
	return &fakeAntiBECDir{
		domains: []directory.DomainInfo{
			{ID: 1, Name: "acme.com", OrgID: 10, Status: 0},
			{ID: 2, Name: "sub.acme.org", OrgID: 10, Status: 0},
			{ID: 3, Name: "other.com", OrgID: 20, Status: 0},
		},
		policy: pol,
		vips: []directory.AntiBECVIP{
			{DisplayName: "Big Boss", Email: "boss@acme.com"},
		},
		dirVIPs: []directory.AntiBECVIP{
			{DisplayName: "Alice Kaya", Email: "alice@acme.com"},
		},
	}
}

func TestSessionAntiBECTagJunkAndQuarantine(t *testing.T) {
	f := newFakeAntiBECDir(directory.AntiBECActionJunk, directory.AntiBECActionQuarantine)
	EnableAntiBEC(f, nil)
	t.Cleanup(func() { EnableAntiBEC(nil, nil) })
	when := time.Unix(1700000000, 0)
	assertSessionVIPJunk(t, f, when)
	assertSessionLookalikeQuarantine(t, f, when)
}

func assertSessionVIPJunk(t *testing.T, f *fakeAntiBECDir, when time.Time) {
	t.Helper()
	vipRaw := []byte("From: \"Big Boss\" <scam@evil.test>\r\nSubject: Urgent Wire\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSend cash\r\n")
	s := &session{from: "scam@evil.test", targets: []target{{addr: "alice@acme.com"}}}
	sc := scoring{raw: vipRaw, original: vipRaw, folder: int64(mapi.PrivateFIDInbox)}
	handled, err := s.applySessionAntiBEC(&sc, when)
	if handled || err != nil {
		t.Fatalf("junk action must continue to delivery: handled=%t err=%v", handled, err)
	}
	out, folder, skip := applyBECOverrideMap(s.becOverrides, "alice@acme.com", vipRaw, sc.folder, s.from)
	if skip || folder != int64(mapi.PrivateFIDJunk) {
		t.Fatalf("expected Junk filing without skip: skip=%t folder=%d", skip, folder)
	}
	assertSessionVIPHeadersAndEvents(t, f, out)
}

func assertSessionVIPHeadersAndEvents(t *testing.T, f *fakeAntiBECDir, out []byte) {
	t.Helper()
	hdrs := antibec.ExtractSecurityHeaders(out)
	if !hdrs.External || hdrs.BECAlert != antibec.MatchVIPImpersonation || !bytes.Contains(out, []byte("[EXT] Urgent Wire")) {
		t.Fatalf("expected external+BEC headers and subject prefix: hdrs=%+v raw=%q", hdrs, string(out))
	}
	if len(f.events) != 1 || len(f.webhooks) != 1 || f.webhooks[0].EventType != directory.WebhookEventBECDetected {
		t.Fatalf("expected 1 event and 1 BEC webhook: events=%d webhooks=%+v", len(f.events), f.webhooks)
	}
}

func assertSessionLookalikeQuarantine(t *testing.T, f *fakeAntiBECDir, when time.Time) {
	t.Helper()
	lookRaw := []byte("From: pay@acrne.com\r\nSubject: Invoice\r\n\r\nPay now\r\n")
	s2 := &session{from: "pay@acrne.com", targets: []target{{addr: "alice@acme.com"}}}
	sc2 := scoring{raw: lookRaw, original: lookRaw, folder: int64(mapi.PrivateFIDInbox)}
	handled2, err2 := s2.applySessionAntiBEC(&sc2, when)
	if !handled2 || err2 != nil {
		t.Fatalf("quarantine action must return handled=true err=nil: handled=%t err=%v", handled2, err2)
	}
	if len(f.quarMeta) != 1 || f.quarMeta[0].Direction != "bec" || len(f.quarRaw[1]) == 0 {
		t.Fatalf("expected BEC quarantine row and payload: meta=%+v", f.quarMeta)
	}
}

func TestSessionAntiBECCrossOrgExternalAndReject(t *testing.T) {
	f := newFakeAntiBECDir(directory.AntiBECActionReject, directory.AntiBECActionTag)
	EnableAntiBEC(f, nil)
	t.Cleanup(func() { EnableAntiBEC(nil, nil) })
	when := time.Unix(1700000000, 0)
	assertSameOrgRemainsInternal(t, when)
	assertCrossOrgRejectAndFetchStrip(t, when)
}

func assertSameOrgRemainsInternal(t *testing.T, when time.Time) {
	t.Helper()
	sameOrgRaw := []byte("From: \"Alice Kaya\" <alice@sub.acme.org>\r\nSubject: Internal\r\n\r\nHi\r\n")
	out, stored, fold, skip, rej := applyLocalAntiBEC("alice@sub.acme.org", "alice@acme.com", sameOrgRaw, sameOrgRaw, int64(mapi.PrivateFIDInbox), when)
	if skip || rej || fold != int64(mapi.PrivateFIDInbox) || !bytes.Equal(stored, sameOrgRaw) || antibec.ExtractSecurityHeaders(out).External {
		t.Fatalf("same-org sender must remain internal: skip=%t rej=%t fold=%d", skip, rej, fold)
	}
}

func assertCrossOrgRejectAndFetchStrip(t *testing.T, when time.Time) {
	t.Helper()
	crossOrgRaw := []byte("From: \"Big Boss\" <ceo@other.com>\r\nSubject: Wire\r\n\r\nNow\r\n")
	out, stored, fold, skip, rej := applyLocalAntiBEC("ceo@other.com", "alice@acme.com", crossOrgRaw, crossOrgRaw, int64(mapi.PrivateFIDInbox), when)
	if !skip || !rej || fold != int64(mapi.PrivateFIDInbox) || len(out) == 0 || len(stored) == 0 {
		t.Fatalf("cross-org VIP spoof with reject action must be rejected: skip=%t rej=%t fold=%d", skip, rej, fold)
	}
	spoofHdr := []byte("From: ext@other.com\r\nX-Hermex-External: false\r\nSubject: Hi\r\n\r\nBody\r\n")
	fetched, handled := ApplyFetchedAntiBEC("alice@acme.com", spoofHdr, when)
	if handled || !antibec.ExtractSecurityHeaders(fetched).External {
		t.Fatalf("fetchmail must strip spoofed header and re-stamp external=true: handled=%t raw=%q", handled, string(fetched))
	}
}
