package mta

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/smtp"
	"hermex/internal/verp"
)

type fakeVERPStore struct {
	settings  directory.VERPBounceSettings
	envelopes map[int64]directory.VERPEnvelope
	nextID    int64
	inputs    []directory.VERPBounceInput
	notify    bool
	owner     string
}

func newFakeVERPStore() *fakeVERPStore {
	return &fakeVERPStore{
		settings:  directory.DefaultVERPBounceSettings(),
		envelopes: map[int64]directory.VERPEnvelope{},
	}
}

func (f *fakeVERPStore) GetVERPBounceSettings() (directory.VERPBounceSettings, bool, error) {
	return f.settings, true, nil
}

func (f *fakeVERPStore) CreateVERPEnvelope(env directory.VERPEnvelope) (directory.VERPEnvelope, error) {
	f.nextID++
	env.ID = f.nextID
	f.envelopes[env.ID] = env
	return env, nil
}

func (f *fakeVERPStore) GetVERPEnvelope(id int64) (directory.VERPEnvelope, bool, error) {
	env, ok := f.envelopes[id]
	return env, ok, nil
}

func (f *fakeVERPStore) RecordVERPBounce(in directory.VERPBounceInput) (directory.VERPBounceResult, error) {
	f.inputs = append(f.inputs, in)
	return directory.VERPBounceResult{
		ActionTaken: "muted",
		NotifyOwner: f.notify,
		OwnerAddr:   f.owner,
		Member: directory.VERPMemberState{
			SourceType:      in.SourceType,
			SourceAddr:      in.SourceAddr,
			Recipient:       in.Recipient,
			HardBounceCount: 3,
			LastStatus:      in.EnhancedStatus,
			LastReason:      in.Diagnostic,
		},
	}, nil
}

func TestVERPBackscatterProtectionAndDSNIngestion(t *testing.T) {
	// Source: VERP backscatter spec (strict null sender MAIL FROM:<>, valid HMAC/domain/TTL, RFC 3464 DSN ingestion, owner report).
	store := newFakeVERPStore()
	secret := []byte("0123456789abcdef0123456789abcdef")
	EnableVERP(store, secret, "mail.verp.test", nil)
	t.Cleanup(func() { EnableVERP(nil, nil, "", nil) })

	now := time.Now().UTC()
	ownerDir := t.TempDir()
	accts := directory.StaticAccounts{"owner@verp.test": {MailboxPath: ownerDir}}
	verpAddr, ok := mintVERPAddress(directory.VERPSourceMList, "news@verp.test", "bad@ext.test", "verp.test", "alice@verp.test", now)
	if !ok || !verp.IsVERP(verpAddr) {
		t.Fatalf("mintVERPAddress = (%q, %v)", verpAddr, ok)
	}
	assertVERPNullSenderAndSpoofRejected(t, accts, verpAddr)
	assertVERPDSNAndUnstructured(t, store, accts, verpAddr)
}

func assertVERPNullSenderAndSpoofRejected(t *testing.T, accts directory.Accounts, verpAddr string) {
	t.Helper()
	nonNull := &session{accounts: accts, from: "spoof@evil.example"}
	handled, err := nonNull.verpBounce(verpAddr)
	var permErr *smtp.PermError
	if !handled || !errors.As(err, &permErr) || !strings.Contains(permErr.Message, "5.7.1") {
		t.Fatalf("non-null sender = (%v, %v), want handled 5.7.1 PermError", handled, err)
	}
	tampered := strings.Replace(verpAddr, "vrp=1=", "vrp=999=", 1)
	badMAC := &session{accounts: accts, from: ""}
	handled, err = badMAC.verpBounce(tampered)
	if !handled || !errors.As(err, &permErr) || !strings.Contains(permErr.Message, "5.1.1") {
		t.Fatalf("tampered token = (%v, %v), want handled 5.1.1 PermError", handled, err)
	}
}

func assertVERPDSNAndUnstructured(t *testing.T, store *fakeVERPStore, accts directory.Accounts, verpAddr string) {
	t.Helper()
	store.notify = true
	store.owner = "owner@verp.test"
	sess := &session{accounts: accts, from: ""}
	if handled, err := sess.verpBounce(verpAddr); !handled || err != nil {
		t.Fatalf("valid null-sender bounce = (%v, %v)", handled, err)
	}
	dsn := []byte("From: mailer-daemon@remote.test\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=b1\r\n\r\n" +
		"--b1\r\nContent-Type: message/delivery-status\r\n\r\n" +
		"Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\n--b1--\r\n")
	if err := sess.Data(bytes.NewReader(dsn)); err != nil {
		t.Fatalf("sess.Data(dsn): %v", err)
	}
	if len(store.inputs) != 1 || !store.inputs[0].IsHard || store.inputs[0].SMTPCode != 550 {
		t.Fatalf("recorded DSN = %+v, want 1 hard 550 event", store.inputs)
	}
	oof := []byte("From: auto@remote.test\r\nContent-Type: text/plain\r\n\r\nOut of office\r\n")
	if err := sess.Data(bytes.NewReader(oof)); err != nil {
		t.Fatalf("sess.Data(oof): %v", err)
	}
	if len(store.inputs) != 2 || store.inputs[1].IsHard {
		t.Fatalf("recorded OOF = %+v, want IsHard=false", store.inputs)
	}
}

func TestHandleRelayGiveUpVERP(t *testing.T) {
	// Source: synchronous relay give-up parity (5xx hard vs 4xx retry-exhausted soft, non-VERP ignored).
	store := newFakeVERPStore()
	EnableVERP(store, []byte("0123456789abcdef0123456789abcdef"), "mail.verp.test", nil)
	t.Cleanup(func() { EnableVERP(nil, nil, "", nil) })

	now := time.Now().UTC()
	verpAddr, ok := mintVERPAddress(directory.VERPSourceMailMerge, "alice@verp.test", "gone@ext.test", "verp.test", "alice@verp.test", now)
	if !ok {
		t.Fatal("expected VERP token")
	}
	if HandleRelayGiveUpVERP("alice@verp.test", errors.New("550 5.1.1 nope"), now) {
		t.Fatal("non-VERP address must return false")
	}
	if !HandleRelayGiveUpVERP(verpAddr, errors.New("550 5.1.1 User unknown"), now) {
		t.Fatal("VERP address must return true")
	}
	if !HandleRelayGiveUpVERP(verpAddr, errors.New("451 4.4.1 timed out"), now) {
		t.Fatal("VERP soft give-up must return true")
	}
	if len(store.inputs) != 2 || !store.inputs[0].IsHard || store.inputs[1].IsHard {
		t.Fatalf("give-up inputs = %+v, want [hard, soft]", store.inputs)
	}
}
