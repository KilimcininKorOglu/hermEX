package mta

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/milter"
	"hermex/internal/quarantine"
)

type fakeArchiveDir struct {
	policy      directory.ArchivePolicySettings
	domainID    int64
	quarantined []directory.QuarantineEntry
}

func (f *fakeArchiveDir) EffectiveDomainArchivePolicy(string) (directory.ArchivePolicySettings, int64, error) {
	return f.policy, f.domainID, nil
}

func (f *fakeArchiveDir) QuarantineMessage(e directory.QuarantineEntry) (int64, error) {
	f.quarantined = append(f.quarantined, e)
	return int64(len(f.quarantined)), nil
}

func (f *fakeArchiveDir) DomainOrgAdminEmails(int64) ([]string, error) { return nil, nil }

func buildMsgWithEncryptedZip(t *testing.T, forgedWarning bool) []byte {
	t.Helper()
	zipBytes, err := quarantine.BuildEncryptedZip("secret.txt", []byte("secret"), "Pass1234")
	if err != nil {
		t.Fatalf("BuildEncryptedZip: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(zipBytes)
	hdr := ""
	if forgedWarning {
		hdr = ArchiveWarningHeaderName + ": fake-forged\r\n"
	}
	return []byte(hdr +
		"From: evil@ext.test\r\nTo: alice@acme.test\r\nSubject: Encrypted\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"X\"\r\n\r\n" +
		"--X\r\nContent-Type: text/plain\r\n\r\nhi\r\n" +
		"--X\r\nContent-Type: application/zip; name=\"secret.zip\"\r\n" +
		"Content-Disposition: attachment; filename=\"secret.zip\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--X--\r\n")
}

func TestArchivePolicyRunsWithoutClamAV(t *testing.T) {
	SetScanner(nil, nil, nil, "", nil)
	t.Cleanup(func() { EnableArchivePolicy(nil, nil, "", nil) })

	raw := buildMsgWithEncryptedZip(t, true)
	clean := StripUntrustedArchiveHeaders(raw)
	if bytes.Contains(clean, []byte("fake-forged")) {
		t.Fatalf("StripUntrustedArchiveHeaders left forged warning header")
	}

	fd := &fakeArchiveDir{policy: directory.DefaultArchivePolicySettings(), domainID: 7}
	EnableArchivePolicy(fd, nil, "mail.test", nil)

	dec, out, err := EvaluateArchivePolicy(directory.StaticAccounts{}, avInboundSMTP, "evil@ext.test", []string{"alice@acme.test"}, clean, "", time.Unix(1000, 0))
	if err != nil || dec != avProceed || !bytes.Contains(out, []byte(ArchiveWarningHeaderName+": Archive.Encrypted.ZIP")) {
		t.Fatalf("warn mode got dec=%v err=%v out=%q", dec, err, string(out))
	}

	fd.policy.EncryptedAction = directory.ArchiveActionQuarantine
	if !ScanStored(directory.StaticAccounts{}, "alice@acme.test", "secret.zip", clean, time.Unix(1000, 0)) {
		t.Fatalf("ScanStored should block encrypted zip even with ClamAV disabled")
	}
	if len(fd.quarantined) != 1 || fd.quarantined[0].VirusName != "Archive.Encrypted.ZIP" {
		t.Fatalf("quarantine entry = %+v, want Archive.Encrypted.ZIP", fd.quarantined)
	}
	assertArchiveRejectPaths(t, fd, clean)
}

func assertArchiveRejectPaths(t *testing.T, fd *fakeArchiveDir, clean []byte) {
	t.Helper()
	fd.policy.EncryptedAction = directory.ArchiveActionReject
	dec, _, err := EvaluateArchivePolicy(directory.StaticAccounts{}, avSubmission, "alice@acme.test", []string{"ext@other.test"}, clean, "", time.Unix(1000, 0))
	if dec != avHandled || !errors.Is(err, ErrArchiveBlocked) {
		t.Fatalf("reject mode got dec=%v err=%v, want avHandled + ErrArchiveBlocked", dec, err)
	}
	_, _, mv := evaluateArchiveForMilter("evil@ext.test", []string{"alice@acme.test"}, clean)
	if mv.Action != milter.VerdictReject || !strings.Contains(mv.SMTPReply, "Archive.Encrypted.ZIP") {
		t.Fatalf("milter reject got %+v", mv)
	}
}

func TestArchivePolicyBombRatioQuarantine(t *testing.T) {
	t.Cleanup(func() { EnableArchivePolicy(nil, nil, "", nil) })
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("zeros.txt")
	mustNoErr(t, "create zip entry", err)
	_, err = w.Write(bytes.Repeat([]byte("0"), 256*1024))
	mustNoErr(t, "write zip entry", err)
	mustNoErr(t, "close zip", zw.Close())
	msg := []byte("From: evil@ext.test\r\nTo: alice@acme.test\r\nSubject: Bomb\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: application/zip; name=\"bomb.zip\"\r\n" +
		"Content-Disposition: attachment; filename=\"bomb.zip\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(zbuf.Bytes()) + "\r\n")

	fd := &fakeArchiveDir{policy: directory.DefaultArchivePolicySettings(), domainID: 9}
	fd.policy.BombAction = directory.ArchiveActionQuarantine
	EnableArchivePolicy(fd, nil, "mail.test", nil)

	dec, _, err := EvaluateArchivePolicy(directory.StaticAccounts{}, avInboundSMTP, "evil@ext.test", []string{"alice@acme.test"}, msg, "", time.Unix(1000, 0))
	if err != nil || dec != avHandled || len(fd.quarantined) != 1 || fd.quarantined[0].VirusName != "Archive.ZipBomb.Ratio" {
		t.Fatalf("bomb quarantine got dec=%v err=%v q=%+v", dec, err, fd.quarantined)
	}
}
