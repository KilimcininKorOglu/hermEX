package dlp

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"testing"

	"hermex/internal/directory"
)

func buildDLPMsgWithZip(t *testing.T, zipName, innerName string, innerContent []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(innerName)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write(innerContent); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(buf.Bytes())
	msg := "From: alice@acme.test\r\n" +
		"To: ext@partner.test\r\n" +
		"Subject: Quarterly bundle\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n" +
		"--B\r\nContent-Type: text/plain\r\n\r\nSee attachment\r\n" +
		"--B\r\nContent-Type: application/zip; name=\"" + zipName + "\"\r\n" +
		"Content-Disposition: attachment; filename=\"" + zipName + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--B--\r\n"
	return []byte(msg)
}

func TestDLPScansSafeArchiveAttachmentContent(t *testing.T) {
	raw := buildDLPMsgWithZip(t, "report.zip", "iban.txt", []byte("Beneficiary: TR330006100519786457841326"))
	rules := []directory.DLPRule{
		{
			ID:        1,
			Name:      "Block IBAN in archives",
			ScopeType: directory.RuleScopeGlobal,
			Enabled:   true,
			Direction: directory.RuleDirAny,
			Detectors: directory.DLPDetectors{
				Builtin:         []string{directory.DLPDetectorIBAN},
				ScanAttachments: true,
			},
			Action: directory.DLPActionBlock,
		},
	}
	res, err := Evaluate(rules, EvalInput{
		Sender:     "alice@acme.test",
		Recipients: []string{"ext@partner.test"},
		Raw:        raw,
		Resolver:   stubDomResolver{},
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.Decision != directory.DLPActionBlock || len(res.Matched) != 1 {
		t.Fatalf("got decision=%q matched=%d, want block/1", res.Decision, len(res.Matched))
	}
}
