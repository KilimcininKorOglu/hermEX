package mta

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"hermex/internal/antispam"
)

type fakeBIMIResolver struct {
	txts map[string][]string
}

func (f fakeBIMIResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return f.txts[name], nil
}

func TestPrependAuthAndBIMISelfAssertedAndStripsForgedHeaders(t *testing.T) {
	sess := &session{
		from:       "sender@brand.test",
		authservID: "mx.hermex.test",
		bimiResolver: fakeBIMIResolver{
			txts: map[string][]string{
				"default._bimi.brand.test": {"v=BIMI1; l=https://brand.test/logo.svg"},
			},
		},
		bimiClient: &http.Client{},
	}
	raw := []byte("BIMI-Verified: true\r\nSubject: hello\r\n\r\nhi\r\n")
	stripped := antispam.StripBIMIHeaders(antispam.StripOwnAuthResults(raw, sess.authservID))
	verdict := antispam.Verdict{SPF: antispam.AuthPass, DKIM: antispam.AuthPass, DMARC: antispam.AuthPass, DMARCPolicy: "reject"}
	out := string(sess.prependAuthAndBIMI(raw, verdict, "brand.test", stripped))
	if !strings.Contains(out, "bimi=pass") || !strings.Contains(out, "header.selector=default") {
		t.Fatalf("Authentication-Results missing bimi=pass: %s", out)
	}
	if !strings.Contains(out, "BIMI-Verified: false\r\n") || strings.Contains(out, "BIMI-Verified: true") {
		t.Fatalf("expected forged BIMI-Verified: true stripped and BIMI-Verified: false stamped: %s", out)
	}
}
