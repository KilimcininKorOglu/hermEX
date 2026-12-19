package signature

import (
	"slices"
	"strings"
	"testing"
)

func TestParseMergeCSVAndRender(t *testing.T) {
	raw := "\xEF\xBB\xBFE-Posta,First Name,Company\r\n" +
		"alice@acme.test,Alice,Acme <Corp>\r\n" +
		"ALICE@acme.test,Dup,Acme\r\n" +
		"bad-address,NoAt,Acme\r\n" +
		"bob@acme.test,Bob,Globex\r\n"
	parsed, err := ParseMergeCSV([]byte(raw), 10)
	if err != nil {
		t.Fatalf("ParseMergeCSV: %v", err)
	}
	if parsed.EmailCol != "e-posta" || len(parsed.Recipients) != 2 || len(parsed.Errors) != 2 {
		t.Fatalf("unexpected parsed csv: %+v", parsed)
	}
	subj, body, missing := RenderMergeMessage(
		"Hello {{first_name}}\r\nInjected",
		"<p>Hi {first_name} from {{company}} {{unknown_var}}</p>",
		true,
		parsed.Recipients[0].Vars,
	)
	if strings.ContainsAny(subj, "\r\n") || !strings.Contains(subj, "Hello Alice") {
		t.Fatalf("unexpected rendered subject: %q", subj)
	}
	if !strings.Contains(body, "Acme &lt;Corp&gt;") {
		t.Fatalf("expected HTML escaped company in body: %q", body)
	}
	if !slices.Equal(missing, []string{"unknown_var"}) {
		t.Fatalf("missing vars = %v, want [unknown_var]", missing)
	}
}

func TestParseMergeCSVRejectsMissingEmailColAndOversize(t *testing.T) {
	if _, err := ParseMergeCSV([]byte("name,company\r\nAlice,Acme\r\n"), 10); err == nil {
		t.Fatalf("expected error for missing email column")
	}
	if _, err := ParseMergeCSV([]byte("email\r\na@acme.test\r\nb@acme.test\r\n"), 1); err == nil {
		t.Fatalf("expected error for exceeding max rows")
	}
}
