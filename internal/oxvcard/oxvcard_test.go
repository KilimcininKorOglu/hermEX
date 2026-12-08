package oxvcard

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// resolver is a deterministic stand-in for the store's named-property allocator:
// stable ids >= 0x8000 keyed by the property name. The SAME instance must drive
// Import and Export so resolved proptags match across a round trip.
type resolver struct {
	ids  map[string]uint16
	next uint16
}

func newResolver() *resolver { return &resolver{ids: map[string]uint16{}, next: 0x8000} }

func nameKey(n mapi.PropertyName) string {
	return fmt.Sprintf("%v|%d|%s", n.GUID, n.LID, n.Name)
}

func (r *resolver) resolve(create bool, names []mapi.PropertyName) ([]uint16, error) {
	out := make([]uint16, len(names))
	for i, n := range names {
		k := nameKey(n)
		id, ok := r.ids[k]
		if !ok {
			if !create {
				continue
			}
			id = r.next
			r.next++
			r.ids[k] = id
		}
		out[i] = id
	}
	return out, nil
}

// namedVal reads a named string property's value from a message using the same
// resolver, so a test can assert which slot a vCard field landed in.
func namedVal(t *testing.T, r *resolver, m *oxcmail.Message, name mapi.PropertyName) string {
	t.Helper()
	ids, err := r.resolve(false, []mapi.PropertyName{name})
	mustNoErr(t, err, "resolve the name")
	if ids[0] == 0 {
		return ""
	}
	tag := mapi.PropTag(uint32(ids[0])<<16 | uint32(mapi.PtUnicode))
	v, ok := m.Props.Get(tag)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		t.Errorf("named %v holds %T, want a string", name, v)
	}
	return s
}

func str(m *oxcmail.Message, tag mapi.PropTag) string {
	if v, ok := m.Props.Get(tag); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

const sampleVCard = "BEGIN:VCARD\r\n" +
	"VERSION:4.0\r\n" +
	"FN:Ada Lovelace\r\n" +
	"N:Lovelace;Ada;Augusta;Ms.;\r\n" +
	"NICKNAME:Countess\r\n" +
	"TITLE:Mathematician\r\n" +
	"ORG:Analytical Engine;Research\r\n" +
	"EMAIL;TYPE=work:ada@work.test\r\n" +
	"EMAIL;TYPE=home:ada@home.test\r\n" +
	"TEL;TYPE=cell:+1-555-0100\r\n" +
	"TEL;TYPE=work:+1-555-0199\r\n" +
	"ADR;TYPE=home:;;1 Mill St;London;;EC1;UK\r\n" +
	"ADR;TYPE=work:;;2 Engine Rd;London;;EC2;UK\r\n" +
	"NOTE:First programmer.\r\n" +
	"CATEGORIES:science,history\r\n" +
	"UID:ada-0001\r\n" +
	"END:VCARD\r\n"

// TestImportMapping verifies that each vCard field lands on the correct MAPI
// property (intent: the mobile number must be the mobile tag, the second email
// the second slot, the work street a work-address named prop).
func TestImportMapping(t *testing.T) {
	r := newResolver()
	m, err := Import([]byte(sampleVCard), Options{Resolver: r.resolve})
	mustNoErr(t, err, "import")
	for _, c := range []struct {
		tag  mapi.PropTag
		want string
		what string
	}{
		{mapi.PrMessageClass, "IPM.Contact", "message class"},
		{mapi.PrDisplayName, "Ada Lovelace", "display name"},
		{mapi.PrSurname, "Lovelace", "surname"},
		{mapi.PrGivenName, "Ada", "given name"},
		{mapi.PrCompanyName, "Analytical Engine", "company"},
		{mapi.PrDepartmentName, "Research", "department"},
		{mapi.PrMobileTelephoneNumber, "+1-555-0100", "mobile number"},
		{mapi.PrBusinessTelephoneNumber, "+1-555-0199", "business number"},
		{mapi.PrHomeAddressCity, "London", "home city"},
	} {
		wantEq(t, str(m, c.tag), c.want, c.what)
	}
	for _, c := range []struct {
		name mapi.PropertyName
		want string
		what string
	}{
		{mapi.NameEmail1Address, "ada@work.test", "the first email slot"},
		{mapi.NameEmail2Address, "ada@home.test", "the second email slot"},
		{mapi.NameWorkAddressStreet, "2 Engine Rd", "the work street"},
		{nameVCardUID, "ada-0001", "the preserved uid"},
	} {
		wantEq(t, namedVal(t, r, m, c.name), c.want, c.what)
	}
}

// TestRoundTrip imports, exports, and re-imports, asserting the contact survives
// a full vCard cycle through the property bag.
func TestRoundTrip(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	m1, err := Import([]byte(sampleVCard), opt)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Export(m1, opt)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Import(out, opt)
	if err != nil {
		t.Fatalf("re-import: %v\n%s", err, out)
	}
	for _, tag := range []mapi.PropTag{
		mapi.PrDisplayName, mapi.PrSurname, mapi.PrGivenName, mapi.PrMiddleName,
		mapi.PrCompanyName, mapi.PrDepartmentName, mapi.PrMobileTelephoneNumber,
		mapi.PrBusinessTelephoneNumber, mapi.PrHomeAddressCity,
	} {
		if str(m1, tag) != str(m2, tag) {
			t.Errorf("tag %#x: %q != %q after round trip", uint32(tag), str(m1, tag), str(m2, tag))
		}
	}
	for _, n := range []mapi.PropertyName{mapi.NameEmail1Address, mapi.NameEmail2Address, mapi.NameWorkAddressStreet, nameVCardUID} {
		if namedVal(t, r, m1, n) != namedVal(t, r, m2, n) {
			t.Errorf("named %v: %q != %q after round trip", n, namedVal(t, r, m1, n), namedVal(t, r, m2, n))
		}
	}
}

// TestImportVersion21 proves a vCard 2.1 card, what a text/x-vCard mail part
// carries ([MS-OXCMAIL] 2.2.3.4.4.1), is read: types given without "TYPE=", a
// quoted-printable value cut by a soft line break, and a CHARSET other than UTF-8
// ([MS-OXCMAIL] 2.2.3.4.4.2).
func TestImportVersion21(t *testing.T) {
	r := newResolver()
	card := "BEGIN:VCARD\r\nVERSION:2.1\r\n" +
		"N;CHARSET=ISO-8859-9;ENCODING=QUOTED-PRINTABLE:G=FCl;Ay=\r\n" +
		"=FEe\r\n" +
		"FN;CHARSET=ISO-8859-9;ENCODING=QUOTED-PRINTABLE:Ay=FEe G=FCl\r\n" +
		"TEL;WORK;VOICE:+90 212 555 0101\r\n" +
		"TEL;CELL:+90 532 555 0102\r\n" +
		"EMAIL;PREF;INTERNET:ayse@example.test\r\n" +
		"END:VCARD\r\n"
	m, err := Import([]byte(card), Options{Resolver: r.resolve})
	if err != nil {
		t.Fatal(err)
	}
	for tag, want := range map[mapi.PropTag]string{
		mapi.PrDisplayName:             "Ayşe Gül",
		mapi.PrSurname:                 "Gül",
		mapi.PrGivenName:               "Ayşe",
		mapi.PrBusinessTelephoneNumber: "+90 212 555 0101",
		mapi.PrMobileTelephoneNumber:   "+90 532 555 0102",
	} {
		if got, ok := m.Props.Get(tag); !ok || got != want {
			t.Errorf("%#x = %q (set: %v), want %q", uint32(tag), got, ok, want)
		}
	}
	if got := namedVal(t, r, m, mapi.NameEmail1Address); got != "ayse@example.test" {
		t.Errorf("email = %q", got)
	}
}

// TestIMAddressRoundTripsVersion3 proves the instant-messaging address a vCard 3.0
// carries in X-MS-IMADDRESS ([MS-OXVCARD] 2.1.3.9.4), which Export writes, is read
// back.
func TestIMAddressRoundTripsVersion3(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve, Version3: true}
	card := "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Chat;Carol;;;\r\nFN:Carol Chat\r\n" +
		"X-MS-IMADDRESS:carol@im.example.test\r\nEND:VCARD\r\n"
	m, err := Import([]byte(card), opt)
	if err != nil {
		t.Fatal(err)
	}
	if got := namedVal(t, r, m, mapi.NameInstantMessagingAddress); got != "carol@im.example.test" {
		t.Errorf("IM address = %q, want carol@im.example.test", got)
	}
}

// TestExportEscapesALineBreakInAValue exports a contact whose fields hold a line
// break followed by a property. A contact is written by every protocol, so the
// values are client input; RFC 6350 3.4 has a newline in a value written as "\n"
// and ";" in a structured value as "\;", or the receiving client reads the rest
// of the value as a property of its own.
func TestExportEscapesALineBreakInAValue(t *testing.T) {
	r := newResolver()
	msg := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada\r\nEMAIL:evil@example.test"},
		{Tag: mapi.PrSurname, Value: "Love;lace\nTEL:+1-555-0000"},
	}}
	out, err := Export(msg, Options{Resolver: r.resolve})
	mustNoErr(t, err, "export")
	card, err := parseVCard(out)
	mustNoErr(t, err, "parse the export")
	if p := card.get("EMAIL"); p != nil {
		t.Errorf("the display name added an EMAIL property: %q", p.text())
	}
	if p := card.get("TEL"); p != nil {
		t.Errorf("the surname added a TEL property: %q", p.text())
	}
	back, err := Import(out, Options{Resolver: r.resolve})
	mustNoErr(t, err, "re-import")
	wantEq(t, str(back, mapi.PrDisplayName), "Ada\nEMAIL:evil@example.test", "the display name read back")
	wantEq(t, str(back, mapi.PrSurname), "Love;lace\nTEL:+1-555-0000", "the surname read back")
}

// TestImportRefusesMalformedCards follows RFC 6350 3.3: a vCard is a
// BEGIN:VCARD ... END:VCARD object. A contact arrives from any client or mail
// sender, so input that is not one is refused, and the refusal builds no message.
func TestImportRefusesMalformedCards(t *testing.T) {
	for name, card := range map[string]string{
		"empty":          "",
		"no BEGIN":       "VERSION:4.0\r\nFN:x\r\nEND:VCARD\r\n",
		"no END":         "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:x\r\n",
		"another object": "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
		"plain text":     "not a card at all",
	} {
		m, err := Import([]byte(card), Options{Resolver: newResolver().resolve})
		if err == nil {
			t.Errorf("%s: Import accepted it", name)
		}
		if m != nil {
			t.Errorf("%s: a refused card still built a message", name)
		}
	}
}

// TestExportShape checks the emitted vCard opens and closes correctly and is
// version 4.0.
func TestExportShape(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	m, err := Import([]byte(sampleVCard), opt)
	mustNoErr(t, err, "import")
	out, err := Export(m, opt)
	if err != nil {
		t.Fatal(err)
	}
	card, err := parseVCard(out)
	if err != nil {
		t.Fatalf("export not parseable: %v", err)
	}
	if card.version() != "4.0" {
		t.Errorf("exported version %q, want 4.0", card.version())
	}
	if card.get("FN") == nil || card.get("FN").text() != "Ada Lovelace" {
		t.Error("exported FN missing/wrong")
	}
}

// TestExportPreservesUTF8AcrossFoldBoundary checks RFC 6350 section 3.2:
// folding physical lines at 75 octets must never split a multi-byte UTF-8 character.
func TestExportPreservesUTF8AcrossFoldBoundary(t *testing.T) {
	r := newResolver()
	note := strings.Repeat("Şğüöçıİ", 16)
	msg := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Çağrı Öztürk"},
		{Tag: mapi.PrBody, Value: note},
	}}
	out, err := Export(msg, Options{Resolver: r.resolve})
	mustNoErr(t, err, "export utf8")
	if !utf8.Valid(out) {
		t.Fatalf("folded output is not valid UTF-8: %q", out)
	}
	for _, phys := range strings.Split(strings.TrimSuffix(string(out), "\r\n"), "\r\n") {
		if len(phys) > 75 {
			t.Errorf("physical line exceeds 75 octets (%d): %q", len(phys), phys)
		}
		if !utf8.ValidString(phys) {
			t.Errorf("physical line split UTF-8 character: %q", phys)
		}
	}
	back, err := Import(out, Options{Resolver: r.resolve})
	mustNoErr(t, err, "re-import utf8")
	wantEq(t, str(back, mapi.PrBody), note, "NOTE round-trip")
}

func TestImportFileAsRoundTrip(t *testing.T) {
	r := newResolver()
	opt := Options{Resolver: r.resolve}
	raw := []byte("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nX-MS-FILEAS:Lovelace, Ada\r\nEND:VCARD\r\n")
	msg, err := Import(raw, opt)
	mustNoErr(t, err, "import x-ms-fileas")
	out, err := Export(msg, opt)
	mustNoErr(t, err, "export x-ms-fileas")
	card, err := parseVCard(out)
	mustNoErr(t, err, "parse exported vcard")
	if card.get("X-MS-FILEAS") == nil || card.get("X-MS-FILEAS").text() != "Lovelace, Ada" {
		t.Fatalf("expected X-MS-FILEAS preserved across Import->Export, got: %s", out)
	}
}
