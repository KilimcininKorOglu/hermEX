package oxews

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestBuildContactXMLSequenceAndFields(t *testing.T) {
	imp := int32(2)
	sens := int32(1)
	c := BuildContact(
		ItemMeta{ItemID: "cid-1", ChangeKey: "ck-1", HasAttachments: true},
		ContactMeta{
			Subject:            "Ada Lovelace",
			Body:               "Mathematician",
			Categories:         []string{"VIP"},
			Importance:         &imp,
			Sensitivity:        &sens,
			FileAs:             "Lovelace, Ada",
			FileAsMapping:      "LastCommaFirst",
			DisplayName:        "Ada Lovelace",
			GivenName:          "Ada",
			Surname:            "Lovelace",
			CompanyName:        "Analytical Engine Ltd",
			Department:         "Research",
			JobTitle:           "Lead Architect",
			Birthday:           "1815-12-10T00:00:00Z",
			PostalAddressIndex: "Business",
			HasPicture:         true,
			PhotoBase64:        "AQID",
			Emails: []EmailEntry{{
				Key: "EmailAddress1", Name: "Ada", RoutingType: "SMTP", MailboxType: "Contact", Value: "ada@example.com",
			}},
			Addresses: []AddressEntry{{
				Key: "Business", Street: "10 Downing", City: "London", CountryOrRegion: "UK", PostalCode: "SW1A",
			}},
			Phones: []PhoneEntry{{Key: "MobilePhone", Value: "+44123456"}},
			IMs:    []ImEntry{{Key: "ImAddress1", Value: "sip:ada@example.com"}},
		},
	)
	c.MimeContent = &MimeContent{CharacterSet: "UTF-8", Content: "QkVHSU46VkNBUkQ="}

	rawBytes, err := xml.Marshal(c)
	if err != nil {
		t.Fatalf("xml.Marshal(Contact): %v", err)
	}
	wire := string(rawBytes)
	order := []string{
		"<MimeContent CharacterSet=\"UTF-8\">",
		"<ItemId ",
		"<ItemClass>IPM.Contact</ItemClass>",
		"<Subject>Ada Lovelace</Subject>",
		"<Sensitivity>Personal</Sensitivity>",
		"<Body BodyType=\"Text\">",
		"<Categories>",
		"<Importance>High</Importance>",
		"<HasAttachments>true</HasAttachments>",
		"<FileAs>Lovelace, Ada</FileAs>",
		"<FileAsMapping>LastCommaFirst</FileAsMapping>",
		"<DisplayName>Ada Lovelace</DisplayName>",
		"<GivenName>Ada</GivenName>",
		"<CompleteName>",
		"<CompanyName>Analytical Engine Ltd</CompanyName>",
		"<EmailAddresses>",
		"<PhysicalAddresses>",
		"<PhoneNumbers>",
		"<Birthday>1815-12-10T00:00:00Z</Birthday>",
		"<ContactSource>Store</ContactSource>",
		"<ImAddresses>",
		"<PostalAddressIndex>Business</PostalAddressIndex>",
		"<Surname>Lovelace</Surname>",
		"<HasPicture>true</HasPicture>",
		"<Photo>AQID</Photo>",
	}
	prev := -1
	for _, tok := range order {
		idx := strings.Index(wire, tok)
		if idx <= prev {
			t.Fatalf("element %s at %d out of sequence after %d in:\n%s", tok, idx, prev, wire)
		}
		prev = idx
	}
}

func TestFileAsMappingAndPostalIndexRoundTrip(t *testing.T) {
	if got := FileAsMappingName(-1); got != "None" {
		t.Fatalf("FileAsMappingName(-1) = %q, want None", got)
	}
	v, ok := ParseFileAsMapping("LastCommaFirst")
	if !ok || v != 0x8017 {
		t.Fatalf("ParseFileAsMapping = (%#x, %v)", v, ok)
	}
	if got := FileAsMappingName(v); got != "LastCommaFirst" {
		t.Fatalf("FileAsMappingName(0x8017) = %q", got)
	}
	idx, ok := ParsePostalAddressIndex("Business")
	if !ok || idx != 2 || PostalAddressIndexName(idx) != "Business" {
		t.Fatalf("PostalAddressIndex roundtrip failed: (%d, %v)", idx, ok)
	}
}
