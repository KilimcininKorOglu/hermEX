package ews

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
	"hermex/internal/oxews"
)

func soapOK(t *testing.T, ts *httptest.Server, inner string) string {
	t.Helper()
	resp, out := soapPost(t, ts, wrapRequest(inner), true)
	wantEq(t, "HTTP status", resp.StatusCode, http.StatusOK)
	return out
}

func soapUserOK(t *testing.T, ts *httptest.Server, user, pass, inner string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/EWS/Exchange.asmx", strings.NewReader(wrapRequest(inner)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := new(strings.Builder)
	tmp := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if rerr != nil {
			break
		}
	}
	closeBody(t, resp)
	return resp.StatusCode, buf.String()
}

func buildAllPhoneEntriesXML() string {
	var b strings.Builder
	for i, p := range phoneFieldKeys {
		fmt.Fprintf(&b, `<t:Entry Key="%s">+90555%04d</t:Entry>`, p.key, 1000+i)
	}
	return b.String()
}

func fullCreateContactXML() string {
	return `<CreateItem xmlns="` + nsMessages + `" xmlns:t="` + nsTypes + `" MessageDisposition="SaveOnly">` +
		`<SavedItemFolderId><t:DistinguishedFolderId Id="contacts"/></SavedItemFolderId>` +
		`<Items><t:Contact>` +
		`<t:ItemClass>IPM.Contact</t:ItemClass>` +
		`<t:Subject>Dr. Ada Lovelace</t:Subject>` +
		`<t:Sensitivity>Private</t:Sensitivity>` +
		`<t:Body BodyType="Text">Mathematician</t:Body>` +
		`<t:Categories><t:String>VIP</t:String><t:String>Science</t:String></t:Categories>` +
		`<t:Importance>High</t:Importance>` +
		`<t:ExtendedProperty><t:ExtendedFieldURI PropertyTag="0x3A10" PropertyType="String"/><t:Value>ADA</t:Value></t:ExtendedProperty>` +
		`<t:FileAs>Lovelace, Ada</t:FileAs>` +
		`<t:FileAsMapping>LastCommaFirst</t:FileAsMapping>` +
		`<t:DisplayName>Ada Lovelace</t:DisplayName>` +
		`<t:GivenName>Ada</t:GivenName>` +
		`<t:Initials>AL</t:Initials>` +
		`<t:MiddleName>Augusta</t:MiddleName>` +
		`<t:Nickname>Ada</t:Nickname>` +
		`<t:CompanyName>Analytical Co</t:CompanyName>` +
		`<t:EmailAddresses>` +
		`<t:Entry Key="EmailAddress1" Name="Ada Primary">ada@example.org</t:Entry>` +
		`<t:Entry Key="EmailAddress2">ada2@example.org</t:Entry>` +
		`<t:Entry Key="EmailAddress3">ada3@example.org</t:Entry>` +
		`</t:EmailAddresses>` +
		`<t:PhysicalAddresses>` +
		`<t:Entry Key="Business"><t:Street>10 Fleet St</t:Street><t:City>London</t:City><t:State>LDN</t:State><t:CountryOrRegion>UK</t:CountryOrRegion><t:PostalCode>EC4A</t:PostalCode></t:Entry>` +
		`<t:Entry Key="Home"><t:Street>22 Baker St</t:Street><t:City>Istanbul</t:City><t:CountryOrRegion>TR</t:CountryOrRegion><t:PostalCode>34000</t:PostalCode></t:Entry>` +
		`<t:Entry Key="Other"><t:Street>99 Cloud Way</t:Street><t:City>Ankara</t:City></t:Entry>` +
		`</t:PhysicalAddresses>` +
		`<t:PhoneNumbers>` + buildAllPhoneEntriesXML() + `</t:PhoneNumbers>` +
		`<t:AssistantName>Charles</t:AssistantName>` +
		`<t:Birthday>1990-12-10T00:00:00Z</t:Birthday>` +
		`<t:BusinessHomePage>https://analytical.example</t:BusinessHomePage>` +
		`<t:Children><t:String>Byron</t:String><t:String>Anne</t:String></t:Children>` +
		`<t:Department>R&amp;D</t:Department>` +
		`<t:Generation>Sr.</t:Generation>` +
		`<t:ImAddresses>` +
		`<t:Entry Key="ImAddress1">xmpp:ada1@example.org</t:Entry>` +
		`<t:Entry Key="ImAddress2">xmpp:ada2@example.org</t:Entry>` +
		`<t:Entry Key="ImAddress3">xmpp:ada3@example.org</t:Entry>` +
		`</t:ImAddresses>` +
		`<t:JobTitle>Lead Architect</t:JobTitle>` +
		`<t:Manager>Babbage</t:Manager>` +
		`<t:Mileage>420km</t:Mileage>` +
		`<t:OfficeLocation>Bldg-1</t:OfficeLocation>` +
		`<t:PostalAddressIndex>Business</t:PostalAddressIndex>` +
		`<t:Profession>Engineer</t:Profession>` +
		`<t:SpouseName>William</t:SpouseName>` +
		`<t:Surname>Lovelace</t:Surname>` +
		`<t:WeddingAnniversary>2015-07-08T00:00:00Z</t:WeddingAnniversary>` +
		`<t:PhoneticFirstName>Eyda</t:PhoneticFirstName>` +
		`<t:PhoneticLastName>Lavleys</t:PhoneticLastName>` +
		`</t:Contact></Items></CreateItem>`
}

func assertDecodedFullContact(t *testing.T, getResp string) {
	t.Helper()
	var env struct {
		Body struct {
			GetItemResponse struct {
				Messages []struct {
					Items struct {
						Contacts []oxews.Contact `xml:"Contact"`
					} `xml:"Items"`
				} `xml:"ResponseMessages>GetItemResponseMessage"`
			} `xml:"GetItemResponse"`
		} `xml:"Body"`
	}
	mustNoErr(t, "unmarshal GetItem Contact", xml.Unmarshal([]byte(getResp), &env))
	contacts := env.Body.GetItemResponse.Messages[0].Items.Contacts
	wantEq(t, "contact count", len(contacts), 1)
	c := contacts[0]
	wantEq(t, "DisplayName", c.DisplayName, "Ada Lovelace")
	wantEq(t, "FileAsMapping", c.FileAsMapping, "LastCommaFirst")
	wantEq(t, "PostalAddressIndex", c.PostalAddressIndex, "Business")
	wantEq(t, "Mileage", c.Mileage, "420km")
	wantEq(t, "PhoneticFirstName", c.PhoneticFirstName, "Eyda")
	wantEq(t, "PhoneNumbers len", len(c.PhoneNumbers.Entries), len(phoneFieldKeys))
	wantEq(t, "EmailAddresses len", len(c.EmailAddresses.Entries), 3)
	wantEq(t, "PhysicalAddresses len", len(c.PhysicalAddresses.Entries), 3)
	wantEq(t, "ImAddresses len", len(c.ImAddresses.Entries), 3)
	wantEq(t, "Children len", len(c.Children.String), 2)
	wantEq(t, "Categories len", len(c.Categories.String), 2)
}

func TestContactCreateGetFindSyncDeleteMoveRoundTrip(t *testing.T) {
	ts := newTestServer(t)

	createOut := soapOK(t, ts, fullCreateContactXML())
	wantContains(t, "create contact", createOut, `<Contact`)
	cid := firstItemID(createOut)
	if cid == "" {
		t.Fatalf("missing contact ItemId: %s", createOut)
	}

	getOut := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape>`+
		`<t:AdditionalProperties><t:ExtendedFieldURI PropertyTag="0x3A10" PropertyType="String"/></t:AdditionalProperties></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	assertDecodedFullContact(t, getOut)
	wantContains(t, "extended prop", getOut, `>ADA<`)

	findOut := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "FindItem contact", findOut, "Ada Lovelace")

	folderOut := soapOK(t, ts, `<GetFolder xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<FolderShape><t:BaseShape>AllProperties</t:BaseShape></FolderShape>`+
		`<FolderIds><t:DistinguishedFolderId Id="contacts"/></FolderIds></GetFolder>`)
	wantContains(t, "contacts TotalCount", folderOut, `<TotalCount>1</TotalCount>`)

	syncOut := soapOK(t, ts, `<SyncFolderItems xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<SyncFolderId><t:DistinguishedFolderId Id="contacts"/></SyncFolderId><MaxChangesReturned>50</MaxChangesReturned></SyncFolderItems>`)
	wantContains(t, "sync Create contact", syncOut, `<Create`)
	wantContains(t, "sync Create has Contact", syncOut, `<Contact`)
	syncState := extractTag(t, syncOut, "SyncState")

	updOut := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="contacts:JobTitle"/><t:Contact><t:JobTitle>Principal Engineer</t:JobTitle></t:Contact></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "update contact", updOut, `<Contact`)

	deltaUpd := soapOK(t, ts, `<SyncFolderItems xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<SyncFolderId><t:DistinguishedFolderId Id="contacts"/></SyncFolderId>`+
		`<SyncState>`+syncState+`</SyncState><MaxChangesReturned>50</MaxChangesReturned></SyncFolderItems>`)
	wantContains(t, "sync Update contact", deltaUpd, `<Update`)
	wantContains(t, "updated title in sync", deltaUpd, `Principal Engineer`)
	syncState2 := extractTag(t, deltaUpd, "SyncState")

	delOut := soapOK(t, ts, `<DeleteItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" DeleteType="HardDelete">`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></DeleteItem>`)
	wantContains(t, "delete contact", delOut, "NoError")

	deltaDel := soapOK(t, ts, `<SyncFolderItems xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<SyncFolderId><t:DistinguishedFolderId Id="contacts"/></SyncFolderId>`+
		`<SyncState>`+syncState2+`</SyncState><MaxChangesReturned>50</MaxChangesReturned></SyncFolderItems>`)
	wantContains(t, "sync Delete contact", deltaDel, `<Delete`)
	wantContains(t, "sync Delete item id", deltaDel, cid)
}

func cutAfter(s, sep string) (string, bool) {
	parts := strings.SplitN(s, sep, 2)
	if len(parts) != 2 {
		return "", false
	}
	return parts[1], true
}

func cutBefore(s, sep string) (string, bool) {
	parts := strings.SplitN(s, sep, 2)
	if len(parts) != 2 {
		return "", false
	}
	return parts[0], true
}

func extractTag(t *testing.T, xmlStr, tag string) string {
	t.Helper()
	re := regexp.MustCompile(`<(?:t:)?` + regexp.QuoteMeta(tag) + `(?:\s+[^>]*)?>([^<]*)</(?:t:)?` + regexp.QuoteMeta(tag) + `>`)
	m := re.FindStringSubmatch(xmlStr)
	if len(m) < 2 {
		t.Fatalf("missing <%s> in %s", tag, xmlStr)
	}
	return m[1]
}

func TestContactUpdateSetAppendDeleteAndIndexedFieldURI(t *testing.T) {
	ts := newTestServer(t)

	createOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<Items><t:Contact><t:DisplayName>Grace Hopper</t:DisplayName><t:JobTitle>Admiral</t:JobTitle>`+
		`<t:Body BodyType="Text">COBOL</t:Body></t:Contact></Items></CreateItem>`)
	cid := firstItemID(createOut)

	soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:SetItemField><t:IndexedFieldURI FieldURI="contacts:PhoneNumber" FieldIndex="MobilePhone"/><t:Contact><t:PhoneNumbers><t:Entry Key="MobilePhone">+15550101</t:Entry></t:PhoneNumbers></t:Contact></t:SetItemField>`+
		`<t:SetItemField><t:IndexedFieldURI FieldURI="contacts:EmailAddress" FieldIndex="EmailAddress2"/><t:Contact><t:EmailAddresses><t:Entry Key="EmailAddress2">grace@navy.mil</t:Entry></t:EmailAddresses></t:Contact></t:SetItemField>`+
		`<t:SetItemField><t:IndexedFieldURI FieldURI="contacts:PhysicalAddress:City" FieldIndex="Business"/><t:Contact><t:PhysicalAddresses><t:Entry Key="Business"><t:City>Arlington</t:City></t:Entry></t:PhysicalAddresses></t:Contact></t:SetItemField>`+
		`<t:SetItemField><t:IndexedFieldURI FieldURI="contacts:ImAddress" FieldIndex="ImAddress2"/><t:Contact><t:ImAddresses><t:Entry Key="ImAddress2">xmpp:grace@navy.mil</t:Entry></t:ImAddresses></t:Contact></t:SetItemField>`+
		`<t:AppendToItemField><t:FieldURI FieldURI="item:Body"/><t:Contact><t:Body BodyType="Text"> Pioneer</t:Body></t:Contact></t:AppendToItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)

	getOut := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantContains(t, "indexed mobile", getOut, `+15550101`)
	wantContains(t, "indexed email2", getOut, `grace@navy.mil`)
	wantContains(t, "indexed city", getOut, `Arlington`)
	wantContains(t, "indexed im2", getOut, `xmpp:grace@navy.mil`)
	wantContains(t, "appended body", getOut, `COBOL Pioneer`)

	soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:DeleteItemField><t:FieldURI FieldURI="contacts:JobTitle"/></t:DeleteItemField>`+
		`<t:DeleteItemField><t:IndexedFieldURI FieldURI="contacts:PhoneNumber" FieldIndex="MobilePhone"/></t:DeleteItemField>`+
		`<t:DeleteItemField><t:IndexedFieldURI FieldURI="contacts:EmailAddress" FieldIndex="EmailAddress2"/></t:DeleteItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)

	afterDel := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantNotContains(t, "deleted jobtitle", afterDel, `Admiral`)
	wantNotContains(t, "deleted mobile", afterDel, `+15550101`)
	wantNotContains(t, "deleted email2", afterDel, `Key="EmailAddress2"`)

	badAppend := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:AppendToItemField><t:FieldURI FieldURI="contacts:JobTitle"/><t:Contact><t:JobTitle>X</t:JobTitle></t:Contact></t:AppendToItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "non-body append error", badAppend, `ErrorInvalidPropertyAppend`)

	badRO := soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:SetItemField><t:FieldURI FieldURI="contacts:CompleteName"/><t:Contact><t:DisplayName>X</t:DisplayName></t:Contact></t:SetItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)
	wantContains(t, "readonly field error", badRO, `ErrorInvalidPropertySet`)
}

func TestContactFindItemIndexedRestrictionAndContactsView(t *testing.T) {
	ts := newTestServer(t)

	seed := []struct{ fileAs, phone, email, city, im string }{
		{"Alice Alpha", "+1001", "alice.a@example.org", "Izmir", "xmpp:a@example.org"},
		{"Bob Beta", "+1002", "bob.b@example.org", "Ankara", "xmpp:b@example.org"},
		{"Charlie Gamma", "+1003", "charlie.c@example.org", "Istanbul", ""},
	}
	for _, s := range seed {
		soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><Items><t:Contact>`+
			`<t:FileAs>`+s.fileAs+`</t:FileAs><t:DisplayName>`+s.fileAs+`</t:DisplayName>`+
			`<t:PhoneNumbers><t:Entry Key="BusinessPhone">`+s.phone+`</t:Entry></t:PhoneNumbers>`+
			`<t:EmailAddresses><t:Entry Key="EmailAddress1">`+s.email+`</t:Entry></t:EmailAddresses>`+
			`<t:PhysicalAddresses><t:Entry Key="Business"><t:City>`+s.city+`</t:City></t:Entry></t:PhysicalAddresses>`+
			func() string {
				if s.im == "" {
					return ""
				}
				return `<t:ImAddresses><t:Entry Key="ImAddress1">` + s.im + `</t:Entry></t:ImAddresses>`
			}()+
			`</t:Contact></Items></CreateItem>`)
	}

	viewOut := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<IndexedPageItemView MaxEntriesReturned="1" Offset="1" BasePoint="Beginning"/>`+
		`<ContactsView InitialName="B" FinalName="C"/>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "ContactsView total=2", viewOut, `TotalItemsInView="2"`)
	wantContains(t, "paged Charlie", viewOut, `Charlie Gamma`)
	wantNotContains(t, "Alice excluded", viewOut, `Alice Alpha`)

	phoneFind := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<Restriction><t:IsEqualTo><t:IndexedFieldURI FieldURI="contacts:PhoneNumber" FieldIndex="BusinessPhone"/>`+
		`<t:FieldURIOrConstant><t:Constant Value="+1002"/></t:FieldURIOrConstant></t:IsEqualTo></Restriction>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "indexed phone filter", phoneFind, `Bob Beta`)
	wantNotContains(t, "indexed phone excludes Alice", phoneFind, `Alice Alpha`)

	cityFind := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<Restriction><t:IsEqualTo><t:IndexedFieldURI FieldURI="contacts:PhysicalAddress:City" FieldIndex="Business"/>`+
		`<t:FieldURIOrConstant><t:Constant Value="Izmir"/></t:FieldURIOrConstant></t:IsEqualTo></Restriction>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "indexed city filter", cityFind, `Alice Alpha`)
	wantNotContains(t, "indexed city excludes Bob", cityFind, `Bob Beta`)

	imExists := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<Restriction><t:Exists><t:IndexedFieldURI FieldURI="contacts:ImAddress" FieldIndex="ImAddress1"/></t:Exists></Restriction>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "IM Exists total=2", imExists, `TotalItemsInView="2"`)
}

func TestContactPhotoLifecycleAndAttachmentSync(t *testing.T) {
	ts := newTestServer(t)
	rawPhoto := []byte("fake-jpeg-avatar-bytes")
	b64Photo := base64.StdEncoding.EncodeToString(rawPhoto)

	createOut := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<Items><t:Contact><t:DisplayName>Photo User</t:DisplayName><t:Photo>`+b64Photo+`</t:Photo></t:Contact></Items></CreateItem>`)
	cid := firstItemID(createOut)

	getAll := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantContains(t, "HasPicture true", getAll, `<HasPicture>true</HasPicture>`)
	wantContains(t, "Photo base64", getAll, b64Photo)

	getDefault := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantContains(t, "HasPicture on Default", getDefault, `<HasPicture>true</HasPicture>`)
	wantNotContains(t, "Photo omitted on Default", getDefault, `<Photo>`)

	soapOK(t, ts, `<UpdateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemChanges><t:ItemChange><t:ItemId Id="`+cid+`"/><t:Updates>`+
		`<t:DeleteItemField><t:FieldURI FieldURI="contacts:Photo"/></t:DeleteItemField>`+
		`</t:Updates></t:ItemChange></ItemChanges></UpdateItem>`)

	afterPhotoDel := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantNotContains(t, "HasPicture cleared", afterPhotoDel, `<HasPicture>true</HasPicture>`)

	attOut := soapOK(t, ts, `<CreateAttachment xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ParentItemId Id="`+cid+`"/><Attachments><t:FileAttachment>`+
		`<t:Name>ContactPicture.jpg</t:Name><t:IsContactPhoto>true</t:IsContactPhoto>`+
		`<t:Content>`+b64Photo+`</t:Content></t:FileAttachment></Attachments></CreateAttachment>`)
	attAfter, attOK := cutAfter(attOut, `AttachmentId Id="`)
	if !attOK {
		t.Fatalf("missing AttachmentId: %s", attOut)
	}
	attID, quoteOK := cutBefore(attAfter, `"`)
	if !quoteOK {
		t.Fatalf("unterminated AttachmentId: %s", attOut)
	}

	withAtt := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantContains(t, "IsContactPhoto sets HasPicture", withAtt, `<HasPicture>true</HasPicture>`)
	wantContains(t, "IsContactPhoto returns Photo", withAtt, b64Photo)

	soapOK(t, ts, `<DeleteAttachment xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<AttachmentIds><t:AttachmentId Id="`+attID+`"/></AttachmentIds></DeleteAttachment>`)

	afterAttDel := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+cid+`"/></ItemIds></GetItem>`)
	wantNotContains(t, "DeleteAttachment clears HasPicture", afterAttDel, `<HasPicture>true</HasPicture>`)
}

func TestContactDistributionListAndEmptyFolder(t *testing.T) {
	dir := provisionedDir(t)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open store", err)
	dlID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.DistList"},
			{Tag: mapi.PrSubject, Value: "Dev Team"},
			{Tag: mapi.PrDisplayName, Value: "Dev Team"},
			{Tag: mapi.PrBody, Value: `{"members":["alice@hermex.test","bob@hermex.test"]}`},
		},
	})
	mustNoErr(t, "seed DistList", err)
	mustCloseStore(t, st)

	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: dir}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	findOut := soapOK(t, ts, `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantContains(t, "FindItem DistList", findOut, `<DistributionList`)
	wantContains(t, "DistList member alice", findOut, `alice@hermex.test`)

	encodedDL := oxews.EncodeItemID(oxews.ItemID{FolderID: int64(mapi.PrivateFIDContacts), MessageID: dlID})
	getDL := soapOK(t, ts, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<ItemShape><t:BaseShape>AllProperties</t:BaseShape></ItemShape>`+
		`<ItemIds><t:ItemId Id="`+encodedDL+`"/></ItemIds></GetItem>`)
	wantContains(t, "GetItem DistList", getDL, `Dev Team`)
	wantContains(t, "GetItem DistList member bob", getDL, `bob@hermex.test`)

	soapOK(t, ts, `<EmptyFolder xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" DeleteType="HardDelete" DeleteSubFolders="false">`+
		`<FolderIds><t:DistinguishedFolderId Id="contacts"/></FolderIds></EmptyFolder>`)

	afterEmpty := soapOK(t, ts, `<GetFolder xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<FolderShape><t:BaseShape>AllProperties</t:BaseShape></FolderShape>`+
		`<FolderIds><t:DistinguishedFolderId Id="contacts"/></FolderIds></GetFolder>`)
	wantContains(t, "contacts empty after EmptyFolder", afterEmpty, `<TotalCount>0</TotalCount>`)
}

func TestContactHostileAndSecurityErrors(t *testing.T) {
	aliceDir := provisionedDir(t)
	bobDir := provisionedDir(t)
	st, err := objectstore.OpenExisting(bobDir)
	mustNoErr(t, "open bob store", err)
	bobCID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
			{Tag: mapi.PrSubject, Value: "Bob Secret Contact"},
		},
	})
	mustNoErr(t, "seed bob contact", err)
	mustCloseStore(t, st)

	accs := directory.StaticAccounts{
		testUser:          {Password: testPass, MailboxPath: aliceDir},
		"bob@hermex.test": {Password: testPass, MailboxPath: bobDir},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	defer ts.Close()

	wrongFolder := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<SavedItemFolderId><t:DistinguishedFolderId Id="inbox"/></SavedItemFolderId>`+
		`<Items><t:Contact><t:DisplayName>Wrong</t:DisplayName></t:Contact></Items></CreateItem>`)
	wantContains(t, "contact in inbox denied", wrongFolder, `ErrorCannotCreateContactInNonContactFolder`)

	badClass := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<Items><t:Contact><t:ItemClass>IPM.Note</t:ItemClass><t:DisplayName>Mismatch</t:DisplayName></t:Contact></Items></CreateItem>`)
	wantContains(t, "mismatched class denied", badClass, `ErrorObjectTypeChanged`)

	badPhone := soapOK(t, ts, `<CreateItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`">`+
		`<Items><t:Contact><t:DisplayName>BadPhone</t:DisplayName>`+
		`<t:PhoneNumbers><t:Entry Key="InvalidKey">123</t:Entry></t:PhoneNumbers></t:Contact></Items></CreateItem>`)
	wantContains(t, "bad phone key denied", badPhone, `ErrorInvalidPropertySet`)

	unauthStatus, unauthBody := soapUserOK(t, ts, "", "", `<FindItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`" Traversal="Shallow"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ParentFolderIds><t:DistinguishedFolderId Id="contacts"/></ParentFolderIds></FindItem>`)
	wantEq(t, "unauthenticated FindItem status", unauthStatus, http.StatusUnauthorized)
	wantEq(t, "unauthenticated FindItem empty or denied", strings.Contains(unauthBody, "Bob Secret"), false)

	foreignID := oxews.EncodeItemID(oxews.ItemID{Mailbox: "bob@hermex.test", FolderID: int64(mapi.PrivateFIDContacts), MessageID: bobCID})
	_, foreignOut := soapUserOK(t, ts, testUser, testPass, `<GetItem xmlns="`+nsMessages+`" xmlns:t="`+nsTypes+`"><ItemShape><t:BaseShape>Default</t:BaseShape></ItemShape><ItemIds><t:ItemId Id="`+foreignID+`"/></ItemIds></GetItem>`)
	wantNotContains(t, "foreign contact never leaked", foreignOut, `Bob Secret`)
}
