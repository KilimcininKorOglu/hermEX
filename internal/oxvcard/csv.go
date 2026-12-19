package oxvcard

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

var csvExportHeaders = []string{
	"First Name", "Middle Name", "Last Name", "Title", "Suffix",
	"Display Name", "Nickname", "File As",
	"E-mail Address", "E-mail 2 Address", "E-mail 3 Address",
	"Business Phone", "Mobile Phone", "Home Phone", "Business Fax", "Other Phone",
	"Company", "Department", "Job Title", "Profession", "Office Location",
	"Manager's Name", "Assistant's Name", "Spouse",
	"Home Street", "Home City", "Home State", "Home Postal Code", "Home Country",
	"Business Street", "Business City", "Business State", "Business Postal Code", "Business Country",
	"Other Street", "Other City", "Other State", "Other Postal Code", "Other Country",
	"Birthday", "Anniversary", "Web Page", "Personal Web Page", "IM Address",
	"Categories", "Billing Information", "Notes", "UID",
}

// ExportCSV renders individual contact messages as UTF-8 BOM + RFC 4180 CRLF CSV
// using Outlook-compatible column headers and CWE-1236 formula neutralization.
// Distribution lists are skipped because CSV represents individual contacts only.
func ExportCSV(msgs []*oxcmail.Message, opt Options) ([]byte, error) {
	named, err := namedTags(opt, false)
	if err != nil {
		return nil, err
	}
	uidTag, err := resolveOne(opt, nameVCardUID, mapi.PtUnicode, false)
	if err != nil {
		return nil, err
	}
	catTag, err := resolveOne(opt, mapi.NameKeywords, mapi.PtMvUnicode, false)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := buf.WriteString("\xEF\xBB\xBF"); err != nil {
		return nil, err
	}
	cw := csv.NewWriter(&buf)
	cw.UseCRLF = true
	if err := cw.Write(csvExportHeaders); err != nil {
		return nil, err
	}
	for _, msg := range msgs {
		if msg == nil || strings.EqualFold(getStr(&msg.Props, mapi.PrMessageClass), "IPM.DistList") {
			continue
		}
		if err := cw.Write(contactCSVRow(msg, named, uidTag, catTag)); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

func contactCSVRow(msg *oxcmail.Message, named map[mapi.PropertyName]mapi.PropTag, uidTag, catTag mapi.PropTag) []string {
	p := &msg.Props
	cells := []string{
		getStr(p, mapi.PrGivenName),
		getStr(p, mapi.PrMiddleName),
		getStr(p, mapi.PrSurname),
		getStr(p, mapi.PrDisplayNamePrefix),
		getStr(p, mapi.PrGeneration),
		displayNameOrEmail(p, named),
		getStr(p, mapi.PrNickname),
		namedStr(p, named, mapi.NameFileAs),
		namedStr(p, named, mapi.NameEmail1Address),
		namedStr(p, named, mapi.NameEmail2Address),
		namedStr(p, named, mapi.NameEmail3Address),
		getStr(p, mapi.PrBusinessTelephoneNumber),
		getStr(p, mapi.PrMobileTelephoneNumber),
		getStr(p, mapi.PrHomeTelephoneNumber),
		getStr(p, mapi.PrBusinessFaxNumber),
		getStr(p, mapi.PrOtherTelephoneNumber),
		getStr(p, mapi.PrCompanyName),
		getStr(p, mapi.PrDepartmentName),
		getStr(p, mapi.PrTitle),
		getStr(p, mapi.PrProfession),
		getStr(p, mapi.PrOfficeLocation),
		getStr(p, mapi.PrManagerName),
		getStr(p, mapi.PrAssistant),
		getStr(p, mapi.PrSpouseName),
		getStr(p, mapi.PrHomeAddressStreet),
		getStr(p, mapi.PrHomeAddressCity),
		getStr(p, mapi.PrHomeAddressStateOrProvince),
		getStr(p, mapi.PrHomeAddressPostalCode),
		getStr(p, mapi.PrHomeAddressCountry),
		namedStr(p, named, mapi.NameWorkAddressStreet),
		namedStr(p, named, mapi.NameWorkAddressCity),
		namedStr(p, named, mapi.NameWorkAddressState),
		namedStr(p, named, mapi.NameWorkAddressPostalCode),
		namedStr(p, named, mapi.NameWorkAddressCountry),
		getStr(p, mapi.PrOtherAddressStreet),
		getStr(p, mapi.PrOtherAddressCity),
		getStr(p, mapi.PrOtherAddressStateOrProvince),
		getStr(p, mapi.PrOtherAddressPostalCode),
		getStr(p, mapi.PrOtherAddressCountry),
		datePropStr(p, mapi.PrBirthday),
		datePropStr(p, mapi.PrWeddingAnniversary),
		getStr(p, mapi.PrBusinessHomePage),
		getStr(p, mapi.PrPersonalHomePage),
		namedStr(p, named, mapi.NameInstantMessagingAddress),
		categoriesString(p, catTag),
		namedStr(p, named, mapi.NameBilling),
		getStr(p, mapi.PrBody),
		getStr(p, uidTag),
	}
	for i := range cells {
		cells[i] = csvSafeCell(cells[i])
	}
	return cells
}

func displayNameOrEmail(p *mapi.PropertyValues, named map[mapi.PropertyName]mapi.PropTag) string {
	if fn := getStr(p, mapi.PrDisplayName); fn != "" {
		return fn
	}
	if fn := strings.TrimSpace(getStr(p, mapi.PrGivenName) + " " + getStr(p, mapi.PrSurname)); fn != "" {
		return fn
	}
	if em := namedStr(p, named, mapi.NameEmail1Address); em != "" {
		return em
	}
	return ""
}

func datePropStr(p *mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := p.Get(tag)
	if !ok {
		return ""
	}
	nt, ok := v.(uint64)
	if !ok || nt == 0 {
		return ""
	}
	return mapi.NTTimeToUnix(nt).UTC().Format("2006-01-02")
}

func categoriesString(p *mapi.PropertyValues, catTag mapi.PropTag) string {
	if catTag == 0 {
		return ""
	}
	v, ok := p.Get(catTag)
	if !ok {
		return ""
	}
	cats, ok := v.([]string)
	if !ok || len(cats) == 0 {
		return ""
	}
	return strings.Join(cats, "; ")
}

func csvSafeCell(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	default:
		return v
	}
}

func csvUnescapeSafeCell(v string) string {
	if len(v) >= 2 && v[0] == '\'' {
		switch v[1] {
		case '=', '+', '-', '@', '\t', '\r':
			return v[1:]
		}
	}
	return v
}

// ImportCSV parses Outlook, Google Contacts, or Turkish/generic contact CSVs
// (RFC 4180 comma or semicolon separated, optional UTF-8 BOM) into contact items.
func ImportCSV(raw []byte, opt Options) ([]ImportedItem, error) {
	records, err := readCSVRecords(raw)
	if err != nil {
		return nil, err
	}
	named, err := namedTags(opt, true)
	if err != nil {
		return nil, err
	}
	uidTag, err := resolveOne(opt, nameVCardUID, mapi.PtUnicode, true)
	if err != nil {
		return nil, err
	}
	headers := normalizedHeaders(records[0])
	out := make([]ImportedItem, 0, len(records)-1)
	for i, rec := range records[1:] {
		if isBlankCSVRecord(rec) {
			continue
		}
		out = append(out, importCSVRecord(i+2, headers, rec, opt, named, uidTag))
	}
	if len(out) == 0 {
		return nil, errors.New("oxvcard: csv contains no contact rows")
	}
	return out, nil
}

func readCSVRecords(raw []byte) ([][]string, error) {
	text := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("oxvcard: empty csv input")
	}
	cr := csv.NewReader(strings.NewReader(text))
	cr.Comma = detectCSVDelimiter(text)
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	var records [][]string
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("oxvcard: parse csv: %w", err)
		}
		records = append(records, rec)
	}
	if len(records) < 2 {
		return nil, errors.New("oxvcard: csv requires a header row and at least one contact row")
	}
	return records, nil
}

func detectCSVDelimiter(text string) rune {
	firstLine := text
	if nl := strings.IndexByte(text, '\n'); nl >= 0 {
		firstLine = text[:nl]
	}
	commas, semis := countUnquotedDelimiters(firstLine)
	if semis > commas {
		return ';'
	}
	return ','
}

func countUnquotedDelimiters(line string) (commas, semis int) {
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				commas++
			}
		case ';':
			if !inQuotes {
				semis++
			}
		}
	}
	return commas, semis
}

func isBlankCSVRecord(rec []string) bool {
	for _, cell := range rec {
		if strings.TrimSpace(cell) != "" {
			return false
		}
	}
	return true
}

func normalizedHeaders(hdr []string) []string {
	out := make([]string, len(hdr))
	for i, h := range hdr {
		out[i] = normalizeCSVHeader(h)
	}
	return out
}

func normalizeCSVHeader(raw string) string {
	replacer := strings.NewReplacer(
		"ğ", "g", "Ğ", "g",
		"ü", "u", "Ü", "u",
		"ş", "s", "Ş", "s",
		"ı", "i", "İ", "i",
		"ö", "o", "Ö", "o",
		"ç", "c", "Ç", "c",
	)
	folded := strings.ToLower(replacer.Replace(strings.TrimSpace(raw)))
	var b []byte
	for _, r := range folded {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b = utf8.AppendRune(b, r)
		}
	}
	return string(b)
}

type csvContactData struct {
	prefix, firstName, middleName, lastName, suffix string
	displayName, nickname, fileAs                   string
	email, email2, email3                           string
	workPhone, mobilePhone, homePhone               string
	businessFax, otherPhone                         string
	company, department, jobTitle, profession       string
	office, manager, assistant, spouse              string
	homeStreet, homeCity, homeState, homePostal     string
	homeCountry                                     string
	workStreet, workCity, workState, workPostal     string
	workCountry                                     string
	otherStreet, otherCity, otherState, otherPostal string
	otherCountry                                    string
	birthday, anniversary, webPage, personalWebPage string
	imAddress, categories, billing, notes, uid      string
}

func importCSVRecord(rowNum int, headers, rec []string, opt Options, named map[mapi.PropertyName]mapi.PropTag, uidTag mapi.PropTag) ImportedItem {
	vals := collectNormalizedRow(headers, rec)
	data := mapCSVRow(vals)
	if !resolveCSVDisplayName(&data) {
		return ImportedItem{Index: rowNum, Error: fmt.Sprintf("row %d: missing contact name or email", rowNum)}
	}
	msg := buildMessageFromCSV(&data, opt, named, uidTag)
	return ImportedItem{
		Index:       rowNum,
		Message:     msg,
		ExplicitUID: strings.TrimSpace(data.uid),
	}
}

func collectNormalizedRow(headers, rec []string) map[string]string {
	vals := make(map[string]string, len(headers))
	for i, key := range headers {
		if key == "" || i >= len(rec) {
			continue
		}
		v := strings.TrimSpace(csvUnescapeSafeCell(rec[i]))
		if v == "" {
			continue
		}
		if vals[key] == "" {
			vals[key] = v
		}
	}
	return vals
}

func firstCSVVal(vals map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := vals[k]; v != "" {
			return v
		}
	}
	return ""
}

func mapCSVRow(vals map[string]string) csvContactData {
	d := csvContactData{}
	mapCSVIdentity(vals, &d)
	mapCSVOrgAndPoints(vals, &d)
	mapCSVAddresses(vals, &d)
	mapCSVGoogleTyped(vals, &d)
	return d
}

func mapCSVIdentity(vals map[string]string, d *csvContactData) {
	d.prefix = firstCSVVal(vals, "title", "nameprefix", "honorificprefix", "unvani", "hitap", "onad", "prefix")
	d.firstName = firstCSVVal(vals, "firstname", "givenname", "ad", "adi", "isim")
	d.middleName = firstCSVVal(vals, "middlename", "additionalname", "ikinciad", "ortanciad")
	d.lastName = firstCSVVal(vals, "lastname", "familyname", "surname", "soyad", "soyadi")
	d.suffix = firstCSVVal(vals, "suffix", "namesuffix", "generation", "sonek")
	d.displayName = firstCSVVal(vals, "displayname", "fullname", "name", "fn", "gorunenad", "tamad", "adsoyad", "kisiadi")
	d.nickname = firstCSVVal(vals, "nickname", "takmaad", "rumuz")
	d.fileAs = firstCSVVal(vals, "fileas", "dosyaadi", "farklikaydet")
	d.email = firstCSVVal(vals, "emailaddress", "email", "email1address", "primaryemail", "eposta", "epostaadresi", "mail")
	d.email2 = firstCSVVal(vals, "email2address", "email2", "eposta2", "eposta2adresi")
	d.email3 = firstCSVVal(vals, "email3address", "email3", "eposta3", "eposta3adresi")
}

func mapCSVOrgAndPoints(vals map[string]string, d *csvContactData) {
	d.workPhone = firstCSVVal(vals, "businessphone", "workphone", "phone", "businesstelephone", "istelefonu", "telefon")
	d.mobilePhone = firstCSVVal(vals, "mobilephone", "cellphone", "mobile", "ceptelefonu", "ceptelefon")
	d.homePhone = firstCSVVal(vals, "homephone", "hometelephone", "evtelefonu", "evtelefon")
	d.businessFax = firstCSVVal(vals, "businessfax", "fax", "isfaksi", "faks")
	d.otherPhone = firstCSVVal(vals, "otherphone", "digertelefon")
	d.company = firstCSVVal(vals, "company", "organization", "organization1name", "organizationname", "sirket", "kurum")
	d.department = firstCSVVal(vals, "department", "organization1department", "organizationdepartment", "departman", "bolum")
	d.jobTitle = firstCSVVal(vals, "jobtitle", "organization1title", "organizationtitle", "unvan", "gorev", "pozisyon")
	d.profession = firstCSVVal(vals, "profession", "role", "meslek")
	d.office = firstCSVVal(vals, "officelocation", "office", "ofis", "ofiskonumu")
	d.manager = firstCSVVal(vals, "managersname", "manager", "yonetici")
	d.assistant = firstCSVVal(vals, "assistantsname", "assistant", "asistan")
	d.spouse = firstCSVVal(vals, "spouse", "es", "esi")
	d.birthday = firstCSVVal(vals, "birthday", "bday", "dogumgunu", "dogumtarihi")
	d.anniversary = firstCSVVal(vals, "anniversary", "yildonumu", "evlilikyildonumu")
	d.webPage = firstCSVVal(vals, "webpage", "website", "websayfasi", "iswebsayfasi")
	d.personalWebPage = firstCSVVal(vals, "personalwebpage", "kisiselwebsayfasi")
	d.imAddress = firstCSVVal(vals, "imaddress", "impp", "imadresi")
	d.categories = firstCSVVal(vals, "categories", "groupmembership", "kategoriler")
	d.billing = firstCSVVal(vals, "billinginformation", "billing", "faturalandirmabilgisi", "faturalama")
	d.notes = firstCSVVal(vals, "notes", "note", "notlar", "aciklama")
	d.uid = firstCSVVal(vals, "uid")
}

func mapCSVAddresses(vals map[string]string, d *csvContactData) {
	d.homeStreet = firstCSVVal(vals, "homestreet", "homestreet1", "evsokagi", "evsokak", "evadresi")
	d.homeCity = firstCSVVal(vals, "homecity", "evsehri", "evsehir")
	d.homeState = firstCSVVal(vals, "homestate", "homeprovince", "eveyaleti", "evilce", "evbolgesi")
	d.homePostal = firstCSVVal(vals, "homepostalcode", "homezip", "evpostakodu")
	d.homeCountry = firstCSVVal(vals, "homecountry", "homecountryregion", "evulke", "evulkesi")
	d.workStreet = firstCSVVal(vals, "businessstreet", "workstreet", "issokagi", "issokak", "isadresi")
	d.workCity = firstCSVVal(vals, "businesscity", "workcity", "issehri", "issehir")
	d.workState = firstCSVVal(vals, "businessstate", "workstate", "iseyaleti", "isilce", "isbolgesi")
	d.workPostal = firstCSVVal(vals, "businesspostalcode", "workpostalcode", "ispostakodu")
	d.workCountry = firstCSVVal(vals, "businesscountry", "businesscountryregion", "workcountry", "isulke", "isulkesi")
	d.otherStreet = firstCSVVal(vals, "otherstreet", "digersokak", "digeradres")
	d.otherCity = firstCSVVal(vals, "othercity", "digersehir")
	d.otherState = firstCSVVal(vals, "otherstate", "digereyalet")
	d.otherPostal = firstCSVVal(vals, "otherpostalcode", "digerpostakodu")
	d.otherCountry = firstCSVVal(vals, "othercountry", "othercountryregion", "digerulke")
}

func mapCSVGoogleTyped(vals map[string]string, d *csvContactData) {
	for i := 1; i <= 3; i++ {
		if addr := vals[fmt.Sprintf("email%dvalue", i)]; addr != "" {
			assignEmailSlot(d, addr)
		}
	}
	for i := 1; i <= 4; i++ {
		val := vals[fmt.Sprintf("phone%dvalue", i)]
		if val == "" {
			continue
		}
		assignTypedPhone(d, vals[fmt.Sprintf("phone%dtype", i)], val)
	}
	for i := 1; i <= 2; i++ {
		mapGoogleAddressSlot(vals, d, i)
	}
	if w := firstCSVVal(vals, "website1value"); w != "" && d.webPage == "" {
		d.webPage = w
	}
}

func assignEmailSlot(d *csvContactData, addr string) {
	switch {
	case d.email == "":
		d.email = addr
	case d.email2 == "" && !strings.EqualFold(d.email, addr):
		d.email2 = addr
	case d.email3 == "" && !strings.EqualFold(d.email, addr) && !strings.EqualFold(d.email2, addr):
		d.email3 = addr
	}
}

func assignTypedPhone(d *csvContactData, typ, val string) {
	low := strings.ToLower(typ)
	switch {
	case strings.Contains(low, "mobile") || strings.Contains(low, "cell") || strings.Contains(low, "cep"):
		setIfEmpty(&d.mobilePhone, val)
	case strings.Contains(low, "home") || strings.Contains(low, "ev"):
		setIfEmpty(&d.homePhone, val)
	case strings.Contains(low, "fax") || strings.Contains(low, "faks"):
		setIfEmpty(&d.businessFax, val)
	case strings.Contains(low, "work") || strings.Contains(low, "business"):
		setIfEmpty(&d.workPhone, val)
	default:
		fillFirstPhoneSlot(d, val)
	}
}

func fillFirstPhoneSlot(d *csvContactData, val string) {
	for _, slot := range []*string{&d.workPhone, &d.mobilePhone, &d.homePhone, &d.otherPhone} {
		if *slot == "" {
			*slot = val
			return
		}
	}
}

func mapGoogleAddressSlot(vals map[string]string, d *csvContactData, slot int) {
	prefix := fmt.Sprintf("address%d", slot)
	street := firstCSVVal(vals, prefix+"street", prefix+"formatted")
	city := vals[prefix+"city"]
	state := firstCSVVal(vals, prefix+"region", prefix+"state")
	postal := vals[prefix+"postalcode"]
	country := vals[prefix+"country"]
	if street == "" && city == "" && state == "" && postal == "" && country == "" {
		return
	}
	typ := strings.ToLower(vals[prefix+"type"])
	switch {
	case strings.Contains(typ, "work") || strings.Contains(typ, "business"):
		assignAddrBlock(&d.workStreet, &d.workCity, &d.workState, &d.workPostal, &d.workCountry, street, city, state, postal, country)
	case strings.Contains(typ, "other"):
		assignAddrBlock(&d.otherStreet, &d.otherCity, &d.otherState, &d.otherPostal, &d.otherCountry, street, city, state, postal, country)
	default:
		assignAddrBlock(&d.homeStreet, &d.homeCity, &d.homeState, &d.homePostal, &d.homeCountry, street, city, state, postal, country)
	}
}

func assignAddrBlock(stDst, ctDst, rgDst, pcDst, coDst *string, street, city, state, postal, country string) {
	setIfEmpty(stDst, street)
	setIfEmpty(ctDst, city)
	setIfEmpty(rgDst, state)
	setIfEmpty(pcDst, postal)
	setIfEmpty(coDst, country)
}

func setIfEmpty(dst *string, val string) {
	if *dst == "" && val != "" {
		*dst = val
	}
}

func resolveCSVDisplayName(d *csvContactData) bool {
	if d.displayName != "" {
		return true
	}
	full := strings.TrimSpace(d.firstName + " " + d.middleName + " " + d.lastName)
	full = strings.Join(strings.Fields(full), " ")
	if full != "" {
		d.displayName = full
		return true
	}
	if d.email != "" {
		d.displayName = d.email
		return true
	}
	if d.company != "" {
		d.displayName = d.company
		return true
	}
	return false
}

func buildMessageFromCSV(d *csvContactData, opt Options, named map[mapi.PropertyName]mapi.PropTag, uidTag mapi.PropTag) *oxcmail.Message {
	msg := &oxcmail.Message{}
	p := &msg.Props
	p.Set(mapi.PrMessageClass, "IPM.Contact")
	setCSVIdentityAndOrgProps(p, d, named)
	setCSVPhoneAndAddressProps(p, d, named)
	setCSVExtrasAndCats(p, d, opt, named, uidTag)
	return msg
}

func setCSVIdentityAndOrgProps(p *mapi.PropertyValues, d *csvContactData, named map[mapi.PropertyName]mapi.PropTag) {
	setIf(p, mapi.PrDisplayName, d.displayName)
	setIf(p, mapi.PrGivenName, d.firstName)
	setIf(p, mapi.PrMiddleName, d.middleName)
	setIf(p, mapi.PrSurname, d.lastName)
	setIf(p, mapi.PrDisplayNamePrefix, d.prefix)
	setIf(p, mapi.PrGeneration, d.suffix)
	setIf(p, mapi.PrNickname, d.nickname)
	setNamed(p, named, mapi.NameFileAs, d.fileAs)
	for i, em := range []string{d.email, d.email2, d.email3} {
		if em == "" {
			continue
		}
		setNamed(p, named, emailSlot[i][0], em)
		setNamed(p, named, emailSlot[i][1], d.displayName)
		setNamed(p, named, emailSlot[i][2], "SMTP")
	}
	setIf(p, mapi.PrCompanyName, d.company)
	setIf(p, mapi.PrDepartmentName, d.department)
	setIf(p, mapi.PrTitle, d.jobTitle)
	setIf(p, mapi.PrProfession, d.profession)
	setIf(p, mapi.PrOfficeLocation, d.office)
	setIf(p, mapi.PrManagerName, d.manager)
	setIf(p, mapi.PrAssistant, d.assistant)
	setIf(p, mapi.PrSpouseName, d.spouse)
}

func setCSVPhoneAndAddressProps(p *mapi.PropertyValues, d *csvContactData, named map[mapi.PropertyName]mapi.PropTag) {
	setIf(p, mapi.PrBusinessTelephoneNumber, d.workPhone)
	setIf(p, mapi.PrMobileTelephoneNumber, d.mobilePhone)
	setIf(p, mapi.PrHomeTelephoneNumber, d.homePhone)
	setIf(p, mapi.PrBusinessFaxNumber, d.businessFax)
	setIf(p, mapi.PrOtherTelephoneNumber, d.otherPhone)
	setIf(p, mapi.PrHomeAddressStreet, d.homeStreet)
	setIf(p, mapi.PrHomeAddressCity, d.homeCity)
	setIf(p, mapi.PrHomeAddressStateOrProvince, d.homeState)
	setIf(p, mapi.PrHomeAddressPostalCode, d.homePostal)
	setIf(p, mapi.PrHomeAddressCountry, d.homeCountry)
	setNamed(p, named, mapi.NameWorkAddressStreet, d.workStreet)
	setNamed(p, named, mapi.NameWorkAddressCity, d.workCity)
	setNamed(p, named, mapi.NameWorkAddressState, d.workState)
	setNamed(p, named, mapi.NameWorkAddressPostalCode, d.workPostal)
	setNamed(p, named, mapi.NameWorkAddressCountry, d.workCountry)
	setIf(p, mapi.PrOtherAddressStreet, d.otherStreet)
	setIf(p, mapi.PrOtherAddressCity, d.otherCity)
	setIf(p, mapi.PrOtherAddressStateOrProvince, d.otherState)
	setIf(p, mapi.PrOtherAddressPostalCode, d.otherPostal)
	setIf(p, mapi.PrOtherAddressCountry, d.otherCountry)
}

func setCSVExtrasAndCats(p *mapi.PropertyValues, d *csvContactData, opt Options, named map[mapi.PropertyName]mapi.PropTag, uidTag mapi.PropTag) {
	if nt, ok := parseBirthday(d.birthday); ok {
		p.Set(mapi.PrBirthday, nt)
	}
	if nt, ok := parseBirthday(d.anniversary); ok {
		p.Set(mapi.PrWeddingAnniversary, nt)
	}
	setIf(p, mapi.PrBusinessHomePage, d.webPage)
	setIf(p, mapi.PrPersonalHomePage, d.personalWebPage)
	setNamed(p, named, mapi.NameInstantMessagingAddress, d.imAddress)
	setNamed(p, named, mapi.NameBilling, d.billing)
	setIf(p, mapi.PrBody, d.notes)
	if uidTag != 0 && d.uid != "" {
		p.Set(uidTag, d.uid)
	}
	if cats := splitCSVCategories(d.categories); len(cats) > 0 {
		if tag, err := resolveOne(opt, mapi.NameKeywords, mapi.PtMvUnicode, true); err == nil && tag != 0 {
			p.Set(tag, cats)
		}
	}
}

func splitCSVCategories(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	sep := ','
	if strings.ContainsRune(raw, ';') {
		sep = ';'
	}
	var out []string
	for part := range strings.SplitSeq(raw, string(sep)) {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}
