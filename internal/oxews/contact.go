package oxews

import (
	"encoding/xml"
	"strings"
)

// Stored contact and personal distribution list message classes.
const (
	ContactClass  = "IPM.Contact"
	DistListClass = "IPM.DistList"
)

// MimeContent is the EWS <t:MimeContent> element ([MS-OXWSCORE] 2.2.4.28).
// It always serializes as the first child of ItemType before <t:ItemId>.
type MimeContent struct {
	CharacterSet string `xml:"CharacterSet,attr,omitempty"`
	Content      string `xml:",chardata"`
}

// Contact is the EWS <t:Contact> element ([MS-OXWSCONT] ContactItemType).
// Field order strictly follows the Types.xsd sequence: ItemType fields first,
// followed by ContactItemType extension elements.
type Contact struct {
	XMLName            xml.Name           `xml:"http://schemas.microsoft.com/exchange/services/2006/types Contact"`
	MimeContent        *MimeContent       `xml:"MimeContent,omitempty"`
	ItemID             ItemIDElem         `xml:"ItemId"`
	ParentFolderID     *FolderID          `xml:"ParentFolderId,omitempty"`
	ItemClass          string             `xml:"ItemClass,omitempty"`
	Subject            string             `xml:"Subject,omitempty"`
	Sensitivity        string             `xml:"Sensitivity,omitempty"`
	Body               *Body              `xml:"Body,omitempty"`
	Attachments        *AttachmentList    `xml:"Attachments,omitempty"`
	Categories         *Categories        `xml:"Categories,omitempty"`
	Importance         string             `xml:"Importance,omitempty"`
	HasAttachments     bool               `xml:"HasAttachments"`
	ExtendedProperties []ExtendedProperty `xml:"ExtendedProperty"`
	PolicyTag          *RetentionTagType  `xml:"PolicyTag,omitempty"`
	ArchiveTag         *RetentionTagType  `xml:"ArchiveTag,omitempty"`
	RetentionDate      string             `xml:"RetentionDate,omitempty"`

	FileAs             string             `xml:"FileAs,omitempty"`
	FileAsMapping      string             `xml:"FileAsMapping,omitempty"`
	DisplayName        string             `xml:"DisplayName,omitempty"`
	GivenName          string             `xml:"GivenName,omitempty"`
	Initials           string             `xml:"Initials,omitempty"`
	MiddleName         string             `xml:"MiddleName,omitempty"`
	Nickname           string             `xml:"Nickname,omitempty"`
	CompleteName       *CompleteName      `xml:"CompleteName,omitempty"`
	CompanyName        string             `xml:"CompanyName,omitempty"`
	EmailAddresses     *EmailDictionary   `xml:"EmailAddresses,omitempty"`
	PhysicalAddresses  *AddressDictionary `xml:"PhysicalAddresses,omitempty"`
	PhoneNumbers       *PhoneDictionary   `xml:"PhoneNumbers,omitempty"`
	AssistantName      string             `xml:"AssistantName,omitempty"`
	Birthday           string             `xml:"Birthday,omitempty"`
	BusinessHomePage   string             `xml:"BusinessHomePage,omitempty"`
	Children           *StringArray       `xml:"Children,omitempty"`
	ContactSource      string             `xml:"ContactSource,omitempty"`
	Department         string             `xml:"Department,omitempty"`
	Generation         string             `xml:"Generation,omitempty"`
	ImAddresses        *ImDictionary      `xml:"ImAddresses,omitempty"`
	JobTitle           string             `xml:"JobTitle,omitempty"`
	Manager            string             `xml:"Manager,omitempty"`
	Mileage            string             `xml:"Mileage,omitempty"`
	OfficeLocation     string             `xml:"OfficeLocation,omitempty"`
	PostalAddressIndex string             `xml:"PostalAddressIndex,omitempty"`
	Profession         string             `xml:"Profession,omitempty"`
	SpouseName         string             `xml:"SpouseName,omitempty"`
	Surname            string             `xml:"Surname,omitempty"`
	WeddingAnniversary string             `xml:"WeddingAnniversary,omitempty"`
	HasPicture         bool               `xml:"HasPicture,omitempty"`
	PhoneticFirstName  string             `xml:"PhoneticFirstName,omitempty"`
	PhoneticLastName   string             `xml:"PhoneticLastName,omitempty"`
	Notes              string             `xml:"Notes,omitempty"`
	Photo              string             `xml:"Photo,omitempty"`
}

// StringArray holds <t:String> elements (e.g., <t:Children>).
type StringArray struct {
	String []string `xml:"String"`
}

// CompleteName is the read-only <t:CompleteName> element ([MS-OXWSCONT] 3.1.4.1.1.5).
type CompleteName struct {
	Title         string `xml:"Title,omitempty"`
	FirstName     string `xml:"FirstName,omitempty"`
	MiddleName    string `xml:"MiddleName,omitempty"`
	LastName      string `xml:"LastName,omitempty"`
	Suffix        string `xml:"Suffix,omitempty"`
	Initials      string `xml:"Initials,omitempty"`
	FullName      string `xml:"FullName,omitempty"`
	Nickname      string `xml:"Nickname,omitempty"`
	YomiFirstName string `xml:"YomiFirstName,omitempty"`
	YomiLastName  string `xml:"YomiLastName,omitempty"`
}

// EmailDictionary is <t:EmailAddresses>.
type EmailDictionary struct {
	Entries []EmailEntry `xml:"Entry"`
}

// EmailEntry is one <t:Entry> of <t:EmailAddresses>.
type EmailEntry struct {
	Key         string `xml:"Key,attr"`
	Name        string `xml:"Name,attr,omitempty"`
	RoutingType string `xml:"RoutingType,attr,omitempty"`
	MailboxType string `xml:"MailboxType,attr,omitempty"`
	Value       string `xml:",chardata"`
}

// AddressDictionary is <t:PhysicalAddresses>.
type AddressDictionary struct {
	Entries []AddressEntry `xml:"Entry"`
}

// AddressEntry is one <t:Entry> of <t:PhysicalAddresses> with XSD field order.
type AddressEntry struct {
	Key             string `xml:"Key,attr"`
	Street          string `xml:"Street,omitempty"`
	City            string `xml:"City,omitempty"`
	State           string `xml:"State,omitempty"`
	CountryOrRegion string `xml:"CountryOrRegion,omitempty"`
	PostalCode      string `xml:"PostalCode,omitempty"`
}

// PhoneDictionary is <t:PhoneNumbers>.
type PhoneDictionary struct {
	Entries []PhoneEntry `xml:"Entry"`
}

// PhoneEntry is one <t:Entry> of <t:PhoneNumbers>.
type PhoneEntry struct {
	Key   string `xml:"Key,attr"`
	Value string `xml:",chardata"`
}

// ImDictionary is <t:ImAddresses>.
type ImDictionary struct {
	Entries []ImEntry `xml:"Entry"`
}

// ImEntry is one <t:Entry> of <t:ImAddresses>.
type ImEntry struct {
	Key   string `xml:"Key,attr"`
	Value string `xml:",chardata"`
}

// DistributionList is the EWS <t:DistributionList> element ([MS-OXWSDLIST]).
type DistributionList struct {
	XMLName            xml.Name           `xml:"http://schemas.microsoft.com/exchange/services/2006/types DistributionList"`
	MimeContent        *MimeContent       `xml:"MimeContent,omitempty"`
	ItemID             ItemIDElem         `xml:"ItemId"`
	ItemClass          string             `xml:"ItemClass,omitempty"`
	Subject            string             `xml:"Subject,omitempty"`
	ExtendedProperties []ExtendedProperty `xml:"ExtendedProperty"`
	DisplayName        string             `xml:"DisplayName,omitempty"`
	Members            *DLMemberList      `xml:"Members,omitempty"`
}

// DLMemberList is <t:Members> on a DistributionList.
type DLMemberList struct {
	Member []DLMember `xml:"Member"`
}

// DLMember is one <t:Member> element on a DistributionList.
type DLMember struct {
	Mailbox DLMailbox `xml:"Mailbox"`
}

// DLMailbox is <t:Mailbox> inside a DistributionList <t:Member>.
type DLMailbox struct {
	Name         string `xml:"Name,omitempty"`
	EmailAddress string `xml:"EmailAddress,omitempty"`
	RoutingType  string `xml:"RoutingType,omitempty"`
	MailboxType  string `xml:"MailboxType,omitempty"`
}

// ContactMeta holds the extracted MAPI contact fields ready for rendering.
type ContactMeta struct {
	Subject            string
	Body               string
	BodyHTML           bool
	Categories         []string
	Importance         *int32
	Sensitivity        *int32
	Attachments        *AttachmentList
	FileAs             string
	FileAsMapping      string
	DisplayName        string
	GivenName          string
	Initials           string
	MiddleName         string
	Nickname           string
	TitlePrefix        string
	Generation         string
	CompanyName        string
	Department         string
	JobTitle           string
	Manager            string
	AssistantName      string
	OfficeLocation     string
	Profession         string
	SpouseName         string
	Surname            string
	Birthday           string
	WeddingAnniversary string
	BusinessHomePage   string
	Children           []string
	Mileage            string
	PostalAddressIndex string
	HasPicture         bool
	PhoneticFirstName  string
	PhoneticLastName   string
	PhotoBase64        string
	Emails             []EmailEntry
	Addresses          []AddressEntry
	Phones             []PhoneEntry
	IMs                []ImEntry
}

// BuildContact renders a <t:Contact> from ContactMeta and ItemMeta.
func BuildContact(meta ItemMeta, c ContactMeta) Contact {
	class := meta.ItemClass
	if class == "" {
		class = ContactClass
	}
	out := Contact{
		ItemID:             ItemIDElem{ID: meta.ItemID, ChangeKey: meta.ChangeKey},
		ItemClass:          class,
		Subject:            c.Subject,
		Attachments:        c.Attachments,
		HasAttachments:     meta.HasAttachments,
		PolicyTag:          meta.PolicyTag,
		ArchiveTag:         meta.ArchiveTag,
		RetentionDate:      meta.RetentionDate,
		FileAs:             c.FileAs,
		FileAsMapping:      c.FileAsMapping,
		DisplayName:        c.DisplayName,
		GivenName:          c.GivenName,
		Initials:           c.Initials,
		MiddleName:         c.MiddleName,
		Nickname:           c.Nickname,
		CompleteName:       buildCompleteName(c),
		CompanyName:        c.CompanyName,
		AssistantName:      c.AssistantName,
		Birthday:           c.Birthday,
		BusinessHomePage:   c.BusinessHomePage,
		ContactSource:      "Store",
		Department:         c.Department,
		Generation:         c.Generation,
		JobTitle:           c.JobTitle,
		Manager:            c.Manager,
		Mileage:            c.Mileage,
		OfficeLocation:     c.OfficeLocation,
		PostalAddressIndex: c.PostalAddressIndex,
		Profession:         c.Profession,
		SpouseName:         c.SpouseName,
		Surname:            c.Surname,
		WeddingAnniversary: c.WeddingAnniversary,
		HasPicture:         c.HasPicture,
		PhoneticFirstName:  c.PhoneticFirstName,
		PhoneticLastName:   c.PhoneticLastName,
		Photo:              c.PhotoBase64,
	}
	applyContactItemProps(&out, c)
	applyContactCollections(&out, c)
	return out
}

func applyContactItemProps(out *Contact, c ContactMeta) {
	if c.Importance != nil {
		out.Importance = importanceName(*c.Importance)
	}
	if c.Sensitivity != nil {
		out.Sensitivity = sensitivityName(*c.Sensitivity)
	}
	if c.Body != "" {
		bType := "Text"
		if c.BodyHTML {
			bType = "HTML"
		}
		out.Body = &Body{BodyType: bType, Content: c.Body}
	}
	if len(c.Categories) > 0 {
		out.Categories = &Categories{String: c.Categories}
	}
}

func applyContactCollections(out *Contact, c ContactMeta) {
	if len(c.Children) > 0 {
		out.Children = &StringArray{String: c.Children}
	}
	if len(c.Emails) > 0 {
		out.EmailAddresses = &EmailDictionary{Entries: c.Emails}
	}
	if len(c.Addresses) > 0 {
		out.PhysicalAddresses = &AddressDictionary{Entries: c.Addresses}
	}
	if len(c.Phones) > 0 {
		out.PhoneNumbers = &PhoneDictionary{Entries: c.Phones}
	}
	if len(c.IMs) > 0 {
		out.ImAddresses = &ImDictionary{Entries: c.IMs}
	}
}

func buildCompleteName(c ContactMeta) *CompleteName {
	cn := CompleteName{
		Title:         c.TitlePrefix,
		FirstName:     c.GivenName,
		MiddleName:    c.MiddleName,
		LastName:      c.Surname,
		Suffix:        c.Generation,
		Initials:      c.Initials,
		FullName:      c.DisplayName,
		Nickname:      c.Nickname,
		YomiFirstName: c.PhoneticFirstName,
		YomiLastName:  c.PhoneticLastName,
	}
	if cn == (CompleteName{}) {
		return nil
	}
	return &cn
}

// BuildDistributionList renders an <t:DistributionList> for IPM.DistList items.
func BuildDistributionList(meta ItemMeta, displayName string, members []DLMember) DistributionList {
	out := DistributionList{
		ItemID:      ItemIDElem{ID: meta.ItemID, ChangeKey: meta.ChangeKey},
		ItemClass:   DistListClass,
		Subject:     displayName,
		DisplayName: displayName,
	}
	if len(members) > 0 {
		out.Members = &DLMemberList{Member: members}
	}
	return out
}

// fileAsMappings pairs MAPI PidLidFileUnderId (uint32) values with EWS
// FileAsMappingType names ([MS-OXOCNTC] 2.2.1.1.12, [MS-OXWSCONT] 3.1.4.1.2.4).
var fileAsMappings = []struct {
	id   uint32
	name string
}{
	{0xFFFFFFFF, "None"},
	{0x00008017, "LastCommaFirst"},
	{0x00008037, "FirstSpaceLast"},
	{0x00003A16, "Company"},
	{0x00008019, "LastCommaFirstCompany"},
	{0x00008032, "CompanyLastFirst"},
	{0x00008030, "LastFirst"},
	{0x00008034, "LastFirstCompany"},
	{0x00008018, "CompanyLastCommaFirst"},
	{0x00008036, "LastFirstSuffix"},
	{0x00008035, "LastSpaceFirstCompany"},
	{0x00008033, "CompanyLastSpaceFirst"},
	{0x00008031, "LastSpaceFirst"},
	{0x00003001, "DisplayName"},
	{0x00003A06, "FirstName"},
	{0x00008038, "LastFirstMiddleSuffix"},
	{0x00003A11, "LastName"},
	{0x00000000, "Empty"},
}

// FileAsMappingName converts a PidLidFileUnderId int32 to its EWS name, "" if unknown.
func FileAsMappingName(v int32) string {
	// #nosec G115 -- signed/unsigned view of the 32-bit PidLidFileUnderId code
	u := uint32(v)
	for _, m := range fileAsMappings {
		if m.id == u {
			return m.name
		}
	}
	return ""
}

// ParseFileAsMapping converts an EWS FileAsMappingType name to its PidLidFileUnderId int32.
func ParseFileAsMapping(name string) (int32, bool) {
	trimmed := strings.TrimSpace(name)
	for _, m := range fileAsMappings {
		if m.name == trimmed {
			// #nosec G115 -- signed/unsigned view of the 32-bit PidLidFileUnderId code
			return int32(m.id), true
		}
	}
	return 0, false
}

// PostalAddressIndexName converts PidLidPostalAddressId (0..3) to EWS PhysicalAddressIndexType.
func PostalAddressIndexName(v int32) string {
	switch v {
	case 0:
		return "None"
	case 1:
		return "Home"
	case 2:
		return "Business"
	case 3:
		return "Other"
	default:
		return ""
	}
}

// ParsePostalAddressIndex converts EWS PhysicalAddressIndexType to PidLidPostalAddressId.
func ParsePostalAddressIndex(name string) (int32, bool) {
	switch strings.TrimSpace(name) {
	case "None":
		return 0, true
	case "Home":
		return 1, true
	case "Business":
		return 2, true
	case "Other":
		return 3, true
	default:
		return 0, false
	}
}
