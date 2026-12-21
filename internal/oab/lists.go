package oab

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// ListSpec describes one OAL container published inside every tenant's OAB.
type ListSpec struct {
	Key      string
	Name     string
	IsGAL    bool
	DispType int
}

// AddressListSpecs enumerates the 6 address lists matching internal/nspi/addresslists.go.
var AddressListSpecs = []ListSpec{
	{Key: "gal", Name: `\Global Address List`, IsGAL: true, DispType: -1},
	{Key: "users", Name: `\All Users`, DispType: 0},
	{Key: "distlists", Name: `\All Distribution Lists`, DispType: 1},
	{Key: "contacts", Name: `\All Contacts`, DispType: 6},
	{Key: "rooms", Name: `\All Rooms`, DispType: 7},
	{Key: "equipment", Name: `\All Equipment`, DispType: 8},
}

// oalDistinguishedName builds the AddressList-X500-DN ([MS-OXOAB] §2.1, [MS-OXWOAB] §3.1.5.1).
func oalDistinguishedName(spec ListSpec, oalGUID string) string {
	if spec.IsGAL {
		return "/"
	}
	clean := strings.ToUpper(strings.ReplaceAll(oalGUID, "-", ""))
	return "/guid=" + clean
}

// filterAndSortOAL filters directory records according to NSPI hide bits and
// sorts them identically to internal/nspi/gal.go galLess.
func filterAndSortOAL(spec ListSpec, recs []directory.OABRecord) []Record {
	var filtered []directory.OABRecord
	for i := range recs {
		r := recs[i]
		if spec.IsGAL {
			if r.HiddenFrom&directory.HideFromGAL != 0 {
				continue
			}
		} else {
			if r.DisplayType != spec.DispType || r.HiddenFrom&directory.HideFromAL != 0 {
				continue
			}
		}
		filtered = append(filtered, r)
	}
	sort.Slice(filtered, func(i, j int) bool {
		ai, aj := strings.ToLower(filtered[i].DisplayName), strings.ToLower(filtered[j].DisplayName)
		if ai != aj {
			return ai < aj
		}
		return strings.ToLower(filtered[i].Address) < strings.ToLower(filtered[j].Address)
	})
	out := make([]Record, len(filtered))
	for i := range filtered {
		out[i] = directoryRecordToOAB(filtered[i])
	}
	return out
}

func directoryRecordToOAB(r directory.OABRecord) Record {
	smtp := strings.TrimSpace(r.Address)
	disp := strings.TrimSpace(r.DisplayName)
	if disp == "" {
		disp = smtp
	}
	objType, dispType, dtEx := oabTypesFor(r.DisplayType)
	rich := r.DisplayType != 6
	account := localPart(smtp)
	proxies := make([]string, 0, 1+len(r.Aliases))
	proxies = append(proxies, "SMTP:"+smtp)
	for i := range r.Aliases {
		proxies = append(proxies, "smtp:"+r.Aliases[i])
	}
	rec := Record{
		EmailAddress:         "/o=hermex/ou=hermex/cn=Recipients/cn=" + sanitizeTeletex(smtp),
		SMTPAddress:          smtp,
		DisplayName:          disp,
		Account:              account,
		GivenName:            r.Props[0x3A06001F],
		Surname:              r.Props[0x3A11001F],
		ProxyAddresses:       proxies,
		OfficeLocation:       r.Props[0x3A19001F],
		DisplayType:          dispType,
		ObjectType:           objType,
		SendRichInfo:         &rich,
		BusinessTelephone:    r.Props[0x3A08001F],
		Initials:             r.Props[0x3A0A001F],
		StreetAddress:        r.Props[0x3A29001F],
		Locality:             r.Props[0x3A27001F],
		StateOrProvince:      r.Props[0x3A28001F],
		PostalCode:           r.Props[0x3A2A001F],
		Country:              r.Props[0x3A26001F],
		Title:                r.Props[0x3A17001F],
		CompanyName:          r.Props[0x3A16001F],
		Assistant:            r.Props[0x3A30001F],
		DepartmentName:       r.Props[0x3A18001F],
		HomeTelephone:        r.Props[0x3A09001F],
		PrimaryFax:           r.Props[0x3A23001F],
		MobileTelephone:      r.Props[0x3A1C001F],
		PagerTelephone:       r.Props[0x3A21001F],
		Comment:              r.Props[0x3004001F],
		DisplayNamePrintable: printableASCIIFallback(disp, smtp),
		DisplayTypeEx:        &dtEx,
	}
	if r.Capacity > 0 {
		// #nosec G115 -- room seating capacity fits unsigned 32-bit wire field
		capU32 := uint32(r.Capacity)
		rec.RoomCapacity = &capU32
	}
	if r.ManagerEmail != "" {
		rec.ManagerDN = "/o=hermex/ou=hermex/cn=Recipients/cn=" + sanitizeTeletex(strings.ToLower(strings.TrimSpace(r.ManagerEmail)))
	}
	if r.SeniorityIndex != 0 {
		// #nosec G115 -- SeniorityIndex is a signed 32-bit wire field ([MS-OXOABK] §2.2.3.24)
		sen := int32(r.SeniorityIndex)
		rec.SeniorityIndex = &sen
	}
	if r.IsHierarchicalGroup {
		yes := true
		rec.IsHierarchicalGroup = &yes
	}
	return rec
}

func oabTypesFor(dirDispType int) (objType, dispType, dispTypeEx uint32) {
	switch dirDispType {
	case 1:
		return 8, 1, 1 // ObjectTypeDistList, DT_DISTLIST
	case 6:
		return 6, 6, 6 // ObjectTypeMailUser, DT_REMOTE_MAILUSER
	case 7:
		return 6, 0, 7 // ObjectTypeMailUser, DT_MAILUSER, DT_ROOM
	case 8:
		return 6, 0, 8 // ObjectTypeMailUser, DT_MAILUSER, DT_EQUIPMENT
	default:
		return 6, 0, 0 // ObjectTypeMailUser, DT_MAILUSER
	}
}

func localPart(addr string) string {
	if at := strings.IndexByte(addr, '@'); at > 0 {
		return addr[:at]
	}
	return addr
}

func printableASCIIFallback(display, smtp string) string {
	b := make([]byte, 0, len(display))
	for i := 0; i < len(display); i++ {
		if display[i] >= 0x20 && display[i] <= 0x7E {
			b = append(b, display[i])
		}
	}
	if s := strings.TrimSpace(string(b)); s != "" {
		return s
	}
	return sanitizeTeletex(smtp)
}

func sanitizeTeletex(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x21 && s[i] <= 0x7E {
			b = append(b, s[i])
		}
	}
	if len(b) == 0 {
		return fmt.Sprintf("entry-%s", strconv.FormatInt(int64(len(s)), 10))
	}
	return string(b)
}
