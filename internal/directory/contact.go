package directory

import (
	"errors"
	"strings"
)

// MAPI contact proptags persisted in user_properties (PtUnicode, order_id=1).
const (
	PropDisplayName = uint32(0x3001001F)
	PropGivenName   = uint32(0x3A06001F)
	PropSurname     = uint32(0x3A11001F)
	PropCompanyName = uint32(0x3A16001F)
)

// InitialContactProps validates that either displayName or both givenName and
// surname are provided and builds the initial MAPI user_properties map.
func InitialContactProps(displayName, givenName, surname, company string) (map[uint32]string, error) {
	dn := strings.TrimSpace(displayName)
	gn := strings.TrimSpace(givenName)
	sn := strings.TrimSpace(surname)
	co := strings.TrimSpace(company)

	if dn == "" {
		if gn == "" || sn == "" {
			return nil, errors.New("displayname or both givenname and surname are required")
		}
		dn = gn + " " + sn
	}

	props := map[uint32]string{PropDisplayName: dn}
	if gn != "" {
		props[PropGivenName] = gn
	}
	if sn != "" {
		props[PropSurname] = sn
	}
	if co != "" {
		props[PropCompanyName] = co
	}
	return props, nil
}
