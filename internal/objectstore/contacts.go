package objectstore

import (
	"net/mail"
	"strings"

	"hermex/internal/mapi"
)

// contactEmailNames are the three contact e-mail slots (PidLidEmail{1,2,3}Address,
// PSETID_Address) ContactHasAddress matches a sender against.
var contactEmailNames = []mapi.PropertyName{
	mapi.NameEmail1Address,
	mapi.NameEmail2Address,
	mapi.NameEmail3Address,
}

// ContactHasAddress reports whether the mailbox's Contacts folder holds a contact
// carrying the given e-mail address in any of its three e-mail slots. It backs the
// out-of-office "known senders only" external audience: an external auto-reply is
// withheld unless the sender is a known contact.
//
// The match is case-insensitive on the bare addr-spec (display name and angle
// brackets dropped); a blank address never matches. Named-property ids are
// resolved without allocation (create=false), so a mailbox that has never stored a
// contact e-mail resolves no ids and reports false without scanning the folder.
func (s *Store) ContactHasAddress(address string) (bool, error) {
	_, ok, err := s.contactIDForAddress(address)
	return ok, err
}

// contactIDForAddress returns the id of the contact carrying the given e-mail
// address in any of its three e-mail slots. It walks the folder object by object,
// so it costs the size of the address book; the callers ask it once per address,
// not once per keystroke (SearchContacts is the query-side path).
func (s *Store) contactIDForAddress(address string) (int64, bool, error) {
	want := normalizeContactAddress(address)
	if want == "" {
		return 0, false, nil
	}
	tags, err := s.contactEmailTags()
	if err != nil {
		return 0, false, err
	}
	if len(tags) == 0 {
		return 0, false, nil // no contact e-mail named ids allocated, so nothing to match
	}
	objs, err := s.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if err != nil {
		return 0, false, err
	}
	for _, obj := range objs {
		pv, err := s.GetMessageProperties(obj.ID, tags...)
		if err != nil {
			continue
		}
		if bagHasAddress(pv, tags, want) {
			return obj.ID, true, nil
		}
	}
	return 0, false, nil
}

// ContactEmails returns deduplicated, lowercased email addresses across the
// mailbox's default Contacts folder (backing RFC 6134 :addrbook:default).
func (s *Store) ContactEmails() ([]string, error) {
	tags, err := s.contactEmailTags()
	if err != nil || len(tags) == 0 {
		return nil, err
	}
	objs, err := s.ListFolderObjects(int64(mapi.PrivateFIDContacts))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, obj := range objs {
		pv, pErr := s.GetMessageProperties(obj.ID, tags...)
		if pErr != nil {
			continue
		}
		out = appendUniqueContactEmails(pv, tags, seen, out)
	}
	return out, nil
}

func appendUniqueContactEmails(pv mapi.PropertyValues, tags []mapi.PropTag, seen map[string]bool, out []string) []string {
	for _, tag := range tags {
		v, ok := pv.Get(tag)
		if !ok {
			continue
		}
		str, isStr := v.(string)
		if !isStr {
			continue
		}
		norm := normalizeContactAddress(str)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

// ContactByAddress returns the mailbox's contact carrying the given e-mail
// address, as the same name-plus-address pair an autocomplete match reports. The
// address reported is the one asked for, because that is the slot that matched.
// ok is false when no contact carries it.
func (s *Store) ContactByAddress(address string) (ContactMatch, bool, error) {
	id, ok, err := s.contactIDForAddress(address)
	if err != nil || !ok {
		return ContactMatch{}, false, err
	}
	m := ContactMatch{Address: strings.TrimSpace(address)}
	pv, err := s.GetMessageProperties(id, mapi.PrDisplayName, mapi.PrOfficeLocation)
	if err != nil {
		return m, true, nil
	}
	m.DisplayName = propStrVal(pv, mapi.PrDisplayName)
	m.OfficeLocation = propStrVal(pv, mapi.PrOfficeLocation)
	return m, true, nil
}

// contactEmailTags resolves this store's tags for a contact's three e-mail
// slots. It never allocates, so a mailbox that has never stored a contact
// resolves to nothing.
func (s *Store) contactEmailTags() ([]mapi.PropTag, error) {
	ids, err := s.GetNamedPropIDs(false, contactEmailNames)
	if err != nil {
		return nil, err
	}
	var tags []mapi.PropTag
	for _, id := range ids {
		if id != 0 {
			tags = append(tags, mapi.MakeTag(id, mapi.PtUnicode))
		}
	}
	return tags, nil
}

// bagHasAddress reports whether any of the tags carries the wanted address,
// compared in the normalized form both sides were reduced to.
func bagHasAddress(pv mapi.PropertyValues, tags []mapi.PropTag, want string) bool {
	for _, tag := range tags {
		v, ok := pv.Get(tag)
		if !ok {
			continue
		}
		if str, ok := v.(string); ok && normalizeContactAddress(str) == want {
			return true
		}
	}
	return false
}

// ContactMatch is one contact an autocomplete query matched: the name to show
// and the address to send to.
type ContactMatch struct {
	DisplayName    string
	Address        string
	OfficeLocation string
}

// SearchContacts returns the mailbox's contacts whose display name or any of
// their three e-mail slots contains the query, newest first, up to limit.
//
// The filter runs in the query rather than over a listing, because this is
// called on every keystroke of a recipient field: reading each contact's
// properties back one object at a time would cost the size of the address book
// per character typed, instead of the size of the answer.
//
// A query of two characters or fewer matches nothing. A single letter matches
// most of an address book, and the client is still typing.
func (s *Store) SearchContacts(query string, limit int) ([]ContactMatch, error) {
	query = strings.TrimSpace(query)
	if len([]rune(query)) < 3 || limit <= 0 {
		return nil, nil
	}
	tags, err := s.contactSearchTags()
	if err != nil || len(tags) == 0 {
		return nil, err
	}
	ids, err := s.contactIDsMatching(tags, query, limit)
	if err != nil {
		return nil, err
	}
	out := make([]ContactMatch, 0, len(ids))
	for _, id := range ids {
		if m, ok := s.contactMatch(id, tags); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// contactSearchTags returns the property tags an autocomplete query is matched
// against: the display name and the three e-mail slots. Named ids are resolved
// without allocating, so a mailbox that has never stored a contact e-mail
// resolves none and the search answers nothing without touching the folder.
func (s *Store) contactSearchTags() ([]mapi.PropTag, error) {
	ids, err := s.GetNamedPropIDs(false, contactEmailNames)
	if err != nil {
		return nil, err
	}
	tags := []mapi.PropTag{mapi.PrDisplayName}
	for _, id := range ids {
		if id != 0 {
			tags = append(tags, mapi.PropTag(uint32(id)<<16|uint32(mapi.PtUnicode)))
		}
	}
	return tags, nil
}

// contactIDsMatching returns the ids of the contacts holding the query in one of
// the given properties.
func (s *Store) contactIDsMatching(tags []mapi.PropTag, query string, limit int) (_ []int64, err error) {
	args := []any{int64(mapi.PrivateFIDContacts)}
	placeholders := make([]string, len(tags))
	for i, t := range tags {
		placeholders[i] = "?"
		args = append(args, int64(uint32(t)))
	}
	args = append(args, "%"+escapeLike(query)+"%", limit)
	// LIKE with an explicit escape, so a query holding % or _ matches those
	// characters rather than acting as a pattern of its own.
	// #nosec G202 -- the only concatenated part is a generated list of ? placeholders, one per tag; every value is bound
	q := `SELECT DISTINCT m.message_id
	        FROM messages m
	        JOIN message_properties p ON p.message_id = m.message_id
	       WHERE m.parent_fid = ? AND m.is_deleted = 0 AND m.is_associated = 0
	         AND p.proptag IN (` + strings.Join(placeholders, ",") + `)
	         AND p.propval LIKE ? ESCAPE '\'
	       ORDER BY m.message_id DESC
	       LIMIT ?`
	rows, err := s.objdb.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func propStrVal(pv mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := pv.Get(tag)
	if !ok {
		return ""
	}
	if str, isStr := v.(string); isStr {
		return str
	}
	return ""
}

func firstContactAddress(pv mapi.PropertyValues, tags []mapi.PropTag) string {
	for i := range tags {
		tag := tags[i]
		if tag == mapi.PrDisplayName {
			continue
		}
		if addr := strings.TrimSpace(propStrVal(pv, tag)); addr != "" {
			return addr
		}
	}
	return ""
}

// contactMatch reads one matched contact's name, office, and first usable address.
// A contact with no address is dropped: it cannot be autocompleted into a recipient field.
func (s *Store) contactMatch(id int64, tags []mapi.PropTag) (ContactMatch, bool) {
	readTags := append(append([]mapi.PropTag(nil), tags...), mapi.PrOfficeLocation)
	pv, err := s.GetMessageProperties(id, readTags...)
	if err != nil {
		return ContactMatch{}, false
	}
	m := ContactMatch{
		DisplayName:    propStrVal(pv, mapi.PrDisplayName),
		OfficeLocation: propStrVal(pv, mapi.PrOfficeLocation),
		Address:        firstContactAddress(pv, tags),
	}
	if m.Address == "" {
		return ContactMatch{}, false
	}
	return m, true
}

// escapeLike neutralizes the LIKE metacharacters so a query is matched as text.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	return r.Replace(s)
}

// ContactFolderInfo describes a user-visible contact folder eligible for scanning.
type ContactFolderInfo struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	IsDefault bool   `json:"is_default"`
}

// ContactFolderIDs returns the default Contacts folder plus any user-created
// IPF.Contact folders, excluding system contact caches and hidden folders.
func (s *Store) ContactFolderIDs() ([]ContactFolderInfo, error) {
	folders, err := s.ListFolders()
	if err != nil {
		return nil, err
	}
	out := make([]ContactFolderInfo, 0, 1)
	for i := range folders {
		f := folders[i]
		if isSystemContactFolder(f.ID) {
			continue
		}
		if f.ID == int64(mapi.PrivateFIDContacts) {
			out = append(out, ContactFolderInfo{ID: f.ID, Name: f.DisplayName, IsDefault: true})
			continue
		}
		props, pErr := s.GetFolderProperties(f.ID, mapi.PrContainerClass)
		if pErr != nil {
			continue
		}
		if strings.EqualFold(propStrVal(props, mapi.PrContainerClass), mapi.ContainerClassContact) {
			out = append(out, ContactFolderInfo{ID: f.ID, Name: f.DisplayName, IsDefault: false})
		}
	}
	return out, nil
}

func isSystemContactFolder(fid int64) bool {
	// #nosec G115 -- PrivateFID constants are positive 64-bit identifiers
	switch uint64(fid) {
	case mapi.PrivateFIDQuickContacts,
		mapi.PrivateFIDIMContactList,
		mapi.PrivateFIDGALContacts,
		mapi.PrivateFIDRecipientCache:
		return true
	default:
		return false
	}
}

// normalizeContactAddress reduces an e-mail address to a case-insensitive bare
// addr-spec for contact matching, dropping any display name and angle brackets.
// The empty string and the null return-path "<>" both reduce to "".
func normalizeContactAddress(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "<>" {
		return ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return strings.ToLower(a.Address)
	}
	return strings.ToLower(strings.Trim(s, "<>"))
}
