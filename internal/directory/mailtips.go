package directory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"hermex/internal/subaddress"
)

// MaxCustomMailTipRunes caps custom_mail_tip length in Unicode code points,
// keeping the text safely within the VARCHAR(2000) column and MS-OXWMT guidance.
const MaxCustomMailTipRunes = 1750

// ErrInvalidCustomMailTip reports a custom MailTip that violates length or control-character rules.
var ErrInvalidCustomMailTip = errors.New("directory: invalid custom mail tip")

// MailTipTargetKind classifies how a recipient address resolved for MailTips.
type MailTipTargetKind string

const (
	MailTipKindMailbox  MailTipTargetKind = "mailbox"
	MailTipKindMList    MailTipTargetKind = "mlist"
	MailTipKindContact  MailTipTargetKind = "contact"
	MailTipKindCatchAll MailTipTargetKind = "catchall"
	MailTipKindRouting  MailTipTargetKind = "routing"
	MailTipKindSplit    MailTipTargetKind = "split"
	MailTipKindUnknown  MailTipTargetKind = "unknown"
)

// MListModerationInfo describes a distribution list's moderation policy.
type MListModerationInfo struct {
	ListID     int64
	Listname   string
	DomainID   int64
	OrgID      int64
	Owner      string
	Enabled    bool
	Moderators []string
}

// MailTipTarget holds directory state needed to compute MS-OXWMT MailTips for one recipient.
type MailTipTarget struct {
	Kind              MailTipTargetKind
	Canonical         string
	DisplayType       int
	Status            int
	DomainStatus      int
	Maildir           string
	Homeserver        int
	DomainID          int64
	OrgID             int64
	CustomMailTip     string
	ModerationEnabled bool
	Moderators        []string
	ListOwner         string
}

// ValidateCustomMailTip trims outer whitespace and rejects control characters
// (except newline and tab) or strings longer than MaxCustomMailTipRunes.
func ValidateCustomMailTip(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if utf8.RuneCountInString(s) > MaxCustomMailTipRunes {
		return "", fmt.Errorf("%w: exceeds %d characters", ErrInvalidCustomMailTip, MaxCustomMailTipRunes)
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control characters are not allowed", ErrInvalidCustomMailTip)
		}
	}
	return s, nil
}

func unmarshalModeratorsJSON(raw sql.NullString) ([]string, error) {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil, nil
	}
	var mods []string
	if err := json.Unmarshal([]byte(raw.String), &mods); err != nil {
		return nil, fmt.Errorf("directory: decode mlist moderators: %w", err)
	}
	return cleanAddrs(mods), nil
}

func marshalModeratorsJSON(mods []string) (any, error) {
	clean := cleanAddrs(mods)
	if len(clean) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

// SetMListMailTip updates the custom MailTip stored on a distribution list's
// backing users row. It reports whether the distribution list existed.
func (d *SQLDirectory) SetMListMailTip(listname, tip string) (bool, error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	valid, err := ValidateCustomMailTip(tip)
	if err != nil {
		return false, err
	}
	if _, ok, err := d.mlistID(listname); err != nil || !ok {
		return false, err
	}
	_, err = d.db.Exec(
		`UPDATE users SET custom_mail_tip = ? WHERE username = ? AND display_type = ?`,
		valid, listname, dtDistlist,
	)
	return err == nil, err
}

// SetMListModeration enables or disables moderation for a distribution list and
// replaces its optional explicit moderator list.
func (d *SQLDirectory) SetMListModeration(listname string, enabled bool, moderators []string) (bool, error) {
	listname = strings.ToLower(strings.TrimSpace(listname))
	clean := cleanAddrs(moderators)
	for i := range clean {
		if err := validRoutableAddress(clean[i], "list moderator"); err != nil {
			return false, err
		}
	}
	id, ok, err := d.mlistID(listname)
	if err != nil || !ok {
		return false, err
	}
	encoded, err := marshalModeratorsJSON(clean)
	if err != nil {
		return false, err
	}
	flag := 0
	if enabled {
		flag = 1
	}
	_, err = d.db.Exec(
		`UPDATE mlists SET moderation_enabled = ?, moderators_json = ? WHERE id = ?`,
		flag, encoded, id,
	)
	return err == nil, err
}

// GetMListModeration returns moderation settings for a distribution list address,
// following active domain aliases when needed.
func (d *SQLDirectory) GetMListModeration(listAddr string) (MListModerationInfo, bool, error) {
	addr := strings.ToLower(strings.TrimSpace(listAddr))
	if info, ok, err := d.lookupMListModerationDirect(addr); err != nil || ok {
		return info, ok, err
	}
	rewritten, mirrored, err := d.rewriteDomainAlias(addr)
	if err != nil || !mirrored {
		return MListModerationInfo{}, false, err
	}
	return d.lookupMListModerationDirect(rewritten)
}

func (d *SQLDirectory) lookupMListModerationDirect(addr string) (MListModerationInfo, bool, error) {
	var info MListModerationInfo
	var enabled int
	var raw sql.NullString
	err := d.db.QueryRow(
		`SELECT m.id, m.listname, m.domain_id, d.org_id, COALESCE(m.owner, ''), m.moderation_enabled, m.moderators_json
		   FROM mlists m JOIN domains d ON d.id = m.domain_id
		  WHERE m.listname = ?`, addr,
	).Scan(&info.ListID, &info.Listname, &info.DomainID, &info.OrgID, &info.Owner, &enabled, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return MListModerationInfo{}, false, nil
	}
	if err != nil {
		return MListModerationInfo{}, false, err
	}
	info.Enabled = enabled != 0
	mods, err := unmarshalModeratorsJSON(raw)
	if err != nil {
		return MListModerationInfo{}, false, err
	}
	info.Moderators = mods
	return info, true, nil
}

// DomainInCallerScope reports whether domain (or its active domain-alias target)
// belongs to the caller's organization (or the caller's exact domain when org_id == 0).
// Domains outside the caller's tenant report false so cross-tenant hosted domains
// behave identically to external domains.
func (d *SQLDirectory) DomainInCallerScope(caller, domain string) (bool, error) {
	callerRow, ok, err := d.scopeRow(caller)
	if err != nil || !ok {
		return false, err
	}
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if dom == "" {
		return false, nil
	}
	domID, orgID, found, err := d.resolveDomainScopeWithAlias(dom)
	if err != nil || !found {
		return false, err
	}
	if callerRow.orgID != 0 {
		return callerRow.orgID == orgID, nil
	}
	return orgID == 0 && callerRow.domainID == domID, nil
}

func (d *SQLDirectory) resolveDomainScopeWithAlias(domain string) (domainID, orgID int64, found bool, err error) {
	domainID, orgID, found, err = d.DomainScope(domain)
	if err != nil || found {
		return domainID, orgID, found, err
	}
	canon, ok, rErr := d.resolveCanonicalDomain(domain)
	if rErr != nil || !ok || strings.EqualFold(canon, domain) {
		return 0, 0, false, rErr
	}
	return d.DomainScope(canon)
}

// ResolveAddressScope reports whether address belongs to the caller's tenant scope
// (either an in-scope directory entry or an in-scope domain).
func (d *SQLDirectory) ResolveAddressScope(caller, address string) (bool, error) {
	same, err := d.SameScope(caller, address)
	if err != nil || same {
		return same, err
	}
	dom := AddressDomain(address)
	if dom == "" {
		return false, nil
	}
	return d.DomainInCallerScope(caller, dom)
}

// LookupMailTipTarget resolves an address across directory accounts, aliases,
// masked emails, plus addressing, distribution lists, catch-all, split domains,
// and active recipient routing matrix rules.
func (d *SQLDirectory) LookupMailTipTarget(address string) (MailTipTarget, error) {
	norm := strings.ToLower(strings.TrimSpace(address))
	if norm == "" {
		return MailTipTarget{Kind: MailTipKindUnknown}, nil
	}
	if target, found, err := d.lookupDirectMailTipUser(norm); err != nil || found {
		return target, err
	}
	if target, found, err := d.lookupMaskedOrPlusMailTip(norm); err != nil || found {
		return target, err
	}
	return d.lookupDomainFallbackMailTip(norm)
}

func (d *SQLDirectory) lookupDirectMailTipUser(addr string) (MailTipTarget, bool, error) {
	row, found, err := d.resolve(addr)
	if err != nil || !found {
		return MailTipTarget{}, false, err
	}
	var canonical, customTip string
	err = d.db.QueryRow(`SELECT username, custom_mail_tip FROM users WHERE id = ?`, row.id).Scan(&canonical, &customTip)
	if err != nil {
		return MailTipTarget{}, false, err
	}
	t := MailTipTarget{
		Kind:          mailTipKindForDisplayType(row.displayType),
		Canonical:     canonical,
		DisplayType:   row.displayType,
		Status:        row.addrStatus & afUserMask,
		DomainStatus:  row.domainStatus,
		Maildir:       d.storePath(row.maildir),
		Homeserver:    row.homeserver,
		DomainID:      row.domainID,
		OrgID:         row.orgID,
		CustomMailTip: customTip,
	}
	if t.Kind == MailTipKindMList {
		info, ok, mErr := d.lookupMListModerationDirect(canonical)
		if mErr != nil {
			return MailTipTarget{}, false, mErr
		}
		if ok {
			t.ModerationEnabled = info.Enabled
			t.Moderators = info.Moderators
			t.ListOwner = info.Owner
		}
	}
	return t, true, nil
}

func mailTipKindForDisplayType(dt int) MailTipTargetKind {
	switch dt {
	case dtDistlist:
		return MailTipKindMList
	case dtContact:
		return MailTipKindContact
	default:
		return MailTipKindMailbox
	}
}

func (d *SQLDirectory) lookupMaskedOrPlusMailTip(addr string) (MailTipTarget, bool, error) {
	if _, _, ok := d.resolveMaskedRouteRow(addr); ok {
		var owner string
		err := d.db.QueryRow(
			`SELECT u.username
			   FROM masked_emails m
			   JOIN users u ON u.id = m.user_id
			  WHERE m.email = ? AND m.state IN ('enabled', 'pending')
			  LIMIT 1`, addr,
		).Scan(&owner)
		if err == nil && owner != "" {
			t, found, uErr := d.lookupDirectMailTipUser(owner)
			if uErr != nil || found {
				return t, found, uErr
			}
		}
	}
	sub := subaddress.Parse(addr)
	if sub.OK && d.PlusAddressingEnabled(AddressDomain(addr)) {
		return d.lookupDirectMailTipUser(sub.Base)
	}
	return MailTipTarget{}, false, nil
}

func (d *SQLDirectory) lookupDomainFallbackMailTip(addr string) (MailTipTarget, error) {
	dom := AddressDomain(addr)
	if dom == "" {
		return MailTipTarget{Kind: MailTipKindUnknown}, nil
	}
	domID, orgID, found, err := d.resolveDomainScopeWithAlias(dom)
	if err != nil {
		return MailTipTarget{}, err
	}
	if found {
		if path, ok := d.ResolveCatchAll(addr); ok {
			return MailTipTarget{Kind: MailTipKindCatchAll, Maildir: path, DomainID: domID, OrgID: orgID}, nil
		}
		if host, sErr := d.SplitRelayHost(dom); sErr != nil {
			return MailTipTarget{}, sErr
		} else if host != "" {
			return MailTipTarget{Kind: MailTipKindSplit, DomainID: domID, OrgID: orgID}, nil
		}
	}
	rules, rErr := d.ListActiveRecipientRoutingRulesForDomain(dom)
	if rErr != nil {
		return MailTipTarget{}, rErr
	}
	if len(rules) > 0 {
		return MailTipTarget{Kind: MailTipKindRouting, DomainID: rules[0].DomainID, OrgID: orgID}, nil
	}
	return MailTipTarget{Kind: MailTipKindUnknown, DomainID: domID, OrgID: orgID}, nil
}
