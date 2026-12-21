package directory

import (
	"strings"

	"hermex/internal/subaddress"
)

// The address book is scoped to the caller. Without a scope every authenticated
// account can enumerate every mailbox address in the deployment, which on a
// multi-tenant server means one tenant reading another tenant's staff list.
//
// The visible set is the caller's organization when their domain belongs to one,
// and the caller's own domain otherwise. domains.org_id 0 is the schema's
// reserved "organizationless" sentinel and is the value CreateDomain leaves, so
// treating it as a group would put every ungrouped domain in one bucket and
// reinstate the leak; the safe reading of "not grouped" is "no grouping".
//
// A deployment with a single domain is unaffected either way. A single company
// spanning two domains puts both in one organization (AssignDomainToOrg).
const galScopePredicate = ` AND ((? <> 0 AND d.org_id = ?) OR (? = 0 AND u.domain_id = ?))`

// galScope resolves the caller to the arguments galScopePredicate binds.
//
// It reports ok=false for an empty or unresolvable caller, and every scoped query
// then returns nothing rather than everything. That is the direction a mistake
// has to fail in: a surface that forgets to pass its authenticated user shows an
// empty address book, which is visible and reported, instead of quietly serving
// the whole deployment again.
//
// A failed lookup is returned as an error, never as ok=false: an empty list
// would hide the outage behind an answer that reads as "nobody here".
func (d *SQLDirectory) galScope(caller string) (args []any, ok bool, err error) {
	caller = strings.ToLower(strings.TrimSpace(caller))
	if caller == "" {
		return nil, false, nil
	}
	row, found, err := d.resolve(caller)
	if err != nil || !found {
		return nil, false, err
	}
	return []any{row.orgID, row.orgID, row.orgID, row.domainID}, true, nil
}

// SameScope implements ScopeChecker with the rule galScopePredicate encodes: two
// addresses share a scope when they are in the same organization, or, when the
// caller's domain belongs to none (the org_id 0 sentinel), when they are in the
// same domain. It fails closed, so an empty or unresolvable address on either
// side is out of scope rather than in it.
func (d *SQLDirectory) SameScope(caller, other string) (bool, error) {
	a, ok, err := d.scopeRow(caller)
	if err != nil || !ok {
		return false, err
	}
	b, ok, err := d.scopeRow(other)
	if err != nil || !ok {
		return false, err
	}
	same := b.orgID == 0 && a.domainID == b.domainID
	if a.orgID != 0 {
		same = a.orgID == b.orgID
	}
	if !same {
		return false, nil
	}
	blocked, err := d.blocksCrossABPFreeBusy(a, b)
	if err != nil {
		return false, err
	}
	return !blocked, nil
}

// MayReach reports whether caller may open other's mailbox at all, before any
// folder permission is consulted. A folder grant, the Default member included,
// speaks for the target's own organization only, as Exchange's Default covers
// the authenticated users of that organization, so a mailbox in another scope is
// never opened for the caller. Their own mailbox is always reachable; a
// directory without a scope model reaches no one else, failing closed. A blank
// caller is unbound and reaches nothing, a blank target included.
func MayReach(dir any, caller, other string) (bool, error) {
	caller = strings.TrimSpace(caller)
	if caller == "" {
		return false, nil
	}
	if strings.EqualFold(caller, strings.TrimSpace(other)) {
		return true, nil
	}
	sc, ok := dir.(ScopeChecker)
	if !ok {
		return false, nil
	}
	return sc.SameScope(caller, other)
}

// scopeRow resolves one address to the organization and domain that place it.
func (d *SQLDirectory) scopeRow(address string) (loginRow, bool, error) {
	address = strings.ToLower(strings.TrimSpace(address))
	if address == "" {
		return loginRow{}, false, nil
	}
	row, found, err := d.resolve(address)
	if err != nil || found {
		return row, found, err
	}
	sub := subaddress.Parse(address)
	if !sub.OK {
		return loginRow{}, false, nil
	}
	return d.resolve(sub.Base)
}
