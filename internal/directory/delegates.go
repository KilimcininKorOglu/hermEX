package directory

import (
	"errors"

	"hermex/internal/objectstore"
)

// Delegates returns the public-delegate list stored in the mailbox of userAddr,
// the addresses permitted to act for it, for the address book's public-delegates
// container. It resolves the address to its mailbox store and reads the list. An
// address with no local mailbox (or no delegates set) yields none. The list lives
// with the mailbox, not in the directory database.
func (d *SQLDirectory) Delegates(userAddr string) (delegates []string, err error) {
	maildir, hs, ok := d.ResolveRoute(userAddr)
	if !ok {
		return nil, nil
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(hs) {
		return h.GetRemoteDelegates(hs, userAddr)
	}
	// A missing mailbox has no delegates, and this read never creates one.
	st, err := objectstore.OpenExisting(maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer closeInto(st, &err)
	return st.GetDelegates()
}

// UpdateDelegates applies update to the public-delegate list of the mailbox at
// userAddr inside one store transaction, so an edit another client made between
// the read and the write is kept. An address with no local mailbox is a no-op
// (there is no store to write). An account whose mailbox is missing answers
// objectstore.ErrNotProvisioned; the write never creates it.
func (d *SQLDirectory) UpdateDelegates(userAddr string, update func([]string) []string) (err error) {
	maildir, hs, ok := d.ResolveRoute(userAddr)
	if !ok {
		return nil
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(hs) {
		cur, gErr := h.GetRemoteDelegates(hs, userAddr)
		if gErr != nil {
			return gErr
		}
		return h.SetRemoteDelegates(hs, userAddr, update(cur), false)
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	defer closeInto(st, &err)
	return st.UpdateDelegates(update)
}

// UpdatePublicDelegates applies update to both PrAbDelegates and PrAbSendOnBehalf
// of the mailbox at userAddr inside one store transaction. An unresolvable account
// or missing mailbox answers objectstore.ErrNotProvisioned; the write never creates it.
func (d *SQLDirectory) UpdatePublicDelegates(userAddr string, update func([]string) []string) (err error) {
	maildir, hs, ok := d.ResolveRoute(userAddr)
	if !ok {
		return objectstore.ErrNotProvisioned
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(hs) {
		cur, gErr := h.GetRemoteDelegates(hs, userAddr)
		if gErr != nil {
			return gErr
		}
		return h.SetRemoteDelegates(hs, userAddr, update(cur), true)
	}
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return err
	}
	defer closeInto(st, &err)
	return st.UpdatePublicDelegates(update)
}
