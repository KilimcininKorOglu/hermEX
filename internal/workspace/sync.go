// Package workspace synchronizes team workspace role policies onto the backing
// shared mailbox store permissions, send grants, delegates, and sent-copy settings.
package workspace

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sort"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// BundleFolders are the seven shared mailbox folders governed by workspace roles.
var BundleFolders = []int64{
	mapi.PrivateFIDInbox,
	mapi.PrivateFIDSentItems,
	mapi.PrivateFIDDraft,
	mapi.PrivateFIDDeletedItems,
	mapi.PrivateFIDCalendar,
	mapi.PrivateFIDContacts,
	mapi.PrivateFIDTasks,
}

// StoreSyncer is the minimal mailbox store interface required to apply workspace grants.
type StoreSyncer interface {
	SetStoreOwners(maildir string, list []string) error
	SetSendAs(maildir string, list []string) error
	SetSendOnBehalf(maildir string, list []string) error
	SetDelegates(maildir string, list []string) error
	SetSentCopyConfig(maildir string, cfg objectstore.SentCopyConfig) error
	ListFolderPermissions(maildir string, folderID int64) ([]objectstore.PermissionEntry, error)
	SetFolderPermission(maildir string, folderID int64, username string, rights uint32) error
	RemoveFolderPermission(maildir string, folderID, memberID int64) error
}

// ComputedGrants holds the normalized mailbox-level and folder-level ACLs for a workspace.
type ComputedGrants struct {
	StoreOwners  []string
	SendAs       []string
	SendOnBehalf []string
	Delegates    []string
	SentCopy     objectstore.SentCopyConfig
	FolderRights map[string]uint32
}

// ComputeGrants translates workspace status, policy flags, and member roles into store grants.
func ComputeGrants(ws directory.TeamWorkspace) ComputedGrants {
	g := ComputedGrants{
		StoreOwners:  []string{},
		SendAs:       []string{},
		SendOnBehalf: []string{},
		Delegates:    []string{},
		FolderRights: make(map[string]uint32, len(ws.Members)),
	}
	if ws.Status == directory.WorkspaceStatusArchived {
		for i := range ws.Members {
			email := strings.ToLower(strings.TrimSpace(ws.Members[i].Email))
			if email != "" {
				g.FolderRights[email] = mapi.RightsReviewer
			}
		}
		return g
	}
	g.SentCopy = objectstore.SentCopyConfig{
		ForSendAs:       ws.AutoSentCopy,
		ForSendOnBehalf: ws.AutoSentCopy,
	}
	for i := range ws.Members {
		addActiveMemberGrant(&g, ws.Members[i], ws.MemberSendAs)
	}
	sort.Strings(g.StoreOwners)
	sort.Strings(g.SendAs)
	sort.Strings(g.SendOnBehalf)
	sort.Strings(g.Delegates)
	return g
}

func addActiveMemberGrant(g *ComputedGrants, m directory.TeamWorkspaceMember, memberSendAs bool) {
	email := strings.ToLower(strings.TrimSpace(m.Email))
	if email == "" {
		return
	}
	switch m.Role {
	case directory.WorkspaceRoleOwner:
		g.StoreOwners = append(g.StoreOwners, email)
		g.SendAs = append(g.SendAs, email)
		g.SendOnBehalf = append(g.SendOnBehalf, email)
		g.Delegates = append(g.Delegates, email)
		g.FolderRights[email] = mapi.RightsAll
	case directory.WorkspaceRoleMember:
		if memberSendAs {
			g.SendAs = append(g.SendAs, email)
		}
		g.SendOnBehalf = append(g.SendOnBehalf, email)
		g.Delegates = append(g.Delegates, email)
		g.FolderRights[email] = mapi.RightsEditor | mapi.FrightsCreateSubfolder
	default:
		g.FolderRights[email] = mapi.RightsReviewer
	}
}

// SyncGrants applies computed store-level and folder-level grants to maildir, removing
// stale member ACL rows while leaving Default (0) and Anonymous (-1) untouched.
func SyncGrants(store StoreSyncer, maildir string, ws directory.TeamWorkspace) error {
	if store == nil {
		return errors.New("workspace: store syncer is required")
	}
	g := ComputeGrants(ws)
	if err := applyStoreLevelGrants(store, maildir, g); err != nil {
		return err
	}
	return syncBundleFolders(store, maildir, g.FolderRights)
}

// StripGrants clears workspace-managed store grants and removes all explicit member rows
// (MemberID > 0) across BundleFolders while preserving Default (0) and Anonymous (-1).
func StripGrants(store StoreSyncer, maildir string) error {
	if store == nil {
		return errors.New("workspace: store syncer is required")
	}
	empty := ComputedGrants{
		StoreOwners:  []string{},
		SendAs:       []string{},
		SendOnBehalf: []string{},
		Delegates:    []string{},
		FolderRights: map[string]uint32{},
	}
	if err := applyStoreLevelGrants(store, maildir, empty); err != nil {
		return err
	}
	return syncBundleFolders(store, maildir, empty.FolderRights)
}

func applyStoreLevelGrants(store StoreSyncer, maildir string, g ComputedGrants) error {
	if err := store.SetStoreOwners(maildir, g.StoreOwners); err != nil {
		return err
	}
	if err := store.SetSendAs(maildir, g.SendAs); err != nil {
		return err
	}
	if err := store.SetSendOnBehalf(maildir, g.SendOnBehalf); err != nil {
		return err
	}
	if err := store.SetDelegates(maildir, g.Delegates); err != nil {
		return err
	}
	return store.SetSentCopyConfig(maildir, g.SentCopy)
}

func syncBundleFolders(store StoreSyncer, maildir string, desired map[string]uint32) error {
	users := sortedGrantUsers(desired)
	for _, fid := range BundleFolders {
		if err := syncOneFolder(store, maildir, fid, desired, users); err != nil {
			return err
		}
	}
	return nil
}

func syncOneFolder(store StoreSyncer, maildir string, fid int64, desired map[string]uint32, users []string) error {
	entries, err := store.ListFolderPermissions(maildir, fid)
	if err != nil {
		return err
	}
	for i := range entries {
		e := entries[i]
		// Preserve Default (0) and Anonymous (-1) rows so Free/Busy visibility stays intact.
		if e.MemberID <= 0 {
			continue
		}
		if _, keep := desired[strings.ToLower(strings.TrimSpace(e.Name))]; !keep {
			if err = store.RemoveFolderPermission(maildir, fid, e.MemberID); err != nil {
				return err
			}
		}
	}
	for _, u := range users {
		if err = store.SetFolderPermission(maildir, fid, u, desired[u]); err != nil {
			return err
		}
	}
	return nil
}

func sortedGrantUsers(desired map[string]uint32) []string {
	out := make([]string, 0, len(desired))
	for u := range desired {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// GenerateInternalPassword returns a high-entropy URL-safe password for the backing
// non-login shared mailbox account (satisfies password policies up to 128 chars).
func GenerateInternalPassword() (string, error) {
	raw := make([]byte, 24)
	n, err := rand.Read(raw)
	if err != nil {
		return "", err
	}
	if n != len(raw) {
		return "", errors.New("workspace: short random read for password")
	}
	return "Ws!" + base64.RawURLEncoding.EncodeToString(raw), nil
}
