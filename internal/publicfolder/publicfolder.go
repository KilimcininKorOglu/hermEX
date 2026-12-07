// Package publicfolder routes callers to their own domain's public-folder store
// and lists the folders each caller may see. It is the single home of the
// tenant-isolation invariant for public folders: the domain a caller reaches is
// always derived from the authenticated caller's own address, never supplied by
// the caller, so no protocol surface (EWS, IMAP, webmail, admin) can be tricked
// into opening another domain's public tree. Every surface goes through this
// service rather than opening a public store directly.
//
// A per-domain public store mirrors the reference store model: each domain owns a
// distinct store under its home directory, and a domain "has" public folders
// exactly when that store has been provisioned. There is no separate runtime
// enable flag, provision implies enabled, un-provisioned implies absent.
package publicfolder

import (
	"errors"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// RemoteBridge forwards domain public-folder operations to the pod hosting the domain.
type RemoteBridge interface {
	ResolveDomainRemote(domain string) (nodeID int, remote bool)
	Provision(nodeID int, domain string) error
	Folders(nodeID int, domain string) ([]FolderWithGrants, error)
	VisibleFolders(nodeID int, caller string) ([]Folder, error)
	CreateFolder(nodeID int, domain, name string) (int64, error)
	CreateSubfolder(nodeID int, domain, caller string, parentFID *int64, name string) (int64, error)
	RenameFolder(nodeID int, domain string, fid int64, newName string) error
	DeleteFolder(nodeID int, domain string, fid int64) error
	Grant(nodeID int, domain string, fid int64, change objectstore.PermissionChange) error
}

// ErrStructuralFolder is returned by DeleteFolder or RenameFolder when the
// target is one of the store's built-in skeleton folders (Root / IPM_SUBTREE /
// NON_IPM_SUBTREE / EFORMS REGISTRY), which must never be modified or deleted.
// Only administrator- or user-created folders, whose ids start at
// PublicFIDUnassignedStart, may be renamed or removed.
var ErrStructuralFolder = errors.New("publicfolder: cannot delete a structural folder")

// ErrAccessDenied reports that the caller lacks the required ACL right for
// the requested public-folder operation.
var ErrAccessDenied = errors.New("publicfolder: access denied")

// Paths supplies the per-domain public-store directory. *config.Config satisfies
// it via HomedirFor, the documented domain public-store directory.
type Paths interface {
	HomedirFor(domain string) string
}

// Service resolves callers to their domain's public-folder store. It holds no
// store handles; each call opens and closes a store, matching the rest of the
// codebase's per-operation store lifetime.
type Service struct {
	paths  Paths
	bridge RemoteBridge
}

// New returns a Service resolving public stores through paths.
func New(paths Paths) *Service { return &Service{paths: paths} }

// SetBridge attaches an optional cross-pod bridge for remote domain public stores.
func (svc *Service) SetBridge(b RemoteBridge) {
	if svc != nil {
		svc.bridge = b
	}
}

func (svc *Service) remoteDomain(domain string) (int, bool) {
	if svc == nil || svc.bridge == nil {
		return 0, false
	}
	return svc.bridge.ResolveDomainRemote(strings.ToLower(strings.TrimSpace(domain)))
}

// Folder is a public folder a caller may see, carrying the caller's effective
// rights so a surface can decide read versus post without a second resolve.
type Folder struct {
	ID          int64
	ParentID    *int64 `json:"parent_id,omitempty"`
	DisplayName string
	Rights      uint32
}

// domainOf extracts the lowercased domain from an email address, or "" when the
// address carries no domain, split the way the directory assigns accounts.
func domainOf(addr string) string {
	return directory.AddressDomain(addr)
}

// ErrBadDomain refuses a domain name that is not a plain DNS name, so it can
// never name a directory outside the domain root it is joined to.
var ErrBadDomain = errors.New("publicfolder: not a domain name")

// dirFor returns the public-store directory of domain. The name reaches here from
// an admin request parameter, and the directory is the domain root joined with
// it, so a path separator or a dot segment would open another directory's store.
// The name must pass directory.ValidateDomain, the rule every domain is created
// under, and stay within the RFC 1035 253-octet maximum domain name length, so no
// store can live under a name no domain could have.
func (svc *Service) dirFor(domain string) (string, error) {
	if directory.ValidateDomain(domain) != nil {
		return "", ErrBadDomain
	}
	norm := strings.ToLower(strings.TrimSpace(domain))
	if len(norm) > 253 {
		return "", ErrBadDomain
	}
	return svc.paths.HomedirFor(norm), nil
}

// Provision ensures the domain's public store exists, creating and seeding it if
// absent. It is idempotent and is the administrator's enable action: after it the
// domain has public folders. domain is taken as given (an administrative input),
// not derived from a caller.
func (svc *Service) Provision(domain string) error {
	dir, err := svc.dirFor(domain)
	if err != nil {
		return err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.Provision(nodeID, domain)
	}
	st, err := objectstore.OpenPublic(dir)
	if err != nil {
		return err
	}
	return st.Close()
}

// DirForCaller returns the public-store directory for the caller's own domain, or
// "" when the address carries no domain. It performs no I/O and does not report
// whether the store is provisioned, it is the tenant-isolation routing in a form a
// caller (e.g. the EWS store cache) can key its own handle cache on, while keeping
// the "domain comes from the authenticated caller" rule in this one place.
func (svc *Service) DirForCaller(callerEmail string) string {
	dir, err := svc.dirFor(domainOf(callerEmail))
	if err != nil {
		return ""
	}
	return dir
}

// OpenForDomain opens an administrative handle on a domain's public store (read
// and write), without creating it. It returns ErrNotProvisioned when the domain
// has no public store. The caller owns the returned store and must Close it. This
// is for admin management, which addresses a domain directly; caller-facing
// surfaces use OpenForCaller so tenant isolation cannot be bypassed.
func (svc *Service) OpenForDomain(domain string) (*objectstore.Store, error) {
	dir, err := svc.dirFor(domain)
	if err != nil {
		return nil, err
	}
	return objectstore.OpenPublicExisting(dir)
}

// OpenForCaller opens the public store of the CALLER's own domain for reading,
// without creating it. ok is false (with a nil store and nil error) when the
// caller's domain has no public store, so a surface renders an empty result
// rather than failing. The domain is taken from callerEmail alone, the
// tenant-isolation chokepoint. The caller owns the returned store and must Close
// it when ok is true.
func (svc *Service) OpenForCaller(callerEmail string) (st *objectstore.Store, ok bool, err error) {
	dir, err := svc.dirFor(domainOf(callerEmail))
	if err != nil {
		return nil, false, nil // no domain, or none a store can live under
	}
	st, err = objectstore.OpenPublicExisting(dir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return st, true, nil
}

// closeStore closes st and records its error in *errp if no earlier error occurred.
func closeStore(st *objectstore.Store, errp *error) {
	if cerr := st.Close(); cerr != nil && *errp == nil {
		*errp = cerr
	}
}

// VisibleFolders returns the public folders in the caller's own domain that the
// caller may see, those on which the caller's effective rights include
// FrightsVisible, each with those rights. It returns nil when the caller's
// domain has no public store. This is the shared discovery the EWS, IMAP, and
// webmail surfaces all render.
func (svc *Service) VisibleFolders(callerEmail string) (out []Folder, err error) {
	if nodeID, remote := svc.remoteDomain(domainOf(callerEmail)); remote {
		return svc.bridge.VisibleFolders(nodeID, callerEmail)
	}
	st, ok, err := svc.OpenForCaller(callerEmail)
	if err != nil || !ok {
		return nil, err
	}
	defer closeStore(st, &err)

	all, err := st.ListFolders()
	if err != nil {
		return nil, err
	}
	user := strings.ToLower(callerEmail)
	for _, f := range all {
		rights, err := st.ResolvePermission(f.ID, user)
		if err != nil {
			return nil, err
		}
		if rights&mapi.FrightsVisible == 0 {
			continue
		}
		out = append(out, Folder{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName, Rights: rights})
	}
	return out, nil
}

// FolderWithGrants is the administrative view of a public folder: its identity and
// its full permission table (every member, not ACL-filtered for a caller).
type FolderWithGrants struct {
	ID          int64
	ParentID    *int64 `json:"parent_id,omitempty"`
	DisplayName string
	Grants      []objectstore.PermissionEntry
}

// Folders returns every public folder in a domain with its full permission table,
// for administrative management. It returns nil when the domain has no public store
// yet, never creating one (a management read must not provision as a side effect).
func (svc *Service) Folders(domain string) (out []FolderWithGrants, err error) {
	if _, err := svc.dirFor(domain); err != nil {
		return nil, err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.Folders(nodeID, domain)
	}
	st, err := svc.OpenForDomain(domain)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer closeStore(st, &err)

	folders, err := st.ListFolders()
	if err != nil {
		return nil, err
	}
	out = make([]FolderWithGrants, 0, len(folders))
	for _, f := range folders {
		grants, err := st.ListPermissions(f.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, FolderWithGrants{ID: f.ID, ParentID: f.ParentID, DisplayName: f.DisplayName, Grants: grants})
	}
	return out, nil
}

// CreateFolder provisions the domain's public store if absent and creates a folder
// named name directly under its IPM subtree, returning the new folder id. Creating
// the first folder is what enables a domain's public folders.
func (svc *Service) CreateFolder(domain, name string) (fid int64, err error) {
	return svc.CreateSubfolder(domain, nil, name)
}

// CreateSubfolder creates a folder under parentFID (or top-level IPM subtree
// when parentFID is nil). When parentFID is set, the child folder inherits the
// parent's ACL.
func (svc *Service) CreateSubfolder(domain string, parentFID *int64, name string) (fid int64, err error) {
	dir, err := svc.dirFor(domain)
	if err != nil {
		return 0, err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		if parentFID == nil {
			return svc.bridge.CreateFolder(nodeID, domain, name)
		}
		return svc.bridge.CreateSubfolder(nodeID, domain, "", parentFID, name)
	}
	st, err := objectstore.OpenPublic(dir)
	if err != nil {
		return 0, err
	}
	defer closeStore(st, &err)
	if err := ensureParentExists(st, parentFID); err != nil {
		return 0, err
	}
	fid, err = st.CreateFolder(parentFID, name)
	if err != nil || parentFID == nil {
		return fid, err
	}
	if copyErr := st.CopyPermissions(*parentFID, fid); copyErr != nil {
		return 0, copyErr
	}
	return fid, nil
}

func ensureParentExists(st *objectstore.Store, parentFID *int64) error {
	if parentFID == nil {
		return nil
	}
	_, found, err := st.FolderInfoByID(*parentFID)
	if err != nil {
		return err
	}
	if !found {
		return objectstore.ErrNotFound
	}
	return nil
}

// CreateSubfolderForCaller checks FrightsCreateSubfolder on parentFID for
// callerEmail, creates the subfolder, copies the parent ACL, and grants the
// creator RightsOwner.
func (svc *Service) CreateSubfolderForCaller(callerEmail string, parentFID int64, name string) (fid int64, err error) {
	domain := domainOf(callerEmail)
	if _, err := svc.dirFor(domain); err != nil {
		return 0, ErrAccessDenied
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.CreateSubfolder(nodeID, domain, callerEmail, &parentFID, name)
	}
	st, ok, err := svc.OpenForCaller(callerEmail)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrAccessDenied
	}
	defer closeStore(st, &err)
	caller := strings.ToLower(strings.TrimSpace(callerEmail))
	rights, err := st.ResolvePermission(parentFID, caller)
	if err != nil {
		return 0, err
	}
	if rights&mapi.FrightsCreateSubfolder == 0 {
		return 0, ErrAccessDenied
	}
	fid, err = st.CreateFolder(&parentFID, name)
	if err != nil {
		return 0, err
	}
	if copyErr := st.CopyPermissions(parentFID, fid); copyErr != nil {
		return 0, copyErr
	}
	ownerGrant := []objectstore.PermissionChange{{
		Op:       objectstore.PermAdd,
		Username: caller,
		Rights:   mapi.RightsOwner,
	}}
	if modErr := st.ModifyPermissions(fid, false, ownerGrant); modErr != nil {
		return 0, modErr
	}
	return fid, nil
}

// RenameFolder renames a non-structural public folder in place.
func (svc *Service) RenameFolder(domain string, fid int64, newName string) (err error) {
	if fid < int64(mapi.PublicFIDUnassignedStart) {
		return ErrStructuralFolder
	}
	if _, err := svc.dirFor(domain); err != nil {
		return err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.RenameFolder(nodeID, domain, fid, newName)
	}
	st, err := svc.OpenForDomain(domain)
	if err != nil {
		return err
	}
	defer closeStore(st, &err)
	return st.SetFolderName(fid, newName)
}

// DeleteFolder removes an administrator-created public folder by id. It refuses a
// structural id (below PublicFIDUnassignedStart) with ErrStructuralFolder so a
// request cannot delete the store's skeleton, and ErrNotProvisioned when the domain
// has no public store.
func (svc *Service) DeleteFolder(domain string, fid int64) (err error) {
	if fid < int64(mapi.PublicFIDUnassignedStart) {
		return ErrStructuralFolder
	}
	if _, err := svc.dirFor(domain); err != nil {
		return err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.DeleteFolder(nodeID, domain, fid)
	}
	st, err := svc.OpenForDomain(domain)
	if err != nil {
		return err
	}
	defer closeStore(st, &err)
	return st.DeleteFolder(fid)
}

// Grant applies one permission change (an add/modify/remove the admin has already
// shaped) to a public folder. The store must already exist; it is never created by
// a grant.
func (svc *Service) Grant(domain string, fid int64, change objectstore.PermissionChange) (err error) {
	if _, err := svc.dirFor(domain); err != nil {
		return err
	}
	if nodeID, remote := svc.remoteDomain(domain); remote {
		return svc.bridge.Grant(nodeID, domain, fid, change)
	}
	st, err := svc.OpenForDomain(domain)
	if err != nil {
		return err
	}
	defer closeStore(st, &err)
	return st.ModifyPermissions(fid, false, []objectstore.PermissionChange{change})
}
