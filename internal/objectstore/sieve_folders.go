package objectstore

import (
	"errors"
	"fmt"
	"strings"

	"hermex/internal/mapi"
)

// FolderPathInfo pairs a client-visible folder id with its full hierarchy path
// (slash-delimited, INBOX normalized to "INBOX") and optional RFC 6154 SPECIAL-USE tag.
type FolderPathInfo struct {
	ID         int64
	ParentID   *int64
	Name       string
	Path       string
	SpecialUse string
	Subscribed bool
}

// SpecialUseFolderID maps an RFC 6154 / RFC 8579 SPECIAL-USE attribute to the
// mailbox's well-known built-in PrivateFID constant.
func SpecialUseFolderID(attr string) (int64, bool) {
	switch strings.ToLower(strings.TrimSpace(attr)) {
	case `\sent`:
		return int64(mapi.PrivateFIDSentItems), true
	case `\trash`:
		return int64(mapi.PrivateFIDDeletedItems), true
	case `\drafts`:
		return int64(mapi.PrivateFIDDraft), true
	case `\junk`:
		return int64(mapi.PrivateFIDJunk), true
	case `\snoozed`:
		return int64(mapi.PrivateFIDSnoozed), true
	case `\archive`:
		return int64(mapi.PrivateFIDArchive), true
	default:
		return 0, false
	}
}

// FolderSpecialUse returns the RFC 6154 SPECIAL-USE attribute for a built-in
// folder ID, or empty string for ordinary folders.
func FolderSpecialUse(folderID int64) string {
	switch folderID {
	case int64(mapi.PrivateFIDSentItems):
		return `\Sent`
	case int64(mapi.PrivateFIDDeletedItems):
		return `\Trash`
	case int64(mapi.PrivateFIDDraft):
		return `\Drafts`
	case int64(mapi.PrivateFIDJunk):
		return `\Junk`
	case int64(mapi.PrivateFIDSnoozed):
		return `\Snoozed`
	case int64(mapi.PrivateFIDArchive):
		return `\Archive`
	default:
		return ""
	}
}

// FolderPaths returns all client-visible folders with derived "/" paths and
// built-in special-use attributes.
func (s *Store) FolderPaths() ([]FolderPathInfo, error) {
	folders, err := s.ListFolders()
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]FolderInfo, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
	}
	out := make([]FolderPathInfo, 0, len(folders))
	for _, f := range folders {
		path := deriveFolderPath(f, byID)
		out = append(out, FolderPathInfo{
			ID:         f.ID,
			ParentID:   f.ParentID,
			Name:       f.DisplayName,
			Path:       path,
			SpecialUse: FolderSpecialUse(f.ID),
			Subscribed: f.Subscribed,
		})
	}
	return out, nil
}

func deriveFolderPath(f FolderInfo, byID map[int64]FolderInfo) string {
	parts := []string{f.DisplayName}
	cur := f
	for cur.ParentID != nil {
		parent, ok := byID[*cur.ParentID]
		if !ok {
			break
		}
		parts = append(parts, parent.DisplayName)
		cur = parent
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	if len(parts) == 1 && strings.EqualFold(parts[0], "INBOX") {
		return "INBOX"
	}
	return strings.Join(parts, "/")
}

// ResolveMailboxByObjectID maps an RFC 8474 / RFC 9042 MAILBOXID back to its
// current folder ID and hierarchy path inside this store, surviving renames.
func (s *Store) ResolveMailboxByObjectID(objectID string) (int64, string, bool, error) {
	want := strings.TrimSpace(objectID)
	if want == "" {
		return 0, "", false, nil
	}
	paths, err := s.FolderPaths()
	if err != nil {
		return 0, "", false, err
	}
	for i := range paths {
		if s.MailboxObjectID(paths[i].ID) == want {
			return paths[i].ID, paths[i].Path, true, nil
		}
	}
	return 0, "", false, nil
}

// ResolveFolderPath looks up a mailbox folder by its slash-delimited hierarchy
// path. "INBOX" matches case-insensitively.
func (s *Store) ResolveFolderPath(path string) (int64, bool, error) {
	segs, err := parseFolderSegments(path)
	if err != nil {
		return 0, false, nil
	}
	if len(segs) == 1 && strings.EqualFold(segs[0], "INBOX") {
		return int64(mapi.PrivateFIDInbox), true, nil
	}
	var parent *int64
	var cur int64
	for _, seg := range segs {
		fid, ok, err := s.FolderByName(parent, seg)
		if err != nil || !ok {
			return 0, false, err
		}
		cur = fid
		p := fid
		parent = &p
	}
	return cur, true, nil
}

// EnsureFolderPath resolves a slash-delimited mailbox path, creating any missing
// intermediate or leaf folders along the hierarchy.
func (s *Store) EnsureFolderPath(path string) (int64, error) {
	segs, err := parseFolderSegments(path)
	if err != nil {
		return 0, err
	}
	if len(segs) == 1 && strings.EqualFold(segs[0], "INBOX") {
		return int64(mapi.PrivateFIDInbox), nil
	}
	var parent *int64
	var cur int64
	for _, seg := range segs {
		fid, err := s.ensureFolderSegment(parent, seg)
		if err != nil {
			return 0, err
		}
		cur = fid
		p := fid
		parent = &p
	}
	return cur, nil
}

func (s *Store) ensureFolderSegment(parent *int64, name string) (int64, error) {
	fid, ok, err := s.FolderByName(parent, name)
	if err != nil {
		return 0, err
	}
	if ok {
		return fid, nil
	}
	fid, err = s.CreateFolder(parent, name)
	if errors.Is(err, ErrFolderExists) {
		again, found, lookupErr := s.FolderByName(parent, name)
		if lookupErr != nil {
			return 0, lookupErr
		}
		if found {
			return again, nil
		}
	}
	return fid, err
}

func parseFolderSegments(path string) ([]string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") {
		return nil, fmt.Errorf("objectstore: invalid folder path %q", path)
	}
	if strings.ContainsRune(trimmed, 0) {
		return nil, fmt.Errorf("objectstore: null byte in folder path")
	}
	parts := strings.Split(trimmed, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("objectstore: invalid folder path segment %q", seg)
		}
	}
	return parts, nil
}
