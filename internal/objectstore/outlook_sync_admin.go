package objectstore

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

// ErrInvalidInput reports a caller-supplied argument that violates domain or protocol rules.
var ErrInvalidInput = errors.New("objectstore: invalid input")

const outlookSyncFuzzyContains = 0x00000001 | 0x00010000

// SearchFolderSummary is the portable administrative/summary view of one Finder search folder.
type SearchFolderSummary struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	From          string   `json:"from,omitempty"`
	Subject       string   `json:"subject,omitempty"`
	Body          string   `json:"body,omitempty"`
	HasAttachment bool     `json:"has_attachment,omitempty"`
	BaseFolders   []string `json:"base_folders,omitempty"`
	Custom        bool     `json:"custom,omitempty"`
	GUID          string   `json:"guid,omitempty"`
}

// SearchFolderInput holds editable fields for creating or updating a Finder search folder.
type SearchFolderInput struct {
	Name          string   `json:"name"`
	From          string   `json:"from,omitempty"`
	Subject       string   `json:"subject,omitempty"`
	Body          string   `json:"body,omitempty"`
	HasAttachment bool     `json:"has_attachment,omitempty"`
	BaseFolders   []string `json:"base_folders,omitempty"`
}

// ResolveFolderSlug maps a well-known folder slug or f<id> token to a private folder id.
func (s *Store) ResolveFolderSlug(slug string) (int64, bool) {
	norm := strings.ToLower(strings.TrimSpace(slug))
	if fid, ok := builtinFolderIDBySlug(norm); ok {
		return fid, true
	}
	if !strings.HasPrefix(norm, "f") || len(norm) < 2 {
		return 0, false
	}
	fid, err := strconv.ParseInt(norm[1:], 10, 64)
	if err != nil || fid <= 0 {
		return 0, false
	}
	exists, eErr := s.FolderExists(fid)
	if eErr != nil || !exists {
		return 0, false
	}
	return fid, true
}

func builtinFolderIDBySlug(slug string) (int64, bool) {
	switch slug {
	case "inbox":
		return int64(mapi.PrivateFIDInbox), true
	case "sent", "sentitems":
		return int64(mapi.PrivateFIDSentItems), true
	case "drafts":
		return int64(mapi.PrivateFIDDraft), true
	case "archive":
		return int64(mapi.PrivateFIDArchive), true
	case "junk", "spam":
		return int64(mapi.PrivateFIDJunk), true
	case "trash", "deleted", "deleteditems":
		return int64(mapi.PrivateFIDDeletedItems), true
	default:
		return 0, false
	}
}

func folderSlugForSummary(fid int64) string {
	if slug, ok := builtinFolderSlugs[fid]; ok {
		return slug
	}
	return "f" + strconv.FormatInt(fid, 10)
}

func defaultSimpleSearchScope() []int64 {
	return []int64{
		int64(mapi.PrivateFIDInbox),
		int64(mapi.PrivateFIDSentItems),
		int64(mapi.PrivateFIDArchive),
	}
}

// ListSearchFoldersSummary materializes inactive SFInfo definitions if present
// and returns summaries for every search folder under Finder.
func (s *Store) ListSearchFoldersSummary() ([]SearchFolderSummary, error) {
	if err := s.MaterializeSearchFolderDefinitions(); err != nil {
		return nil, err
	}
	folders, err := s.SearchFolderChildren(int64(mapi.PrivateFIDFinder))
	if err != nil {
		return nil, err
	}
	out := make([]SearchFolderSummary, 0, len(folders))
	for i := range folders {
		sum, sErr := s.summarizeSearchFolder(folders[i].ID, folders[i].DisplayName)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, sum)
	}
	return out, nil
}

// ListSearchFoldersReadOnly lists existing search folders under Finder without
// mutating the store (safe for read-only admin and Helpdesk queries).
func (s *Store) ListSearchFoldersReadOnly() ([]SearchFolderSummary, error) {
	folders, err := s.SearchFolderChildren(int64(mapi.PrivateFIDFinder))
	if err != nil {
		return nil, err
	}
	out := make([]SearchFolderSummary, 0, len(folders))
	for i := range folders {
		sum, sErr := s.summarizeSearchFolder(folders[i].ID, folders[i].DisplayName)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, sum)
	}
	return out, nil
}

// ListQuickStepsReadOnly returns Quick Steps without creating the Quick Step
// Settings folder when it does not exist yet.
func (s *Store) ListQuickStepsReadOnly() ([]oxcfg.QuickStep, error) {
	fid, ok := s.existingQuickStepFolder()
	if !ok {
		return []oxcfg.QuickStep{}, nil
	}
	ids, err := s.FindAssociatedMessagesByClass(fid, oxcfg.QuickStepMessageClass)
	if err != nil {
		return nil, err
	}
	out := make([]oxcfg.QuickStep, 0, len(ids))
	for _, id := range ids {
		if qs, found := s.readQuickStepMessage(id); found {
			out = append(out, qs)
		}
	}
	sortQuickSteps(out)
	return out, nil
}

func (s *Store) existingQuickStepFolder() (int64, bool) {
	if fid, ok := s.findQuickStepFolderFromRen(); ok {
		return fid, true
	}
	parent := s.ipmSubtree()
	fid, ok, err := s.FolderByName(&parent, oxcfg.QuickStepFolderName)
	if err != nil || !ok {
		return 0, false
	}
	return fid, true
}

func sortQuickSteps(out []oxcfg.QuickStep) {
	slices.SortFunc(out, func(a, b oxcfg.QuickStep) int {
		if a.Ordinal != b.Ordinal {
			return a.Ordinal - b.Ordinal
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
}

// CreateSearchFolderSimple creates a Finder search folder from simple fields
// and keeps its Common Views SFInfo definition synchronized.
func (s *Store) CreateSearchFolderSimple(in SearchFolderInput) (SearchFolderSummary, error) {
	name, err := validSearchFolderName(in.Name)
	if err != nil {
		return SearchFolderSummary{}, err
	}
	criteria, err := s.buildSimpleSearchCriteria(in)
	if err != nil {
		return SearchFolderSummary{}, err
	}
	fid, err := s.CreateSearchFolder(int64(mapi.PrivateFIDFinder), name)
	if err != nil {
		return SearchFolderSummary{}, err
	}
	if err := s.SetSearchCriteria(fid, criteria); err != nil {
		return SearchFolderSummary{}, errors.Join(err, s.DeleteFolder(fid))
	}
	if err := s.SyncSearchFolderDefinition(fid); err != nil {
		return SearchFolderSummary{}, errors.Join(err, s.DeleteFolder(fid))
	}
	return s.summarizeSearchFolder(fid, name)
}

// UpdateSearchFolderSimple renames and optionally updates criteria for a Finder
// search folder. Custom criteria written by Outlook are preserved on rename.
func (s *Store) UpdateSearchFolderSimple(fid int64, in SearchFolderInput) (SearchFolderSummary, error) {
	name, err := validSearchFolderName(in.Name)
	if err != nil {
		return SearchFolderSummary{}, err
	}
	if err := s.requireSearchFolder(fid); err != nil {
		return SearchFolderSummary{}, err
	}
	cur, err := s.summarizeSearchFolder(fid, name)
	if err != nil {
		return SearchFolderSummary{}, err
	}
	if err := s.SetFolderName(fid, name); err != nil {
		return SearchFolderSummary{}, err
	}
	if !cur.Custom {
		criteria, cErr := s.buildSimpleSearchCriteria(in)
		if cErr != nil {
			return SearchFolderSummary{}, cErr
		}
		if sErr := s.SetSearchCriteria(fid, criteria); sErr != nil {
			return SearchFolderSummary{}, sErr
		}
	}
	if err := s.SyncSearchFolderDefinition(fid); err != nil {
		return SearchFolderSummary{}, err
	}
	return s.summarizeSearchFolder(fid, name)
}

// DeleteSearchFolderByID deletes both the SFInfo definition and the Finder
// container for fid after validating that fid is a search folder.
func (s *Store) DeleteSearchFolderByID(fid int64) error {
	if err := s.requireSearchFolder(fid); err != nil {
		return err
	}
	if err := s.DeleteSearchFolderDefinition(fid); err != nil {
		return err
	}
	return s.DeleteFolder(fid)
}

func validSearchFolderName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || len([]rune(name)) > 255 {
		return "", ErrInvalidInput
	}
	return name, nil
}

func (s *Store) buildSimpleSearchCriteria(in SearchFolderInput) (SearchCriteria, error) {
	scope, err := s.resolveSimpleSearchScope(in.BaseFolders)
	if err != nil {
		return SearchCriteria{}, err
	}
	res := buildSimpleSearchRestriction(in)
	return SearchCriteria{Restriction: &res, Scope: scope, Flags: mapi.SearchRestart | mapi.SearchShallow}, nil
}

func (s *Store) resolveSimpleSearchScope(slugs []string) ([]int64, error) {
	if len(slugs) == 0 {
		return defaultSimpleSearchScope(), nil
	}
	scope := make([]int64, 0, len(slugs))
	for _, slug := range slugs {
		fid, ok := s.ResolveFolderSlug(slug)
		if !ok {
			return nil, ErrInvalidInput
		}
		if !slices.Contains(scope, fid) {
			scope = append(scope, fid)
		}
	}
	return scope, nil
}

func buildSimpleSearchRestriction(in SearchFolderInput) mapi.Restriction {
	var terms []mapi.Restriction
	if from := strings.TrimSpace(in.From); from != "" {
		terms = append(terms, RuleAny(
			simpleContainsTerm(mapi.PrSentRepresentingName, from),
			simpleContainsTerm(mapi.PrSentRepresentingSmtpAddress, from),
		))
	}
	if subj := strings.TrimSpace(in.Subject); subj != "" {
		terms = append(terms, simpleContainsTerm(mapi.PrSubject, subj))
	}
	if body := strings.TrimSpace(in.Body); body != "" {
		terms = append(terms, simpleContainsTerm(mapi.PrBody, body))
	}
	if in.HasAttachment {
		terms = append(terms, mapi.Restriction{Type: mapi.ResBitmask, Value: mapi.BitmaskRestriction{
			Relop: mapi.BmrNez, PropTag: mapi.PrMessageFlags, Mask: uint32(mapi.MsgFlagHasAttach),
		}})
	}
	return RuleAll(terms...)
}

func simpleContainsTerm(tag mapi.PropTag, text string) mapi.Restriction {
	return mapi.Restriction{Type: mapi.ResContent, Value: mapi.ContentRestriction{
		FuzzyLevel: outlookSyncFuzzyContains,
		PropTag:    tag,
		PropVal:    mapi.TaggedPropVal{Tag: tag, Value: text},
	}}
}

func (s *Store) summarizeSearchFolder(fid int64, name string) (SearchFolderSummary, error) {
	sum := SearchFolderSummary{ID: fid, Name: name}
	ef, efErr := s.loadExtendedFolderFlags(fid)
	if efErr == nil && ef.HasSearchFolderID {
		sum.GUID = ef.SearchFolderID.String()
	}
	c, state, err := s.GetSearchCriteria(fid)
	if err != nil {
		return sum, err
	}
	if state == 0 && c.Restriction == nil {
		sum.Custom = true
		return sum, nil
	}
	if c.Restriction == nil || !decodeSimpleSearchRestriction(*c.Restriction, &sum) {
		sum.Custom = true
		return sum, nil
	}
	if !slices.Equal(c.Scope, defaultSimpleSearchScope()) {
		for _, sfid := range c.Scope {
			sum.BaseFolders = append(sum.BaseFolders, folderSlugForSummary(sfid))
		}
	}
	return sum, nil
}

func decodeSimpleSearchRestriction(r mapi.Restriction, out *SearchFolderSummary) bool {
	terms, ok := r.Value.([]mapi.Restriction)
	if r.Type != mapi.ResAnd || !ok {
		return false
	}
	for i := range terms {
		if !decodeSimpleSearchTerm(terms[i], out) {
			return false
		}
	}
	return true
}

func decodeSimpleSearchTerm(t mapi.Restriction, out *SearchFolderSummary) bool {
	switch v := t.Value.(type) {
	case mapi.ContentRestriction:
		return decodeSimpleContains(v, out)
	case []mapi.Restriction:
		return t.Type == mapi.ResOr && decodeSimpleFrom(v, out)
	case mapi.BitmaskRestriction:
		out.HasAttachment = v.Relop == mapi.BmrNez && v.PropTag == mapi.PrMessageFlags && v.Mask == uint32(mapi.MsgFlagHasAttach)
		return out.HasAttachment
	default:
		return false
	}
}

func decodeSimpleContains(c mapi.ContentRestriction, out *SearchFolderSummary) bool {
	text, ok := c.PropVal.Value.(string)
	if !ok || c.FuzzyLevel != outlookSyncFuzzyContains {
		return false
	}
	switch c.PropTag {
	case mapi.PrSubject:
		out.Subject = text
		return true
	case mapi.PrBody:
		out.Body = text
		return true
	default:
		return false
	}
}

func decodeSimpleFrom(kids []mapi.Restriction, out *SearchFolderSummary) bool {
	if len(kids) != 2 {
		return false
	}
	nameText, ok1 := simpleContainsMatch(kids[0].Value, mapi.PrSentRepresentingName)
	addrText, ok2 := simpleContainsMatch(kids[1].Value, mapi.PrSentRepresentingSmtpAddress)
	if !ok1 || !ok2 || nameText != addrText {
		return false
	}
	out.From = nameText
	return true
}

func simpleContainsMatch(raw any, wantTag mapi.PropTag) (string, bool) {
	cr, ok := raw.(mapi.ContentRestriction)
	if !ok || cr.PropTag != wantTag || cr.FuzzyLevel != outlookSyncFuzzyContains {
		return "", false
	}
	text, ok := cr.PropVal.Value.(string)
	return text, ok
}

// ValidateAndNormalizeCategoryList validates category names, color indices
// (-1..24), and keyboard shortcuts (0..11) and fills Outlook defaults.
func ValidateAndNormalizeCategoryList(in oxcfg.List) (oxcfg.List, error) {
	seen := make(map[string]bool, len(in.Categories))
	out := oxcfg.List{
		Default:       in.Default,
		LastSaved:     in.LastSaved,
		LastSavedTime: in.LastSavedTime,
		OtherAttrs:    in.OtherAttrs,
	}
	for i := range in.Categories {
		cat, ok, err := normalizeCategoryEntry(in.Categories[i], seen)
		if err != nil {
			return oxcfg.List{}, err
		}
		if ok {
			out.Categories = append(out.Categories, cat)
		}
	}
	oxcfg.EnsureCategoryDefaults(&out, time.Now().UTC())
	return out, nil
}

func normalizeCategoryEntry(c oxcfg.Category, seen map[string]bool) (oxcfg.Category, bool, error) {
	if err := oxcfg.ValidateCategoryName(c.Name); err != nil {
		return oxcfg.Category{}, false, ErrInvalidInput
	}
	name := strings.TrimSpace(c.Name)
	key := strings.ToLower(name)
	if seen[key] {
		return oxcfg.Category{}, false, nil
	}
	seen[key] = true
	if c.Color < -1 || c.Color >= len(oxcfg.PaletteHex) {
		return oxcfg.Category{}, false, ErrInvalidInput
	}
	if sc := strings.TrimSpace(c.KeyboardShortcut); sc != "" {
		n, err := strconv.Atoi(sc)
		if err != nil || n < 0 || n > 11 {
			return oxcfg.Category{}, false, ErrInvalidInput
		}
		c.KeyboardShortcut = strconv.Itoa(n)
	}
	c.Name = name
	return c, true, nil
}
