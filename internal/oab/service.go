package oab

import (
	"context"
	"crypto/sha1" // #nosec G401 G505 -- [MS-OXWOAB] section 3.1.5.1 requires SHA-1 checksums in oab.xml
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

const (
	manifestFileName = "oab.xml"
	snapshotDirName  = ".snap"
	oabFileMode      = 0o600
	oabDirMode       = 0o700
)

var (
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	lzxFilePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-(data|lng0409|mac0409|binpatch)-[1-9][0-9]*\.lzx$`)
)

// Store defines the directory operations required by the OAB generator and HTTP server.
type Store interface {
	GetOABSettings() (directory.OABSettings, bool, error)
	ListOABTenantScopes() ([]directory.OABTenantScope, error)
	EnsureOABTenant(scopeType string, scopeID int64) (directory.OABTenantState, error)
	GetOABTenantByScope(scopeType string, scopeID int64) (directory.OABTenantState, bool, error)
	ListOABTenants() ([]directory.OABTenantState, error)
	UpdateOABTenantBuild(oabGUID string, builtAt int64, lastErr string) error
	EnsureOABOAL(oabGUID, listKey string) (directory.OABOALState, error)
	SaveOABOAL(st directory.OABOALState) error
	ListOABRecordsForScope(scopeType string, scopeID int64) ([]directory.OABRecord, error)
}

// Service generates, caches, maintains, and resolves Offline Address Book artifacts.
type Service struct {
	rootDir string
	store   Store
	art     ArtifactStore
	be      oabBackend
	logger  *logging.Logger

	mu          sync.Mutex
	tenantLocks map[string]*sync.Mutex
}

// New constructs an OAB Service backed by MariaDB when store implements
// ArtifactStore, or storing tenant bundles under rootDir otherwise.
func New(rootDir string, store Store, logger *logging.Logger) *Service {
	be, art := selectBackend(rootDir, store)
	return &Service{
		rootDir:     rootDir,
		store:       store,
		art:         art,
		be:          be,
		logger:      logger,
		tenantLocks: map[string]*sync.Mutex{},
	}
}

func (s *Service) lockForTenant(key string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.tenantLocks[key]
	if !ok {
		m = &sync.Mutex{}
		s.tenantLocks[key] = m
	}
	return m
}

// ValidateUUID reports whether guid is a canonical lowercase UUID string.
func ValidateUUID(guid string) bool {
	return uuidPattern.MatchString(guid)
}

// ValidateFileName accepts only oab.xml and strict OAL .lzx artifact filenames.
func ValidateFileName(name string) bool {
	if name == manifestFileName {
		return true
	}
	return lzxFilePattern.MatchString(name)
}

// EffectiveSettings loads stored OAB settings, falling back to enabled defaults when unset.
func (s *Service) EffectiveSettings() (directory.OABSettings, error) {
	st, found, err := s.store.GetOABSettings()
	if err != nil {
		return directory.OABSettings{}, err
	}
	if !found {
		return directory.OABSettings{
			Enabled:        true,
			RefreshMinutes: directory.DefaultOABRefreshMinutes,
			DiffRetention:  directory.DefaultOABDiffRetention,
		}, nil
	}
	return st, nil
}

// EnsureTenantBuilt guarantees a tenant GUID exists and its oab.xml bundle is cached.
func (s *Service) EnsureTenantBuilt(ctx context.Context, scopeType string, scopeID int64) (string, error) {
	tenant, err := s.store.EnsureOABTenant(scopeType, scopeID)
	if err != nil {
		return "", err
	}
	if s.be.has(tenant.OABGUID, false, manifestFileName) {
		return tenant.OABGUID, nil
	}
	built, err := s.RebuildTenant(ctx, scopeType, scopeID, false)
	if err != nil {
		return "", err
	}
	return built.OABGUID, nil
}

// RebuildTenant regenerates one tenant's 6 OAL bundles, differential patches, and oab.xml.
func (s *Service) RebuildTenant(ctx context.Context, scopeType string, scopeID int64, force bool) (directory.OABTenantState, error) {
	lock := s.lockForTenant(fmt.Sprintf("%s:%d", scopeType, scopeID))
	lock.Lock()
	defer lock.Unlock()

	releaseDB, lockErr := acquireRebuildLock(ctx, s.art, scopeType, scopeID)
	if lockErr != nil {
		return directory.OABTenantState{}, lockErr
	}
	defer releaseDB()

	settings, err := s.EffectiveSettings()
	if err != nil {
		return directory.OABTenantState{}, err
	}
	tenant, err := s.store.EnsureOABTenant(scopeType, scopeID)
	if err != nil {
		return directory.OABTenantState{}, err
	}
	if !ValidateUUID(tenant.OABGUID) {
		return directory.OABTenantState{}, s.failBuild(tenant, fmt.Errorf("oab: invalid tenant guid %q", tenant.OABGUID))
	}
	if err := s.rebuildTenantArtifacts(tenant, scopeType, scopeID, settings.DiffRetention, force); err != nil {
		return directory.OABTenantState{}, s.failBuild(tenant, err)
	}

	now := time.Now().Unix()
	if err := s.store.UpdateOABTenantBuild(tenant.OABGUID, now, ""); err != nil {
		return directory.OABTenantState{}, err
	}
	s.emitBuildEvent(scopeType, scopeID, tenant.OABGUID, force)
	out, _, err := s.store.GetOABTenantByScope(scopeType, scopeID)
	return out, err
}

func (s *Service) rebuildTenantArtifacts(tenant directory.OABTenantState, scopeType string, scopeID int64, diffRet int, force bool) error {
	recs, err := s.store.ListOABRecordsForScope(scopeType, scopeID)
	if err != nil {
		return err
	}
	existing := loadExistingManifestFromBackend(s.be, tenant.OABGUID)
	manifestOALs, keepFiles, err := s.buildAllOALs(tenant.OABGUID, recs, diffRet, force, existing)
	if err != nil {
		return err
	}
	manifestBytes, err := BuildManifest(manifestOALs)
	if err != nil {
		return err
	}
	if err := s.be.write(tenant.OABGUID, false, manifestFileName, manifestBytes); err != nil {
		return err
	}
	keepFiles[manifestFileName] = true
	if pErr := s.be.prune(tenant.OABGUID, false, keepFiles); pErr != nil {
		s.emitError("oab.prune.fail", pErr)
	}
	return nil
}

func (s *Service) failBuild(tenant directory.OABTenantState, err error) error {
	if saveErr := s.store.UpdateOABTenantBuild(tenant.OABGUID, time.Now().Unix(), err.Error()); saveErr != nil {
		s.emitError("oab.state.update_fail", saveErr)
	}
	return err
}

func (s *Service) buildAllOALs(oabGUID string, recs []directory.OABRecord, diffRet int, force bool, existing map[string]ManifestOAL) ([]ManifestOAL, map[string]bool, error) {
	keepFiles := map[string]bool{}
	keepSnaps := map[string]bool{}
	manifests := make([]ManifestOAL, 0, len(AddressListSpecs))
	for i := range AddressListSpecs {
		spec := AddressListSpecs[i]
		mOAL, oalFiles, oalSnaps, err := s.buildOneOAL(oabGUID, spec, recs, diffRet, force, existing[spec.Key])
		if err != nil {
			return nil, nil, err
		}
		manifests = append(manifests, mOAL)
		for k := range oalFiles {
			keepFiles[k] = true
		}
		for k := range oalSnaps {
			keepSnaps[k] = true
		}
	}
	if pErr := s.be.prune(oabGUID, true, keepSnaps); pErr != nil {
		s.emitError("oab.prune_snap.fail", pErr)
	}
	return manifests, keepFiles, nil
}

type oalArtifactPlan struct {
	state       directory.OABOALState
	dn          string
	prevSeq     int
	needBuild   bool
	oalRecords  []Record
	contentHash string
	prevOAL     ManifestOAL
	hasPrev     bool
}

func (s *Service) buildOneOAL(oabGUID string, spec ListSpec, recs []directory.OABRecord, diffRet int, force bool, prevManifest ManifestOAL) (ManifestOAL, map[string]bool, map[string]bool, error) {
	state, err := s.store.EnsureOABOAL(oabGUID, spec.Key)
	if err != nil {
		return ManifestOAL{}, nil, nil, err
	}
	plan, err := prepareOALPlan(s.be, oabGUID, spec, state, recs, force, prevManifest)
	if err != nil {
		return ManifestOAL{}, nil, nil, err
	}
	if !plan.needBuild {
		files, snaps := keepSetFromManifest(prevManifest)
		return prevManifest, files, snaps, nil
	}
	manifest, files, snapName, err := writeOALArtifacts(s.be, oabGUID, spec, &plan, diffRet)
	if err != nil {
		return ManifestOAL{}, nil, nil, err
	}
	if err := s.store.SaveOABOAL(plan.state); err != nil {
		return ManifestOAL{}, nil, nil, err
	}
	snaps := map[string]bool{}
	if snapName != "" {
		snaps[snapName] = true
	}
	return manifest, files, snaps, nil
}

func prepareOALPlan(be oabBackend, oabGUID string, spec ListSpec, st directory.OABOALState, recs []directory.OABRecord, force bool, prev ManifestOAL) (oalArtifactPlan, error) {
	oalRecs := filterAndSortOAL(spec, recs)
	hash, err := hashOABRecords(spec.Key, oalRecs)
	if err != nil {
		return oalArtifactPlan{}, err
	}
	hasPrev := prev.ID == st.OALGUID && prev.Full.Seq == st.Seq && st.Seq > 0
	diskReady := hasPrev && filesExistInBackend(be, oabGUID, prev)
	needBuild := force || st.Seq == 0 || st.ContentHash != hash || !diskReady
	return oalArtifactPlan{
		state:       st,
		dn:          oalDistinguishedName(spec, st.OALGUID),
		prevSeq:     st.Seq,
		needBuild:   needBuild,
		oalRecords:  oalRecs,
		contentHash: hash,
		prevOAL:     prev,
		hasPrev:     hasPrev,
	}, nil
}

func writeOALArtifacts(be oabBackend, oabGUID string, spec ListSpec, plan *oalArtifactPlan, diffRet int) (ManifestOAL, map[string]bool, string, error) {
	nextSeq := plan.prevSeq + 1
	fullRaw, err := BuildFullDetails(HeaderMeta{
		Name:          spec.Name,
		DN:            plan.dn,
		Seq:           uint32(nextSeq), // #nosec G115 -- monotonic positive sequence number
		ContainerGUID: plan.state.OALGUID,
	}, plan.oalRecords)
	if err != nil {
		return ManifestOAL{}, nil, "", err
	}
	fullLZX := WrapLZX(fullRaw)
	fullFile := fmt.Sprintf("%s-data-%d.lzx", plan.state.OALGUID, nextSeq)
	if err := be.write(oabGUID, false, fullFile, fullLZX); err != nil {
		return ManifestOAL{}, nil, "", err
	}

	tmplRaw := BuildDisplayTemplate(spec.Key)
	tmplLZX := WrapLZX(tmplRaw)
	tmplSHA := sha1Hex(tmplLZX)
	winFile := fmt.Sprintf("%s-lng0409-%d.lzx", plan.state.OALGUID, nextSeq)
	macFile := fmt.Sprintf("%s-mac0409-%d.lzx", plan.state.OALGUID, nextSeq)
	if err := be.write(oabGUID, false, winFile, tmplLZX); err != nil {
		return ManifestOAL{}, nil, "", err
	}
	if err := be.write(oabGUID, false, macFile, tmplLZX); err != nil {
		return ManifestOAL{}, nil, "", err
	}

	snapName := fmt.Sprintf("%s-full-%d.raw", plan.state.OALGUID, nextSeq)
	diffs, err := buildRetainedDiffs(be, oabGUID, plan, nextSeq, fullRaw, diffRet)
	if err != nil {
		return ManifestOAL{}, nil, "", err
	}
	if err := be.write(oabGUID, true, snapName, fullRaw); err != nil {
		return ManifestOAL{}, nil, "", err
	}

	manifest := ManifestOAL{
		ID:   plan.state.OALGUID,
		DN:   plan.dn,
		Name: spec.Name,
		Full: ManifestFileRef{
			Seq: nextSeq, Ver: 32, Size: int64(len(fullLZX)),
			UncompressedSize: int64(len(fullRaw)), SHA: sha1Hex(fullLZX), File: fullFile,
		},
		Templates: []ManifestFileRef{
			{Seq: nextSeq, Ver: 7, Size: int64(len(tmplLZX)), UncompressedSize: int64(len(tmplRaw)), SHA: tmplSHA, LangID: "0409", Type: "windows", File: winFile},
			{Seq: nextSeq, Ver: 7, Size: int64(len(tmplLZX)), UncompressedSize: int64(len(tmplRaw)), SHA: tmplSHA, LangID: "0409", Type: "mac", File: macFile},
		},
		Diffs: diffs,
	}

	plan.state.Seq = nextSeq
	plan.state.RecordCount = len(plan.oalRecords)
	plan.state.ContentHash = plan.contentHash
	plan.state.FullSize = int64(len(fullLZX))
	plan.state.UncompressedSize = int64(len(fullRaw))
	plan.state.DiffCount = len(diffs)
	plan.state.UpdatedAt = time.Now().Unix()

	files := filesFromManifest(manifest)
	return manifest, files, snapName, nil
}

func collectExistingDiffs(be oabBackend, oabGUID string, plan *oalArtifactPlan) []ManifestFileRef {
	if !plan.hasPrev {
		return nil
	}
	var retained []ManifestFileRef
	for i := range plan.prevOAL.Diffs {
		df := plan.prevOAL.Diffs[i]
		if df.File == "" {
			continue
		}
		if be.has(oabGUID, false, df.File) {
			retained = append(retained, df)
		}
	}
	return retained
}

func buildRetainedDiffs(be oabBackend, oabGUID string, plan *oalArtifactPlan, nextSeq int, newFull []byte, diffRet int) ([]ManifestFileRef, error) {
	if diffRet <= 0 || plan.prevSeq <= 0 {
		return nil, nil
	}
	retained := collectExistingDiffs(be, oabGUID, plan)
	prevSnap := fmt.Sprintf("%s-full-%d.raw", plan.state.OALGUID, plan.prevSeq)
	oldFull, _, err := be.read(oabGUID, true, prevSnap)
	if err == nil {
		ref, buildErr := writeDiffPatchFile(be, oabGUID, plan.state.OALGUID, nextSeq, oldFull, newFull)
		if buildErr != nil {
			return nil, buildErr
		}
		retained = append(retained, ref)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(retained) > diffRet {
		retained = retained[len(retained)-diffRet:]
	}
	return retained, nil
}

func writeDiffPatchFile(be oabBackend, oabGUID, oalGUID string, nextSeq int, oldFull, newFull []byte) (ManifestFileRef, error) {
	patchBytes, err := BuildDiffPatch(oldFull, newFull)
	if err != nil {
		return ManifestFileRef{}, err
	}
	patchFile := fmt.Sprintf("%s-binpatch-%d.lzx", oalGUID, nextSeq)
	if err := be.write(oabGUID, false, patchFile, patchBytes); err != nil {
		return ManifestFileRef{}, err
	}
	return ManifestFileRef{
		Seq:              nextSeq,
		Ver:              32,
		Size:             int64(len(patchBytes)),
		UncompressedSize: int64(len(newFull)),
		SHA:              sha1Hex(patchBytes),
		File:             patchFile,
	}, nil
}

func filesFromManifest(m ManifestOAL) map[string]bool {
	files := map[string]bool{}
	if m.Full.File != "" {
		files[m.Full.File] = true
	}
	for i := range m.Templates {
		if m.Templates[i].File != "" {
			files[m.Templates[i].File] = true
		}
	}
	for i := range m.Diffs {
		if m.Diffs[i].File != "" {
			files[m.Diffs[i].File] = true
		}
	}
	return files
}

func keepSetFromManifest(m ManifestOAL) (map[string]bool, map[string]bool) {
	snaps := map[string]bool{}
	if m.Full.Seq > 0 && m.ID != "" {
		snaps[fmt.Sprintf("%s-full-%d.raw", m.ID, m.Full.Seq)] = true
	}
	return filesFromManifest(m), snaps
}

func filesExistInBackend(be oabBackend, oabGUID string, m ManifestOAL) bool {
	paths := []string{m.Full.File}
	for i := range m.Templates {
		paths = append(paths, m.Templates[i].File)
	}
	for i := range m.Diffs {
		paths = append(paths, m.Diffs[i].File)
	}
	for i := range paths {
		if paths[i] == "" || !be.has(oabGUID, false, paths[i]) {
			return false
		}
	}
	return true
}

func loadExistingManifestFromBackend(be oabBackend, oabGUID string) map[string]ManifestOAL {
	out := map[string]ManifestOAL{}
	raw, _, err := be.read(oabGUID, false, manifestFileName)
	if err != nil {
		return out
	}
	oals, err := ParseManifest(raw)
	if err != nil {
		return out
	}
	byName := map[string]string{}
	for i := range AddressListSpecs {
		byName[AddressListSpecs[i].Name] = AddressListSpecs[i].Key
	}
	for i := range oals {
		if key, ok := byName[oals[i].Name]; ok {
			out[key] = oals[i]
		}
	}
	return out
}

func pruneDir(dir string, keep map[string]bool, preserveSubdir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for i := range entries {
		name := entries[i].Name()
		if name == preserveSubdir || keep[name] {
			continue
		}
		if rmErr := os.RemoveAll(filepath.Join(dir, name)); rmErr != nil {
			continue
		}
	}
}

// RebuildAll regenerates OAB bundles for all active tenant scopes and prunes orphaned dirs.
func (s *Service) RebuildAll(ctx context.Context, force bool) ([]directory.OABTenantState, error) {
	scopes, err := s.store.ListOABTenantScopes()
	if err != nil {
		return nil, err
	}
	activeGUIDs := map[string]bool{}
	var errs []error
	for i := range scopes {
		st, err := s.RebuildTenant(ctx, scopes[i].ScopeType, scopes[i].ScopeID, force)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		activeGUIDs[st.OABGUID] = true
	}
	s.pruneOrphanedTenantDirs(activeGUIDs)
	states, listErr := s.store.ListOABTenants()
	if listErr != nil {
		errs = append(errs, listErr)
	}
	return states, errors.Join(errs...)
}

func (s *Service) pruneOrphanedTenantDirs(activeGUIDs map[string]bool) {
	if len(activeGUIDs) == 0 {
		tenants, err := s.store.ListOABTenants()
		if err != nil {
			return
		}
		for i := range tenants {
			activeGUIDs[tenants[i].OABGUID] = true
		}
	}
	if err := s.be.pruneOrphanTenants(activeGUIDs); err != nil {
		s.emitError("oab.prune.fail", err)
	}
}

// RunMaintenance periodically refreshes all tenant OAB bundles according to DB settings.
func (s *Service) RunMaintenance(ctx context.Context) {
	s.runCycle(ctx)
	for {
		interval := s.nextInterval()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			s.runCycle(ctx)
		}
	}
}

func (s *Service) runCycle(ctx context.Context) {
	settings, err := s.EffectiveSettings()
	if err != nil {
		s.emitError("oab.settings.read_fail", err)
		return
	}
	if !settings.Enabled {
		return
	}
	if _, err := s.RebuildAll(ctx, false); err != nil {
		s.emitError("oab.rebuild.fail", err)
	}
}

func (s *Service) nextInterval() time.Duration {
	settings, err := s.EffectiveSettings()
	if err != nil || settings.RefreshMinutes < directory.MinOABRefreshMinutes {
		return time.Duration(directory.DefaultOABRefreshMinutes) * time.Minute
	}
	if !settings.Enabled {
		return time.Minute
	}
	return time.Duration(settings.RefreshMinutes) * time.Minute
}

// OpenFile validates guid/file and returns bytes, Content-Type, and ModTime.
func (s *Service) OpenFile(oabGUID, fileName string) (data []byte, contentType string, modTime time.Time, err error) {
	oabGUID = strings.ToLower(strings.TrimSpace(oabGUID))
	if !ValidateUUID(oabGUID) || !ValidateFileName(fileName) {
		return nil, "", time.Time{}, os.ErrNotExist
	}
	data, modTime, err = s.be.read(oabGUID, false, fileName)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if fileName == manifestFileName {
		return data, "text/xml; charset=utf-8", modTime, nil
	}
	return data, "application/octet-stream", modTime, nil
}

// ResolveFile validates guid/file and returns the safe on-disk file path and Content-Type.
func (s *Service) ResolveFile(oabGUID, fileName string) (path string, contentType string, err error) {
	oabGUID = strings.ToLower(strings.TrimSpace(oabGUID))
	if !ValidateUUID(oabGUID) || !ValidateFileName(fileName) {
		return "", "", os.ErrNotExist
	}
	cleanDir := filepath.Clean(filepath.Join(s.rootDir, oabGUID))
	full := filepath.Join(cleanDir, fileName)
	rel, relErr := filepath.Rel(cleanDir, full)
	if relErr != nil || rel == "." || strings.Contains(rel, "..") || filepath.Base(full) != fileName {
		return "", "", os.ErrNotExist
	}
	if _, statErr := os.Stat(full); statErr != nil {
		return "", "", statErr
	}
	if fileName == manifestFileName {
		return full, "text/xml; charset=utf-8", nil
	}
	return full, "application/octet-stream", nil
}

func hashOABRecords(listKey string, recs []Record) (string, error) {
	raw, err := json.Marshal(struct {
		List    string   `json:"list"`
		Records []Record `json:"records"`
	}{List: listKey, Records: recs})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func sha1Hex(data []byte) string {
	// #nosec G401 -- [MS-OXWOAB] section 3.1.5.1 requires SHA-1 checksums in oab.xml
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

func (s *Service) emitBuildEvent(scopeType string, scopeID int64, oabGUID string, force bool) {
	if s.logger == nil {
		return
	}
	s.logger.Emit(logging.Event{
		Level:     logging.LevelInfo,
		Subsystem: logging.EWS,
		Name:      "oab.rebuild",
		Fields: logging.Fields{
			"scope":    scopeType + ":" + strconv.FormatInt(scopeID, 10),
			"oab_guid": oabGUID,
			"force":    slices.Contains([]bool{true}, force),
		},
	})
}

func (s *Service) emitError(name string, err error) {
	if s.logger == nil || err == nil {
		return
	}
	s.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.EWS,
		Name:      name,
		Err:       err.Error(),
	})
}
