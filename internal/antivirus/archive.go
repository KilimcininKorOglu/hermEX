package antivirus

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	hxmime "hermex/internal/mime"
)

// Archive action constants mirror the database policy values.
const (
	ArchiveActionAllow      = "allow"
	ArchiveActionWarn       = "warn"
	ArchiveActionQuarantine = "quarantine"
	ArchiveActionReject     = "reject"
)

// ArchiveFindingKind categorizes a policy match raised by archive inspection.
type ArchiveFindingKind string

const (
	// ArchiveFindingEncrypted reports a password-protected archive or entry.
	ArchiveFindingEncrypted ArchiveFindingKind = "encrypted"
	// ArchiveFindingBomb reports a compression ratio, size, entry count, or depth breach.
	ArchiveFindingBomb ArchiveFindingKind = "bomb"
)

const (
	// DefaultArchiveMaxRatio is the default uncompressed-to-compressed ratio limit.
	DefaultArchiveMaxRatio = 100
	// DefaultArchiveMaxUncompressedBytes is the default 100 MiB total decompressed budget.
	DefaultArchiveMaxUncompressedBytes = 100 * 1024 * 1024
	// DefaultArchiveMaxEntries is the default total archive entry count limit per message.
	DefaultArchiveMaxEntries = 1000
	// DefaultArchiveMaxDepth is the default nested archive recursion limit.
	DefaultArchiveMaxDepth = 3

	minRatioCheckBytes = 64 * 1024
	maxMIMEWalkDepth   = 16
	maxArchivePartSize = 50 * 1024 * 1024
	maxExtractFileSize = 10 * 1024 * 1024
)

// ArchivePolicy defines dynamic limits and actions for archive inspection.
type ArchivePolicy struct {
	Enabled               bool
	EncryptedAction       string
	BombAction            string
	MaxRatio              int
	MaxUncompressedBytes  int64
	MaxEntries            int
	MaxDepth              int
	ExemptOfficeEncrypted bool
}

// DefaultArchivePolicy returns the safe default warn-mode archive policy.
func DefaultArchivePolicy() ArchivePolicy {
	return ArchivePolicy{
		Enabled:              true,
		EncryptedAction:      ArchiveActionWarn,
		BombAction:           ArchiveActionWarn,
		MaxRatio:             DefaultArchiveMaxRatio,
		MaxUncompressedBytes: DefaultArchiveMaxUncompressedBytes,
		MaxEntries:           DefaultArchiveMaxEntries,
		MaxDepth:             DefaultArchiveMaxDepth,
	}
}

// ArchiveFinding records one encryption or zip-bomb violation found in a message.
type ArchiveFinding struct {
	Kind      ArchiveFindingKind
	Signature string
	Filename  string
	Detail    string
}

// ArchiveExtractedEntry holds a bounded, safe file extracted from an archive for DLP scanning.
type ArchiveExtractedEntry struct {
	Name string
	Data []byte
}

// ArchiveResult summarizes every finding raised across a message's archive parts.
type ArchiveResult struct {
	Findings []ArchiveFinding
	Action   string
}

// EffectiveAction ranks findings against policy and returns the highest-severity action.
func (r ArchiveResult) EffectiveAction(pol ArchivePolicy) string {
	if !pol.Enabled || len(r.Findings) == 0 {
		return ArchiveActionAllow
	}
	best := ArchiveActionAllow
	for i := range r.Findings {
		act := actionForKind(pol, r.Findings[i].Kind)
		if archiveActionRank(act) > archiveActionRank(best) {
			best = act
		}
	}
	return best
}

// PrimaryFinding returns the first finding matching the highest-severity action.
func (r ArchiveResult) PrimaryFinding(pol ArchivePolicy) (ArchiveFinding, bool) {
	if len(r.Findings) == 0 {
		return ArchiveFinding{}, false
	}
	target := r.EffectiveAction(pol)
	for i := range r.Findings {
		if actionForKind(pol, r.Findings[i].Kind) == target {
			return r.Findings[i], true
		}
	}
	return r.Findings[0], true
}

func actionForKind(pol ArchivePolicy, kind ArchiveFindingKind) string {
	switch kind {
	case ArchiveFindingEncrypted:
		return normalizeAction(pol.EncryptedAction)
	case ArchiveFindingBomb:
		return normalizeAction(pol.BombAction)
	default:
		return ArchiveActionAllow
	}
}

func normalizeAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ArchiveActionAllow, ArchiveActionWarn, ArchiveActionQuarantine, ArchiveActionReject:
		return strings.ToLower(strings.TrimSpace(action))
	default:
		return ArchiveActionWarn
	}
}

func archiveActionRank(action string) int {
	switch normalizeAction(action) {
	case ArchiveActionWarn:
		return 1
	case ArchiveActionQuarantine:
		return 2
	case ArchiveActionReject:
		return 3
	default:
		return 0
	}
}

type archiveKind string

const (
	kindNone  archiveKind = ""
	kindZip   archiveKind = "zip"
	kind7z    archiveKind = "7z"
	kindRar   archiveKind = "rar"
	kindTar   archiveKind = "tar"
	kindGzip  archiveKind = "gzip"
	kindBzip2 archiveKind = "bzip2"
	kindZstd  archiveKind = "zstd"
)

type archiveState struct {
	policy        ArchivePolicy
	totalBytes    int64
	totalEntries  int
	findings      []ArchiveFinding
	extract       bool
	extractBudget int64
	extracted     []ArchiveExtractedEntry
}

func newArchiveState(pol ArchivePolicy, extract bool, extractBudget int64) *archiveState {
	pol = normalizeArchivePolicy(pol)
	return &archiveState{
		policy:        pol,
		extract:       extract,
		extractBudget: extractBudget,
	}
}

func normalizeArchivePolicy(pol ArchivePolicy) ArchivePolicy {
	pol.EncryptedAction = normalizeAction(pol.EncryptedAction)
	pol.BombAction = normalizeAction(pol.BombAction)
	if pol.MaxRatio <= 0 {
		pol.MaxRatio = DefaultArchiveMaxRatio
	}
	if pol.MaxUncompressedBytes <= 0 {
		pol.MaxUncompressedBytes = DefaultArchiveMaxUncompressedBytes
	}
	if pol.MaxEntries <= 0 {
		pol.MaxEntries = DefaultArchiveMaxEntries
	}
	if pol.MaxDepth <= 0 {
		pol.MaxDepth = DefaultArchiveMaxDepth
	}
	return pol
}

// InspectMessageArchives parses raw RFC 5322 bytes and inspects every archive
// part (including OOXML/ODF zip containers) against policy.
func InspectMessageArchives(raw []byte, pol ArchivePolicy) ArchiveResult {
	pol = normalizeArchivePolicy(pol)
	if !pol.Enabled || len(raw) == 0 {
		return ArchiveResult{Action: ArchiveActionAllow}
	}
	st := newArchiveState(pol, false, 0)
	root := hxmime.ParseStructure(raw)
	walkMIMEArchives(root, 0, st)
	res := ArchiveResult{Findings: st.findings}
	res.Action = res.EffectiveAction(pol)
	return res
}

// InspectArchiveBytes inspects one raw attachment payload against policy.
func InspectArchiveBytes(name, contentType string, data []byte, pol ArchivePolicy) ArchiveResult {
	pol = normalizeArchivePolicy(pol)
	if !pol.Enabled || len(data) == 0 {
		return ArchiveResult{Action: ArchiveActionAllow}
	}
	st := newArchiveState(pol, false, 0)
	st.inspectBytes(name, contentType, data, 1)
	res := ArchiveResult{Findings: st.findings}
	res.Action = res.EffectiveAction(pol)
	return res
}

// ExtractSafeArchiveEntries extracts bounded, unencrypted, non-bomb files from
// an archive attachment so DLP can scan inner document text safely.
func ExtractSafeArchiveEntries(name, contentType string, data []byte, budgetBytes int64) []ArchiveExtractedEntry {
	if len(data) == 0 || len(data) > maxArchivePartSize || budgetBytes <= 0 {
		return nil
	}
	pol := DefaultArchivePolicy()
	pol.MaxUncompressedBytes = min(pol.MaxUncompressedBytes, max(budgetBytes*4, 1024*1024))
	st := newArchiveState(pol, true, budgetBytes)
	st.inspectBytes(name, contentType, data, 1)
	return st.extracted
}

func walkMIMEArchives(p *hxmime.Part, depth int, st *archiveState) {
	if p == nil || depth > maxMIMEWalkDepth {
		return
	}
	if len(p.Children) == 0 && p.MsgBody == nil {
		inspectMIMEPart(p, st)
		return
	}
	for i := range p.Children {
		walkMIMEArchives(p.Children[i], depth+1, st)
	}
	if p.MsgBody != nil {
		walkMIMEArchives(p.MsgBody, depth+1, st)
	}
}

func inspectMIMEPart(p *hxmime.Part, st *archiveState) {
	if p.Size > maxArchivePartSize {
		return
	}
	name := strings.TrimSpace(p.Filename())
	ct := strings.ToLower(strings.TrimSpace(p.Type + "/" + p.Subtype))
	data, err := p.DecodedContent()
	if err != nil || len(data) == 0 || len(data) > maxArchivePartSize {
		return
	}
	st.inspectBytes(name, ct, data, 1)
}

func (st *archiveState) inspectBytes(name, contentType string, data []byte, depth int) {
	kind := detectArchiveKind(name, contentType, data)
	if kind == kindNone {
		return
	}
	if depth > st.policy.MaxDepth {
		st.addBomb("Archive.ZipBomb.Depth", name, fmt.Sprintf("nested depth %d exceeds limit %d", depth, st.policy.MaxDepth))
		return
	}
	switch kind {
	case kindZip:
		st.inspectZip(name, data, depth)
	case kind7z:
		st.inspect7z(name, data, depth)
	case kindRar:
		st.inspectRar(name, data, depth)
	case kindTar:
		st.inspectTar(name, data, depth)
	case kindGzip:
		st.inspectGzip(name, data, depth)
	case kindBzip2:
		st.inspectBzip2(name, data, depth)
	case kindZstd:
		st.inspectZstd(name, data, depth)
	}
}

func (st *archiveState) addEncrypted(sig, filename, detail string) {
	st.findings = append(st.findings, ArchiveFinding{
		Kind:      ArchiveFindingEncrypted,
		Signature: sig,
		Filename:  filename,
		Detail:    detail,
	})
}

func (st *archiveState) addBomb(sig, filename, detail string) {
	st.findings = append(st.findings, ArchiveFinding{
		Kind:      ArchiveFindingBomb,
		Signature: sig,
		Filename:  filename,
		Detail:    detail,
	})
}

func (st *archiveState) chargeEntry(filename string) bool {
	st.totalEntries++
	if st.totalEntries > st.policy.MaxEntries {
		st.addBomb("Archive.ZipBomb.Entries", filename, fmt.Sprintf("entry count %d exceeds limit %d", st.totalEntries, st.policy.MaxEntries))
		return false
	}
	return true
}

func (st *archiveState) checkRatio(filename string, compressed, uncompressed int64) bool {
	if isRatioBomb(compressed, uncompressed, st.policy.MaxRatio) {
		st.addBomb("Archive.ZipBomb.Ratio", filename, fmt.Sprintf("decompressed %d bytes from %d compressed bytes exceeds ratio %d:1", uncompressed, compressed, st.policy.MaxRatio))
		return true
	}
	return false
}

func isRatioBomb(compressed, uncompressed int64, maxRatio int) bool {
	if maxRatio <= 0 || uncompressed < minRatioCheckBytes {
		return false
	}
	if compressed <= 0 {
		return true
	}
	u := uint64(uncompressed)
	c := uint64(compressed)
	r := uint64(maxRatio)
	q := u / c
	return q > r || (q == r && u%c != 0)
}

func (st *archiveState) readBoundedStream(filename string, r io.Reader, compressedHint int64) (payload []byte, ok bool) {
	remaining := st.policy.MaxUncompressedBytes - st.totalBytes
	if remaining < 0 {
		st.addBomb("Archive.ZipBomb.Size", filename, fmt.Sprintf("total decompressed bytes exceed limit %d", st.policy.MaxUncompressedBytes))
		return nil, false
	}
	limit := remaining + 1
	capture := st.shouldCapture(filename)
	data, totalRead, err := drainOrCapture(r, limit, capture, st.extract)
	if err != nil {
		return nil, false
	}
	st.totalBytes += totalRead
	if st.totalBytes > st.policy.MaxUncompressedBytes {
		st.addBomb("Archive.ZipBomb.Size", filename, fmt.Sprintf("total decompressed bytes exceed limit %d", st.policy.MaxUncompressedBytes))
		return nil, false
	}
	if st.checkRatio(filename, compressedHint, totalRead) {
		return nil, false
	}
	return data, true
}

func (st *archiveState) shouldCapture(filename string) bool {
	if st.extract && st.extractBudget > 0 {
		return true
	}
	return maybeNestedArchiveExt(filename)
}

func drainOrCapture(r io.Reader, limit int64, keep, forceKeep bool) (captured []byte, total int64, err error) {
	const bufSize = 32 * 1024
	buf := make([]byte, bufSize)
	lr := io.LimitReader(r, limit)
	decided := keep
	for {
		n, rErr := lr.Read(buf)
		if n > 0 {
			total += int64(n)
			if !decided && !forceKeep {
				if detectMagicKind(buf[:n]) != kindNone {
					decided = true
				}
			}
			if decided && total <= maxArchivePartSize {
				captured = append(captured, buf[:n]...)
			}
		}
		if rErr == io.EOF {
			return captured, total, nil
		}
		if rErr != nil {
			return captured, total, rErr
		}
	}
}

func (st *archiveState) handleExtractedChild(name string, data []byte, depth int) {
	if len(data) == 0 {
		return
	}
	if detectArchiveKind(name, "", data) != kindNone {
		st.inspectBytes(name, "", data, depth+1)
		return
	}
	if !st.extract || st.extractBudget <= 0 || int64(len(data)) > maxExtractFileSize {
		return
	}
	if int64(len(data)) > st.extractBudget {
		return
	}
	st.extractBudget -= int64(len(data))
	st.extracted = append(st.extracted, ArchiveExtractedEntry{Name: name, Data: data})
}

func detectArchiveKind(name, contentType string, data []byte) archiveKind {
	if k := detectMagicKind(data); k != kindNone {
		return k
	}
	if k := detectExtKind(name); k != kindNone {
		return k
	}
	return detectContentTypeKind(contentType)
}

func detectMagicKind(data []byte) archiveKind {
	switch {
	case bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04}) || bytes.HasPrefix(data, []byte{'P', 'K', 0x05, 0x06}):
		return kindZip
	case bytes.HasPrefix(data, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		return kind7z
	case bytes.HasPrefix(data, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}):
		return kindRar
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return kindGzip
	case bytes.HasPrefix(data, []byte{'B', 'Z', 'h'}):
		return kindBzip2
	case bytes.HasPrefix(data, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return kindZstd
	case isTarMagic(data):
		return kindTar
	default:
		return kindNone
	}
}

func isTarMagic(data []byte) bool {
	if len(data) < 263 {
		return false
	}
	return bytes.Equal(data[257:262], []byte("ustar"))
}

var archiveExtTable = []struct {
	suffix string
	kind   archiveKind
}{
	{".tar.gz", kindGzip},
	{".tgz", kindGzip},
	{".gz", kindGzip},
	{".tar.bz2", kindBzip2},
	{".tbz2", kindBzip2},
	{".bz2", kindBzip2},
	{".tar.zst", kindZstd},
	{".tzst", kindZstd},
	{".zst", kindZstd},
	{".tar", kindTar},
	{".7z", kind7z},
	{".rar", kindRar},
	{".zip", kindZip},
}

func detectExtKind(name string) archiveKind {
	low := strings.ToLower(strings.TrimSpace(name))
	for i := range archiveExtTable {
		if strings.HasSuffix(low, archiveExtTable[i].suffix) {
			return archiveExtTable[i].kind
		}
	}
	if isOfficeZipExt(low) {
		return kindZip
	}
	return kindNone
}

func detectContentTypeKind(ct string) archiveKind {
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case "application/zip", "application/x-zip-compressed":
		return kindZip
	case "application/x-7z-compressed":
		return kind7z
	case "application/vnd.rar", "application/x-rar-compressed":
		return kindRar
	case "application/x-tar":
		return kindTar
	case "application/gzip", "application/x-gzip":
		return kindGzip
	case "application/x-bzip2":
		return kindBzip2
	case "application/zstd":
		return kindZstd
	default:
		return kindNone
	}
}

func isOfficeZipExt(name string) bool {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
	switch ext {
	case "docx", "xlsx", "pptx", "odt", "ods", "odp":
		return true
	default:
		return false
	}
}

func maybeNestedArchiveExt(name string) bool {
	if detectExtKind(name) != kindNone {
		return true
	}
	return strings.TrimSpace(filepath.Ext(name)) == ""
}

func joinArchivePath(parent, child string) string {
	parent = strings.TrimSpace(parent)
	child = strings.TrimSpace(child)
	if parent == "" {
		return child
	}
	if child == "" {
		return parent
	}
	return parent + "!" + child
}
