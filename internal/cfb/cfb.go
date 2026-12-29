// Package cfb implements a pure-Go MS-CFB (Compound File Binary File Format)
// version 3 reader and writer with bounded allocations and cycle detection.
package cfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// MS-CFB v3 constants ([MS-CFB] Sections 2.2 and 2.6).
const (
	SectorSize       = 512
	MiniSectorSize   = 64
	MiniStreamCutoff = 4096
	DirEntrySize     = 128
	EntriesPerSector = SectorSize / 4
	DirsPerSector    = SectorSize / DirEntrySize
	HeaderDIFATCount = 109
	MaxDIFATPerSect  = EntriesPerSector - 1

	objUnknown     = 0x00
	objStorage     = 0x01
	objStream      = 0x02
	objRootStorage = 0x05

	colorRed   = 0x00
	colorBlack = 0x01

	maxRegSect = uint32(0xFFFFFFFA)
	difSect    = uint32(0xFFFFFFFC)
	fatSect    = uint32(0xFFFFFFFD)
	endOfChain = uint32(0xFFFFFFFE)
	freeSect   = uint32(0xFFFFFFFF)
	noStream   = uint32(0xFFFFFFFF)

	maxDirEntries   = 16384
	maxTotalStreamB = 128 << 20 // 128 MiB cap across one compound file
)

// Signature is the 8-byte magic header for MS-CFB files.
var Signature = [8]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

// Entry represents a single storage or stream node in a CFB tree.
type Entry struct {
	Name      string
	IsStorage bool
	Data      []byte
	Children  []*Entry
}

// File holds the root storage entry of a parsed compound file.
type File struct {
	Root *Entry
}

// HasSignature reports whether data starts with the MS-CFB magic bytes.
func HasSignature(data []byte) bool {
	return len(data) >= len(Signature) && bytes.Equal(data[:len(Signature)], Signature[:])
}

// Child finds a direct child entry by case-insensitive name.
func (e *Entry) Child(name string) *Entry {
	if e == nil {
		return nil
	}
	for i := range e.Children {
		if strings.EqualFold(e.Children[i].Name, name) {
			return e.Children[i]
		}
	}
	return nil
}

// AddChild appends a child entry and returns it.
func (e *Entry) AddChild(child *Entry) *Entry {
	e.Children = append(e.Children, child)
	return child
}

// header holds the parsed fields of a 512-byte MS-CFB v3 header.
type header struct {
	sectorSize    int
	miniSectSize  int
	miniCutoff    uint32
	numFAT        uint32
	firstDir      uint32
	firstMiniFAT  uint32
	numMiniFAT    uint32
	firstDIFAT    uint32
	numDIFAT      uint32
	inlineDIFAT   [HeaderDIFATCount]uint32
	totalSectors  uint32
	totalBytesLen int
}

type rawDirEntry struct {
	name      string
	objType   byte
	leftID    uint32
	rightID   uint32
	childID   uint32
	startSect uint32
	size      uint64
}

// Read parses an MS-CFB v3 (or v4 sector-4096) file from data into a tree.
func Read(data []byte) (*File, error) {
	hdr, err := parseHeader(data)
	if err != nil {
		return nil, err
	}
	fat, err := readFAT(data, hdr)
	if err != nil {
		return nil, err
	}
	dirBytes, err := readChain(data, hdr, fat, hdr.firstDir, uint64(maxDirEntries)*DirEntrySize)
	if err != nil {
		return nil, fmt.Errorf("cfb: directory chain: %w", err)
	}
	rawDirs := parseRawDirs(dirBytes)
	if len(rawDirs) == 0 || rawDirs[0].objType != objRootStorage {
		return nil, errors.New("cfb: missing root storage entry")
	}
	miniFAT, miniStream, err := readMiniArea(data, hdr, fat, rawDirs[0])
	if err != nil {
		return nil, err
	}
	var budget uint64 = maxTotalStreamB
	visited := make([]bool, len(rawDirs))
	root, err := buildEntryTree(data, hdr, fat, miniFAT, miniStream, rawDirs, 0, visited, &budget)
	if err != nil {
		return nil, err
	}
	return &File{Root: root}, nil
}

func parseHeader(data []byte) (header, error) {
	if len(data) < SectorSize {
		return header{}, errors.New("cfb: truncated header")
	}
	if !HasSignature(data) {
		return header{}, errors.New("cfb: invalid signature")
	}
	if binary.LittleEndian.Uint16(data[28:30]) != 0xFFFE {
		return header{}, errors.New("cfb: invalid byte order marker")
	}
	sectShift := binary.LittleEndian.Uint16(data[30:32])
	miniShift := binary.LittleEndian.Uint16(data[32:34])
	if (sectShift != 9 && sectShift != 12) || miniShift != 6 {
		return header{}, fmt.Errorf("cfb: unsupported sector shifts %d/%d", sectShift, miniShift)
	}
	sectSize := 1 << sectShift
	if len(data) < sectSize {
		return header{}, errors.New("cfb: truncated first sector")
	}
	hdr := header{
		sectorSize:   sectSize,
		miniSectSize: 1 << miniShift,
		numFAT:       binary.LittleEndian.Uint32(data[44:48]),
		firstDir:     binary.LittleEndian.Uint32(data[48:52]),
		miniCutoff:   binary.LittleEndian.Uint32(data[56:60]),
		firstMiniFAT: binary.LittleEndian.Uint32(data[60:64]),
		numMiniFAT:   binary.LittleEndian.Uint32(data[64:68]),
		firstDIFAT:   binary.LittleEndian.Uint32(data[68:72]),
		numDIFAT:     binary.LittleEndian.Uint32(data[72:76]),
		// #nosec G115 -- CFB sector count is bounded by input slice length
		totalSectors:  uint32((len(data) - sectSize) / sectSize),
		totalBytesLen: len(data),
	}
	if hdr.miniCutoff == 0 {
		hdr.miniCutoff = MiniStreamCutoff
	}
	for i := range HeaderDIFATCount {
		hdr.inlineDIFAT[i] = binary.LittleEndian.Uint32(data[76+i*4 : 80+i*4])
	}
	return hdr, nil
}

func collectFATSectors(data []byte, hdr header) ([]uint32, error) {
	list := make([]uint32, 0, hdr.numFAT)
	for i := range HeaderDIFATCount {
		s := hdr.inlineDIFAT[i]
		if s == freeSect {
			break
		}
		list = append(list, s)
	}
	cur := hdr.firstDIFAT
	seen := map[uint32]bool{}
	perSect := hdr.sectorSize/4 - 1
	// #nosec G115 -- loop compares against uint32 DIFAT limit
	for cur != endOfChain && cur != freeSect && uint32(len(seen)) < hdr.numDIFAT+1 {
		if seen[cur] || cur >= hdr.totalSectors {
			return nil, errors.New("cfb: invalid or cyclic DIFAT chain")
		}
		seen[cur] = true
		sect := sectorSlice(data, hdr, cur)
		for i := range perSect {
			s := binary.LittleEndian.Uint32(sect[i*4 : i*4+4])
			if s == freeSect {
				continue
			}
			list = append(list, s)
		}
		cur = binary.LittleEndian.Uint32(sect[perSect*4 : perSect*4+4])
	}
	return list, nil
}

func readFAT(data []byte, hdr header) ([]uint32, error) {
	fatSects, err := collectFATSectors(data, hdr)
	if err != nil {
		return nil, err
	}
	entriesPer := hdr.sectorSize / 4
	fat := make([]uint32, 0, len(fatSects)*entriesPer)
	for i := range fatSects {
		s := fatSects[i]
		if s >= hdr.totalSectors {
			return nil, errors.New("cfb: FAT sector out of bounds")
		}
		sect := sectorSlice(data, hdr, s)
		for j := range entriesPer {
			fat = append(fat, binary.LittleEndian.Uint32(sect[j*4:j*4+4]))
		}
	}
	return fat, nil
}

func readMiniArea(data []byte, hdr header, fat []uint32, root rawDirEntry) ([]uint32, []byte, error) {
	if !hasMiniFAT(hdr) {
		return nil, nil, nil
	}
	// #nosec G115 -- hdr.numMiniFAT and hdr.sectorSize are validated non-negative CFB header values
	mfBytes, err := readChain(data, hdr, fat, hdr.firstMiniFAT, uint64(hdr.numMiniFAT)*uint64(hdr.sectorSize))
	if err != nil {
		return nil, nil, fmt.Errorf("cfb: mini FAT chain: %w", err)
	}
	miniFAT := make([]uint32, len(mfBytes)/4)
	for i := range miniFAT {
		miniFAT[i] = binary.LittleEndian.Uint32(mfBytes[i*4 : i*4+4])
	}
	miniStream, err := readMiniStream(data, hdr, fat, root)
	if err != nil {
		return nil, nil, err
	}
	return miniFAT, miniStream, nil
}

func hasMiniFAT(hdr header) bool {
	return hdr.firstMiniFAT != endOfChain && hdr.firstMiniFAT != freeSect && hdr.numMiniFAT != 0
}

func readMiniStream(data []byte, hdr header, fat []uint32, root rawDirEntry) ([]byte, error) {
	if root.startSect == endOfChain || root.startSect == freeSect || root.size == 0 {
		return nil, nil
	}
	miniStream, err := readChain(data, hdr, fat, root.startSect, min(root.size, maxTotalStreamB))
	if err != nil {
		return nil, fmt.Errorf("cfb: mini stream: %w", err)
	}
	if uint64(len(miniStream)) > root.size {
		return miniStream[:root.size], nil
	}
	return miniStream, nil
}

func readChain(data []byte, hdr header, fat []uint32, start uint32, limit uint64) ([]byte, error) {
	var out []byte
	cur := start
	seen := map[uint32]bool{}
	for isChainSector(cur) {
		if !validFATStep(cur, hdr, fat, seen) {
			return nil, errors.New("invalid or cyclic sector chain")
		}
		seen[cur] = true
		chunk := sectorSlice(data, hdr, cur)
		rem := limit - uint64(len(out))
		if rem == 0 {
			break
		}
		if uint64(len(chunk)) > rem {
			chunk = chunk[:rem]
		}
		out = append(out, chunk...)
		cur = fat[cur]
	}
	return out, nil
}

func isChainSector(cur uint32) bool {
	return cur != endOfChain && cur != freeSect
}

func validFATStep(cur uint32, hdr header, fat []uint32, seen map[uint32]bool) bool {
	return cur <= maxRegSect && cur < hdr.totalSectors && int(cur) < len(fat) && !seen[cur]
}

func readMiniChain(miniStream []byte, miniFAT []uint32, start uint32, size uint64) ([]byte, error) {
	if !isChainSector(start) || size == 0 {
		return nil, nil
	}
	out := make([]byte, 0, min(size, maxTotalStreamB))
	cur := start
	seen := map[uint32]bool{}
	for isChainSector(cur) && uint64(len(out)) < size {
		off := int(cur) * MiniSectorSize
		if !validMiniStep(cur, off, len(miniStream), miniFAT, seen) {
			return nil, errors.New("cfb: invalid or cyclic mini sector chain")
		}
		seen[cur] = true
		chunk := miniStream[off:min(off+MiniSectorSize, len(miniStream))]
		// #nosec G115 -- bounded by CFB stream size check before read loop
		need := int(size - uint64(len(out)))
		if len(chunk) > need {
			chunk = chunk[:need]
		}
		out = append(out, chunk...)
		cur = miniFAT[cur]
	}
	return out, nil
}

func validMiniStep(cur uint32, off, streamLen int, miniFAT []uint32, seen map[uint32]bool) bool {
	return int(cur) < len(miniFAT) && off >= 0 && off < streamLen && !seen[cur]
}

func sectorSlice(data []byte, hdr header, idx uint32) []byte {
	start := (int(idx) + 1) * hdr.sectorSize
	return data[start : start+hdr.sectorSize]
}

func parseRawDirs(dirBytes []byte) []rawDirEntry {
	count := len(dirBytes) / DirEntrySize
	out := make([]rawDirEntry, 0, count)
	for i := range count {
		off := i * DirEntrySize
		b := dirBytes[off : off+DirEntrySize]
		nameLen := min(int(binary.LittleEndian.Uint16(b[64:66])), 64)
		size := binary.LittleEndian.Uint64(b[120:128])
		// Per [MS-CFB] 2.6.1, ignore high 32 bits for v3 files (512-byte sectors).
		if nameLen > 0 {
			out = append(out, rawDirEntry{
				name:      decodeUTF16Name(b[:nameLen]),
				objType:   b[66],
				leftID:    binary.LittleEndian.Uint32(b[68:72]),
				rightID:   binary.LittleEndian.Uint32(b[72:76]),
				childID:   binary.LittleEndian.Uint32(b[76:80]),
				startSect: binary.LittleEndian.Uint32(b[116:120]),
				size:      size,
			})
		} else {
			out = append(out, rawDirEntry{objType: objUnknown, leftID: noStream, rightID: noStream, childID: noStream})
		}
	}
	return out
}

func buildEntryTree(data []byte, hdr header, fat, miniFAT []uint32, miniStream []byte, dirs []rawDirEntry, idx uint32, visited []bool, budget *uint64) (*Entry, error) {
	if int(idx) >= len(dirs) || visited[idx] {
		return nil, errors.New("cfb: cyclic or invalid directory entry reference")
	}
	visited[idx] = true
	raw := dirs[idx]
	node := &Entry{Name: raw.name, IsStorage: raw.objType == objStorage || raw.objType == objRootStorage}
	if !node.IsStorage {
		return readStreamEntry(data, hdr, fat, miniFAT, miniStream, raw, node, budget)
	}
	if raw.childID == noStream {
		return node, nil
	}
	childIDs, err := collectSiblings(dirs, raw.childID, visited)
	if err != nil {
		return nil, err
	}
	for i := range childIDs {
		child, cErr := buildEntryTree(data, hdr, fat, miniFAT, miniStream, dirs, childIDs[i], visited, budget)
		if cErr != nil {
			return nil, cErr
		}
		node.Children = append(node.Children, child)
	}
	return node, nil
}

func readStreamEntry(data []byte, hdr header, fat, miniFAT []uint32, miniStream []byte, raw rawDirEntry, node *Entry, budget *uint64) (*Entry, error) {
	size := raw.size
	if hdr.sectorSize == SectorSize {
		size &= 0xFFFFFFFF
	}
	if size > *budget {
		return nil, errors.New("cfb: stream exceeds maximum size budget")
	}
	var payload []byte
	var err error
	if size < uint64(hdr.miniCutoff) && size > 0 {
		payload, err = readMiniChain(miniStream, miniFAT, raw.startSect, size)
	} else if size > 0 {
		payload, err = readChain(data, hdr, fat, raw.startSect, size)
	}
	if err != nil {
		return nil, err
	}
	if uint64(len(payload)) > size {
		payload = payload[:size]
	}
	*budget -= uint64(len(payload))
	node.Data = payload
	return node, nil
}

func collectSiblings(dirs []rawDirEntry, start uint32, visited []bool) ([]uint32, error) {
	var order []uint32
	stack := []uint32{start}
	seen := map[uint32]bool{}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if id == noStream || int(id) >= len(dirs) || seen[id] || visited[id] {
			continue
		}
		seen[id] = true
		raw := dirs[id]
		if raw.leftID != noStream {
			stack = append(stack, raw.leftID)
		}
		if raw.rightID != noStream {
			stack = append(stack, raw.rightID)
		}
		if raw.objType == objStorage || raw.objType == objStream {
			order = append(order, id)
		}
	}
	return order, nil
}

func decodeUTF16Name(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := range n {
		code := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if code == 0 {
			break
		}
		u = append(u, code)
	}
	return string(utf16.Decode(u))
}

func encodeUTF16Name(name string) ([]byte, uint16) {
	u := utf16.Encode([]rune(name))
	if len(u) > 31 {
		u = u[:31]
	}
	out := make([]byte, 64)
	for i := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], u[i])
	}
	// #nosec G115 -- CFB directory entry name is capped at 32 UTF-16 code units
	return out, uint16((len(u) + 1) * 2)
}

func compareCFBNames(a, b string) int {
	ua := utf16.Encode([]rune(strings.ToUpper(a)))
	ub := utf16.Encode([]rune(strings.ToUpper(b)))
	if len(ua) != len(ub) {
		if len(ua) < len(ub) {
			return -1
		}
		return 1
	}
	for i := range ua {
		if ua[i] != ub[i] {
			if ua[i] < ub[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

type writerState struct {
	sectors [][]byte
	fat     []uint32
	miniBuf []byte
	miniFAT []uint32
	dirs    []writeDirEntry
}

type writeDirEntry struct {
	name      string
	objType   byte
	color     byte
	leftID    uint32
	rightID   uint32
	childID   uint32
	startSect uint32
	size      uint32
}

// Write serializes root as a valid MS-CFB v3 binary stream.
func Write(root *Entry) ([]byte, error) {
	if root == nil {
		return nil, errors.New("cfb: nil root entry")
	}
	ws := &writerState{
		dirs: []writeDirEntry{{
			name: "Root Entry", objType: objRootStorage, color: colorBlack,
			leftID: noStream, rightID: noStream, childID: noStream, startSect: endOfChain,
		}},
	}
	childID, err := ws.appendChildren(root.Children)
	if err != nil {
		return nil, err
	}
	ws.dirs[0].childID = childID
	ws.finalizeMiniArea()
	dirStart := ws.writeDirectorySectors()
	miniFATStart, miniFATCount := ws.writeMiniFATSectors()
	fatSects, difatStart, difatCount := ws.writeFATAndDIFAT()
	return ws.assembleFile(dirStart, miniFATStart, miniFATCount, fatSects, difatStart, difatCount), nil
}

func (ws *writerState) appendChildren(children []*Entry) (uint32, error) {
	if len(children) == 0 {
		return noStream, nil
	}
	sorted := make([]*Entry, len(children))
	copy(sorted, children)
	sort.SliceStable(sorted, func(i, j int) bool {
		return compareCFBNames(sorted[i].Name, sorted[j].Name) < 0
	})
	ids := make([]uint32, len(sorted))
	for i := range sorted {
		e := sorted[i]
		// #nosec G115 -- CFB directory count is bounded in memory
		id := uint32(len(ws.dirs))
		ids[i] = id
		d := writeDirEntry{
			name: e.Name, objType: objStream, color: colorBlack,
			leftID: noStream, rightID: noStream, childID: noStream, startSect: endOfChain,
		}
		if e.IsStorage {
			d.objType = objStorage
			ws.dirs = append(ws.dirs, d)
			cid, err := ws.appendChildren(e.Children)
			if err != nil {
				return noStream, err
			}
			ws.dirs[id].childID = cid
			continue
		}
		start, sz := ws.writeStreamPayload(e.Data)
		d.startSect = start
		d.size = sz
		ws.dirs = append(ws.dirs, d)
	}
	return ws.buildBST(ids, 0, len(ids)-1, false), nil
}

func (ws *writerState) buildBST(ids []uint32, lo, hi int, isRed bool) uint32 {
	if lo > hi {
		return noStream
	}
	mid := (lo + hi) / 2
	id := ids[mid]
	if isRed {
		ws.dirs[id].color = colorRed
	} else {
		ws.dirs[id].color = colorBlack
	}
	ws.dirs[id].leftID = ws.buildBST(ids, lo, mid-1, !isRed)
	ws.dirs[id].rightID = ws.buildBST(ids, mid+1, hi, !isRed)
	return id
}

func (ws *writerState) writeStreamPayload(data []byte) (uint32, uint32) {
	if len(data) == 0 {
		return endOfChain, 0
	}
	if len(data) < MiniStreamCutoff {
		// #nosec G115 -- miniFAT entry count is bounded in memory
		start := uint32(len(ws.miniFAT))
		n := (len(data) + MiniSectorSize - 1) / MiniSectorSize
		for i := range n {
			chunk := make([]byte, MiniSectorSize)
			lo := i * MiniSectorSize
			copy(chunk, data[lo:min(lo+MiniSectorSize, len(data))])
			ws.miniBuf = append(ws.miniBuf, chunk...)
			next := endOfChain
			if i+1 < n {
				next = start + uint32(i+1)
			}
			ws.miniFAT = append(ws.miniFAT, next)
		}
		// #nosec G115 -- mini-stream length is below miniStreamCutoff (4096)
		return start, uint32(len(data))
	}
	// #nosec G115 -- CFB stream length fits in uint32 per CFBF v3 format
	return ws.allocChain(data), uint32(len(data))
}

func (ws *writerState) allocChain(data []byte) uint32 {
	if len(data) == 0 {
		return endOfChain
	}
	// #nosec G115 -- sector count/start index fits in uint32
	start := uint32(len(ws.sectors))
	n := (len(data) + SectorSize - 1) / SectorSize
	for i := range n {
		sect := make([]byte, SectorSize)
		lo := i * SectorSize
		copy(sect, data[lo:min(lo+SectorSize, len(data))])
		ws.sectors = append(ws.sectors, sect)
		next := endOfChain
		if i+1 < n {
			next = start + uint32(i+1)
		}
		ws.fat = append(ws.fat, next)
	}
	return start
}

func (ws *writerState) finalizeMiniArea() {
	if len(ws.miniBuf) == 0 {
		return
	}
	ws.dirs[0].startSect = ws.allocChain(ws.miniBuf)
	// #nosec G115 -- mini-stream buffer fits in uint32 per CFBF format
	ws.dirs[0].size = uint32(len(ws.miniBuf))
}

func (ws *writerState) writeDirectorySectors() uint32 {
	raw := make([]byte, 0, len(ws.dirs)*DirEntrySize)
	for i := range ws.dirs {
		raw = append(raw, serializeDirEntry(ws.dirs[i])...)
	}
	rem := len(raw) % SectorSize
	if rem != 0 {
		pad := make([]byte, SectorSize-rem)
		for off := 0; off < len(pad); off += DirEntrySize {
			binary.LittleEndian.PutUint32(pad[off+68:off+72], noStream)
			binary.LittleEndian.PutUint32(pad[off+72:off+76], noStream)
			binary.LittleEndian.PutUint32(pad[off+76:off+80], noStream)
		}
		raw = append(raw, pad...)
	}
	return ws.allocChain(raw)
}

func serializeDirEntry(d writeDirEntry) []byte {
	b := make([]byte, DirEntrySize)
	nameBytes, nameLen := encodeUTF16Name(d.name)
	copy(b[0:64], nameBytes)
	binary.LittleEndian.PutUint16(b[64:66], nameLen)
	b[66] = d.objType
	b[67] = d.color
	binary.LittleEndian.PutUint32(b[68:72], d.leftID)
	binary.LittleEndian.PutUint32(b[72:76], d.rightID)
	binary.LittleEndian.PutUint32(b[76:80], d.childID)
	binary.LittleEndian.PutUint32(b[116:120], d.startSect)
	binary.LittleEndian.PutUint32(b[120:124], d.size)
	return b
}

func (ws *writerState) writeMiniFATSectors() (uint32, uint32) {
	if len(ws.miniFAT) == 0 {
		return endOfChain, 0
	}
	raw := make([]byte, len(ws.miniFAT)*4)
	for i := range ws.miniFAT {
		binary.LittleEndian.PutUint32(raw[i*4:i*4+4], ws.miniFAT[i])
	}
	rem := len(raw) % SectorSize
	if rem != 0 {
		pad := make([]byte, SectorSize-rem)
		for off := 0; off < len(pad); off += 4 {
			binary.LittleEndian.PutUint32(pad[off:off+4], freeSect)
		}
		raw = append(raw, pad...)
	}
	start := ws.allocChain(raw)
	// #nosec G115 -- sector count is bounded in memory
	return start, uint32(len(raw) / SectorSize)
}

func (ws *writerState) writeFATAndDIFAT() ([]uint32, uint32, uint32) {
	fatCount := 1
	var difatCount int
	for {
		extra := max(fatCount-HeaderDIFATCount, 0)
		difatCount = 0
		if extra > 0 {
			difatCount = (extra + MaxDIFATPerSect - 1) / MaxDIFATPerSect
		}
		total := len(ws.fat) + fatCount + difatCount
		needed := (total + EntriesPerSector - 1) / EntriesPerSector
		if needed <= fatCount {
			break
		}
		fatCount = needed
	}
	fatSects := make([]uint32, fatCount)
	for i := range fatCount {
		// #nosec G115 -- FAT sector index fits in uint32
		fatSects[i] = uint32(len(ws.sectors))
		ws.sectors = append(ws.sectors, make([]byte, SectorSize))
		ws.fat = append(ws.fat, fatSect)
	}
	difatStart, difatCountU32 := ws.writeOverflowDIFAT(fatSects)
	for i := range fatCount {
		sect := ws.sectors[fatSects[i]]
		for j := range EntriesPerSector {
			idx := i*EntriesPerSector + j
			val := freeSect
			if idx < len(ws.fat) {
				val = ws.fat[idx]
			}
			binary.LittleEndian.PutUint32(sect[j*4:j*4+4], val)
		}
	}
	return fatSects, difatStart, difatCountU32
}

func (ws *writerState) writeOverflowDIFAT(fatSects []uint32) (uint32, uint32) {
	if len(fatSects) <= HeaderDIFATCount {
		return endOfChain, 0
	}
	overflow := fatSects[HeaderDIFATCount:]
	n := (len(overflow) + MaxDIFATPerSect - 1) / MaxDIFATPerSect
	// #nosec G115 -- sector count/start index fits in uint32
	start := uint32(len(ws.sectors))
	for i := range n {
		sect := make([]byte, SectorSize)
		lo := i * MaxDIFATPerSect
		for j := range MaxDIFATPerSect {
			val := freeSect
			if lo+j < len(overflow) {
				val = overflow[lo+j]
			}
			binary.LittleEndian.PutUint32(sect[j*4:j*4+4], val)
		}
		next := endOfChain
		if i+1 < n {
			next = start + uint32(i+1)
		}
		binary.LittleEndian.PutUint32(sect[MaxDIFATPerSect*4:SectorSize], next)
		ws.sectors = append(ws.sectors, sect)
		ws.fat = append(ws.fat, difSect)
	}
	// #nosec G115 -- DIFAT sector count fits in uint32
	return start, uint32(n)
}

func (ws *writerState) assembleFile(dirStart, miniFATStart, miniFATCount uint32, fatSects []uint32, difatStart, difatCount uint32) []byte {
	hdr := make([]byte, SectorSize)
	copy(hdr[0:8], Signature[:])
	binary.LittleEndian.PutUint16(hdr[24:26], 0x003E)
	binary.LittleEndian.PutUint16(hdr[26:28], 0x0003)
	binary.LittleEndian.PutUint16(hdr[28:30], 0xFFFE)
	binary.LittleEndian.PutUint16(hdr[30:32], 9)
	binary.LittleEndian.PutUint16(hdr[32:34], 6)
	// #nosec G115 -- FAT sector count fits in uint32 header field
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(len(fatSects)))
	binary.LittleEndian.PutUint32(hdr[48:52], dirStart)
	binary.LittleEndian.PutUint32(hdr[56:60], MiniStreamCutoff)
	binary.LittleEndian.PutUint32(hdr[60:64], miniFATStart)
	binary.LittleEndian.PutUint32(hdr[64:68], miniFATCount)
	binary.LittleEndian.PutUint32(hdr[68:72], difatStart)
	binary.LittleEndian.PutUint32(hdr[72:76], difatCount)
	for i := range HeaderDIFATCount {
		val := freeSect
		if i < len(fatSects) {
			val = fatSects[i]
		}
		binary.LittleEndian.PutUint32(hdr[76+i*4:80+i*4], val)
	}
	out := make([]byte, 0, (1+len(ws.sectors))*SectorSize)
	out = append(out, hdr...)
	for i := range ws.sectors {
		out = append(out, ws.sectors[i]...)
	}
	return out
}
