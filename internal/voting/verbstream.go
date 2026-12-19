// Package voting implements Exchange Voting Buttons ([MS-OXOMSG] 2.2.1.73,
// 2.2.1.74, 2.2.1.75, 3.2.4.6, and 4.5): binary PidLidVerbStream codec,
// MIME fallback headers, Sent Items tracking updates, and inbound vote
// aggregation.
package voting

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// [MS-OXOMSG] 2.2.1.73, 2.2.1.74, and 4.5 wire constants.
const (
	VerbStreamVersion  uint16 = 0x0102
	VerbStreamVersion2 uint16 = 0x0104
	VerbTypeVoting     uint32 = 0x00000004
	SendBehaviorAuto   uint32 = 0x00000001
	SendBehaviorPrompt uint32 = 0x00000002
	AutoProcessReceive int32  = 0x00000001

	verbInternal4 uint32 = 0x00000001
	verbInternal5 uint32 = 0x00000002
	verbInternal6 uint32 = 0xFFFFFFFF
	verbMsgClass         = "IPM.Note"

	maxDecodeOptions = 64
	maxExtraUnits    = 255
)

// ErrInvalidVerbStream reports a malformed or truncated PidLidVerbStream blob.
var ErrInvalidVerbStream = errors.New("voting: invalid PidLidVerbStream")

// Option represents one voting button option inside PidLidVerbStream.
type Option struct {
	ID           uint32 `json:"id"`
	Label        string `json:"label"`
	SendBehavior uint32 `json:"sendBehavior"`
	UseUSHeaders bool   `json:"useUSHeaders,omitempty"`
}

// Preset describes one standard voting-button preset offered in Webmail.
type Preset struct {
	Key     string   `json:"key"`
	Options []string `json:"options"`
}

// Presets returns standard Outlook-compatible voting button presets.
func Presets() []Preset {
	return []Preset{
		{Key: "approve_reject", Options: []string{"Approve", "Reject"}},
		{Key: "yes_no", Options: []string{"Yes", "No"}},
		{Key: "yes_no_maybe", Options: []string{"Yes", "No", "Maybe"}},
	}
}

// ParseBehavior maps API/UI behavior strings to MS-OXOMSG SendBehavior values.
func ParseBehavior(raw string) uint32 {
	if strings.EqualFold(strings.TrimSpace(raw), "auto") {
		return SendBehaviorAuto
	}
	return SendBehaviorPrompt
}

// BehaviorString formats a SendBehavior value for JSON/headers.
func BehaviorString(b uint32) string {
	if b == SendBehaviorAuto {
		return "auto"
	}
	return "prompt"
}

// NormalizeOptions validates, trims, deduplicates, and assigns 1-based IDs to options.
func NormalizeOptions(raw []string, behavior uint32, maxCount, maxLen int) ([]Option, error) {
	if maxCount <= 0 {
		maxCount = 10
	}
	if maxLen <= 0 {
		maxLen = 40
	}
	if behavior != SendBehaviorAuto {
		behavior = SendBehaviorPrompt
	}
	out, err := collectNormalizedOptions(raw, behavior, maxCount, maxLen)
	if err != nil {
		return nil, err
	}
	if len(out) < 2 {
		return nil, errors.New("voting: at least two distinct voting options are required")
	}
	return out, nil
}

func collectNormalizedOptions(raw []string, behavior uint32, maxCount, maxLen int) ([]Option, error) {
	seen := map[string]bool{}
	out := make([]Option, 0, len(raw))
	for i := range raw {
		label, err := validateOptionLabel(raw[i], maxLen)
		if err != nil {
			return nil, err
		}
		if label == "" {
			continue
		}
		low := strings.ToLower(label)
		if seen[low] {
			continue
		}
		seen[low] = true
		if len(out) >= maxCount {
			return nil, fmt.Errorf("voting: too many options (max %d)", maxCount)
		}
		out = append(out, Option{
			ID:           uint32(len(out) + 1), // #nosec G115 -- len(out) < maxCount <= 20
			Label:        label,
			SendBehavior: behavior,
		})
	}
	return out, nil
}

func validateOptionLabel(raw string, maxLen int) (string, error) {
	label := strings.TrimSpace(raw)
	if label == "" {
		return "", nil
	}
	if strings.ContainsAny(label, "\r\n\x00;") {
		return "", errors.New("voting: option contains disallowed control character or semicolon")
	}
	if utf8.RuneCountInString(label) > maxLen {
		return "", fmt.Errorf("voting: option exceeds max length %d", maxLen)
	}
	if len(utf16.Encode([]rune(label))) > maxExtraUnits {
		return "", errors.New("voting: option exceeds UTF-16 wire limit")
	}
	return label, nil
}

// EncodeVerbStream serializes voting options into the [MS-OXOMSG] 2.2.1.74 / 4.5 wire format.
func EncodeVerbStream(opts []Option) ([]byte, error) {
	if len(opts) == 0 || len(opts) > maxDecodeOptions {
		return nil, fmt.Errorf("%w: option count %d out of range", ErrInvalidVerbStream, len(opts))
	}
	buf := make([]byte, 0, 6+len(opts)*64)
	buf = binary.LittleEndian.AppendUint16(buf, VerbStreamVersion)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(opts))) // #nosec G115 -- bounded by maxDecodeOptions
	for i := range opts {
		next, err := appendVoteOption(buf, opts[i], uint32(i+1)) // #nosec G115 -- bounded by maxDecodeOptions
		if err != nil {
			return nil, err
		}
		buf = next
	}
	buf = binary.LittleEndian.AppendUint16(buf, VerbStreamVersion2)
	for i := range opts {
		next, err := appendVoteOptionExtra(buf, opts[i].Label)
		if err != nil {
			return nil, err
		}
		buf = next
	}
	return buf, nil
}

func appendVoteOption(buf []byte, opt Option, fallbackID uint32) ([]byte, error) {
	ansi := toANSIPlaceholder(opt.Label)
	if len(ansi) == 0 || len(ansi) > maxExtraUnits {
		return nil, fmt.Errorf("%w: invalid option label length", ErrInvalidVerbStream)
	}
	id := opt.ID
	if id == 0 {
		id = fallbackID
	}
	behavior := opt.SendBehavior
	if behavior != SendBehaviorAuto && behavior != SendBehaviorPrompt {
		behavior = SendBehaviorPrompt
	}
	useUS := uint32(0)
	if opt.UseUSHeaders {
		useUS = 1
	}
	buf = binary.LittleEndian.AppendUint32(buf, VerbTypeVoting)
	buf = appendCountedBytes(buf, ansi)
	buf = appendCountedBytes(buf, []byte(verbMsgClass))
	buf = append(buf, 0) // Internal1StringCount
	buf = appendCountedBytes(buf, ansi)
	buf = binary.LittleEndian.AppendUint32(buf, 0) // Internal2
	buf = append(buf, 0)                           // Internal3
	buf = binary.LittleEndian.AppendUint32(buf, useUS)
	buf = binary.LittleEndian.AppendUint32(buf, verbInternal4)
	buf = binary.LittleEndian.AppendUint32(buf, behavior)
	buf = binary.LittleEndian.AppendUint32(buf, verbInternal5)
	buf = binary.LittleEndian.AppendUint32(buf, id)
	buf = binary.LittleEndian.AppendUint32(buf, verbInternal6)
	return buf, nil
}

func appendVoteOptionExtra(buf []byte, label string) ([]byte, error) {
	units := utf16.Encode([]rune(label))
	if len(units) == 0 || len(units) > maxExtraUnits {
		return nil, fmt.Errorf("%w: invalid UTF-16 option length", ErrInvalidVerbStream)
	}
	buf = appendUTF16Counted(buf, units)
	buf = appendUTF16Counted(buf, units)
	return buf, nil
}

func appendCountedBytes(buf, val []byte) []byte {
	buf = append(buf, byte(len(val))) // #nosec G115 -- caller bounds len(val) <= 255
	return append(buf, val...)
}

func appendUTF16Counted(buf []byte, units []uint16) []byte {
	buf = append(buf, byte(len(units))) // #nosec G115 -- caller bounds len(units) <= 255
	for i := range units {
		buf = binary.LittleEndian.AppendUint16(buf, units[i])
	}
	return buf
}

// toANSIPlaceholder encodes ASCII characters verbatim and replaces non-ASCII
// runes with '?' so the legacy ANSI slot never breaks codepage length parity;
// the lossless text travels in VoteOptionExtras (UTF-16LE).
func toANSIPlaceholder(s string) []byte {
	runes := []rune(s)
	out := make([]byte, 0, len(runes))
	for i := range runes {
		if len(out) >= maxExtraUnits {
			break
		}
		if runes[i] >= 0x20 && runes[i] < 0x7F {
			out = append(out, byte(runes[i]))
			continue
		}
		out = append(out, '?')
	}
	return out
}

// DecodeVerbStream parses a PidLidVerbStream blob and returns only VoteOption
// entries whose VerbType equals VerbTypeVoting (0x00000004), preferring the
// UTF-16LE VoteOptionExtras labels when Version2 (0x0104) is present.
func DecodeVerbStream(data []byte) ([]Option, error) {
	c := &verbCursor{buf: data}
	ver, err := c.u16()
	if err != nil || ver != VerbStreamVersion {
		return nil, fmt.Errorf("%w: unsupported version %#x", ErrInvalidVerbStream, ver)
	}
	count, err := c.u32()
	if err != nil || count == 0 || count > maxDecodeOptions {
		return nil, fmt.Errorf("%w: invalid option count %d", ErrInvalidVerbStream, count)
	}
	raw, err := c.readOptions(count)
	if err != nil {
		return nil, err
	}
	if err := c.applyExtras(raw); err != nil {
		return nil, err
	}
	return filterVotingOptions(raw), nil
}

type parsedOption struct {
	verbType uint32
	opt      Option
}

func (c *verbCursor) readOptions(count uint32) ([]parsedOption, error) {
	out := make([]parsedOption, 0, count)
	for i := uint32(0); i < count; i++ {
		po, err := c.readOneOption()
		if err != nil {
			return nil, err
		}
		out = append(out, po)
	}
	return out, nil
}

func (c *verbCursor) readOneOption() (parsedOption, error) {
	verbType, err := c.u32()
	if err != nil {
		return parsedOption{}, err
	}
	name, err := c.ansiString()
	if err != nil {
		return parsedOption{}, err
	}
	if err := c.skipOptionStrings(); err != nil {
		return parsedOption{}, err
	}
	useUS, behavior, id, err := c.readOptionTail()
	if err != nil {
		return parsedOption{}, err
	}
	return parsedOption{
		verbType: verbType,
		opt: Option{
			ID:           id,
			Label:        strings.TrimSpace(name),
			SendBehavior: behavior,
			UseUSHeaders: useUS != 0,
		},
	}, nil
}

func (c *verbCursor) skipOptionStrings() error {
	// MsgClsName, Internal1String, DisplayNameRepeat.
	for range 3 {
		if _, err := c.ansiString(); err != nil {
			return err
		}
	}
	return nil
}

func (c *verbCursor) readOptionTail() (useUS, behavior, id uint32, err error) {
	if _, err = c.u32(); err != nil { // Internal2
		return 0, 0, 0, err
	}
	if _, err = c.u8(); err != nil { // Internal3
		return 0, 0, 0, err
	}
	if useUS, err = c.u32(); err != nil {
		return 0, 0, 0, err
	}
	if _, err = c.u32(); err != nil { // Internal4
		return 0, 0, 0, err
	}
	if behavior, err = c.u32(); err != nil {
		return 0, 0, 0, err
	}
	if _, err = c.u32(); err != nil { // Internal5
		return 0, 0, 0, err
	}
	if id, err = c.u32(); err != nil {
		return 0, 0, 0, err
	}
	if _, err = c.u32(); err != nil { // Internal6
		return 0, 0, 0, err
	}
	return useUS, behavior, id, nil
}

func (c *verbCursor) applyExtras(opts []parsedOption) error {
	if c.remaining() < 2 {
		return nil
	}
	ver2, err := c.u16()
	if err != nil {
		return err
	}
	if ver2 != VerbStreamVersion2 {
		return nil
	}
	for i := range opts {
		label, err := c.utf16String()
		if err != nil {
			return err
		}
		if _, err := c.utf16String(); err != nil { // DisplayNameRepeat
			return err
		}
		if trimmed := strings.TrimSpace(label); trimmed != "" {
			opts[i].opt.Label = trimmed
		}
	}
	return nil
}

func filterVotingOptions(raw []parsedOption) []Option {
	out := make([]Option, 0, len(raw))
	for i := range raw {
		if raw[i].verbType != VerbTypeVoting || raw[i].opt.Label == "" {
			continue
		}
		if raw[i].opt.ID == 0 {
			raw[i].opt.ID = uint32(len(out) + 1) // #nosec G115 -- len(out) < maxDecodeOptions
		}
		out = append(out, raw[i].opt)
	}
	return out
}

type verbCursor struct {
	buf []byte
	pos int
}

func (c *verbCursor) remaining() int {
	return len(c.buf) - c.pos
}

func (c *verbCursor) u8() (byte, error) {
	if c.remaining() < 1 {
		return 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidVerbStream)
	}
	b := c.buf[c.pos]
	c.pos++
	return b, nil
}

func (c *verbCursor) u16() (uint16, error) {
	if c.remaining() < 2 {
		return 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidVerbStream)
	}
	v := binary.LittleEndian.Uint16(c.buf[c.pos : c.pos+2])
	c.pos += 2
	return v, nil
}

func (c *verbCursor) u32() (uint32, error) {
	if c.remaining() < 4 {
		return 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidVerbStream)
	}
	v := binary.LittleEndian.Uint32(c.buf[c.pos : c.pos+4])
	c.pos += 4
	return v, nil
}

func (c *verbCursor) ansiString() (string, error) {
	n, err := c.u8()
	if err != nil {
		return "", err
	}
	if c.remaining() < int(n) {
		return "", fmt.Errorf("%w: truncated ANSI string", ErrInvalidVerbStream)
	}
	s := string(c.buf[c.pos : c.pos+int(n)])
	c.pos += int(n)
	return s, nil
}

func (c *verbCursor) utf16String() (string, error) {
	n, err := c.u8()
	if err != nil {
		return "", err
	}
	byteLen := int(n) * 2
	if c.remaining() < byteLen {
		return "", fmt.Errorf("%w: truncated UTF-16 string", ErrInvalidVerbStream)
	}
	units := make([]uint16, n)
	for i := range units {
		off := c.pos + i*2
		units[i] = binary.LittleEndian.Uint16(c.buf[off : off+2])
	}
	c.pos += byteLen
	return string(utf16.Decode(units)), nil
}
