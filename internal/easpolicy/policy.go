// Package easpolicy models an ActiveSync device security policy (the EASProvisionDoc
// of MS-ASPROV) and the layered resolution the server applies: global default,
// domain override, and per-mailbox override. A policy is a partial set of fields: an
// unset field is not enforced and inherits the layer below (down to the device's own
// default), so an override carries only what it changes.
package easpolicy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// Kind distinguishes a boolean toggle, a numeric limit, and a string application list,
// so an editor renders the right control and values can be validated accurately.
type Kind int

const (
	Bool Kind = iota // 0 or 1 (a few fields also accept 2 for "allow but audit")
	Num              // a non-negative numeric limit
	List             // []string application-list entries ([MS-ASPROV] 2.2.2.22, 2.2.2.55)
)

const (
	// FieldUnapprovedInROMApplicationList blocks listed preinstalled ROM apps ([MS-ASPROV] 2.2.2.55).
	FieldUnapprovedInROMApplicationList = "UnapprovedInROMApplicationList"
	// FieldApprovedApplicationList restricts in-memory apps to listed SHA-1 hashes ([MS-ASPROV] 2.2.2.22).
	FieldApprovedApplicationList = "ApprovedApplicationList"

	// MaxAppListEntries bounds entries per application list to protect WBXML size and memory.
	MaxAppListEntries = 512
	// MaxAppNameBytes bounds an individual ROM application name per Windows/FS filename limits.
	MaxAppNameBytes = 255
)

// Field describes one policy field. Name is the MS-ASPROV element name, which is also
// the WBXML token name the wire layer maps it to.
type Field struct {
	Name string
	Kind Kind
}

// Fields is the canonical EASProvisionDoc policy field set in wire (token) order.
var Fields = []Field{
	{"DevicePasswordEnabled", Bool},
	{"AlphanumericDevicePasswordRequired", Bool},
	{"RequireStorageCardEncryption", Bool},
	{"PasswordRecoveryEnabled", Bool},
	{"AttachmentsEnabled", Bool},
	{"MinDevicePasswordLength", Num},
	{"MaxInactivityTimeDeviceLock", Num},
	{"MaxDevicePasswordFailedAttempts", Num},
	{"MaxAttachmentSize", Num},
	{"AllowSimpleDevicePassword", Bool},
	{"DevicePasswordExpiration", Num},
	{"DevicePasswordHistory", Num},
	{"AllowStorageCard", Bool},
	{"AllowCamera", Bool},
	{"RequireDeviceEncryption", Bool},
	{"AllowUnsignedApplications", Bool},
	{"AllowUnsignedInstallationPackages", Bool},
	{"MinDevicePasswordComplexCharacters", Num},
	{"AllowWiFi", Bool},
	{"AllowTextMessaging", Bool},
	{"AllowPOPIMAPEmail", Bool},
	{"AllowBluetooth", Num},
	{"AllowIrDA", Bool},
	{"RequireManualSyncWhenRoaming", Bool},
	{"AllowDesktopSync", Bool},
	{"MaxCalendarAgeFilter", Num},
	{"AllowHTMLEmail", Bool},
	{"MaxEmailAgeFilter", Num},
	{"MaxEmailBodyTruncationSize", Num},
	{"MaxEmailHTMLBodyTruncationSize", Num},
	{"RequireSignedSMIMEMessages", Bool},
	{"RequireEncryptedSMIMEMessages", Bool},
	{"RequireSignedSMIMEAlgorithm", Num},
	{"RequireEncryptionSMIMEAlgorithm", Num},
	{"AllowSMIMEEncryptionAlgorithmNegotiation", Num},
	{"AllowSMIMESoftCerts", Bool},
	{"AllowBrowser", Bool},
	{"AllowConsumerEmail", Bool},
	{"AllowRemoteDesktop", Bool},
	{"AllowInternetSharing", Bool},
	{FieldUnapprovedInROMApplicationList, List},
	{FieldApprovedApplicationList, List},
}

// known indexes Fields by name for O(1) validation.
var known = func() map[string]Field {
	m := make(map[string]Field, len(Fields))
	for _, f := range Fields {
		m[f.Name] = f
	}
	return m
}()

// valueRule is the value set [MS-ASPROV] 2.2.2 states for one numeric field: a
// closed range, or an explicit enumeration when set is non-empty.
type valueRule struct {
	min, max int
	set      []int
}

func (r valueRule) allows(v int) bool {
	if len(r.set) > 0 {
		return slices.Contains(r.set, v)
	}
	return v >= r.min && v <= r.max
}

// numericRules holds every numeric field whose [MS-ASPROV] 2.2.2 element page
// states a value set. A field absent here only has to be non-negative. The two
// truncation sizes admit -1 ("no truncation").
var numericRules = map[string]valueRule{
	"AllowBluetooth":                           {min: 0, max: 2},
	"MinDevicePasswordLength":                  {min: 1, max: 16},
	"MaxDevicePasswordFailedAttempts":          {min: 4, max: 16},
	"MinDevicePasswordComplexCharacters":       {min: 1, max: 4},
	"MaxCalendarAgeFilter":                     {set: []int{0, 4, 5, 6, 7}},
	"MaxEmailAgeFilter":                        {min: 0, max: 5},
	"RequireSignedSMIMEAlgorithm":              {min: 0, max: 1},
	"RequireEncryptionSMIMEAlgorithm":          {min: 0, max: 4},
	"AllowSMIMEEncryptionAlgorithmNegotiation": {min: 0, max: 2},
	"MaxEmailBodyTruncationSize":               {min: -1, max: math.MaxInt},
	"MaxEmailHTMLBodyTruncationSize":           {min: -1, max: math.MaxInt},
}

func numericValid(name string, v int) bool {
	if r, ok := numericRules[name]; ok {
		return r.allows(v)
	}
	return v >= 0
}

// Policy is a partial device policy: scalars map to int and application lists
// (ApprovedApplicationList, UnapprovedInROMApplicationList) map to []string.
type Policy map[string]any

// Int reads a scalar integer field from p.
func (p Policy) Int(name string) (int, bool) {
	if len(p) == 0 {
		return 0, false
	}
	v, ok := p[name]
	if !ok {
		return 0, false
	}
	n, ok := v.(int)
	return n, ok
}

// List reads a copy of a string-list field from p.
func (p Policy) List(name string) ([]string, bool) {
	if len(p) == 0 {
		return nil, false
	}
	raw, ok := p[name]
	if !ok {
		return nil, false
	}
	items, ok := asStringSlice(raw)
	if !ok {
		return nil, false
	}
	return slices.Clone(nonNilSlice(items)), true
}

// SetInt sets a scalar integer field on p.
func (p Policy) SetInt(name string, v int) {
	p[name] = v
}

// SetList sets a string-list field on p, storing a non-nil slice copy so an
// empty override serializes as [] rather than null.
func (p Policy) SetList(name string, items []string) {
	p[name] = slices.Clone(nonNilSlice(items))
}

func nonNilSlice(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

func asStringSlice(raw any) ([]string, bool) {
	if s, ok := raw.([]string); ok {
		return s, true
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(arr))
	for i, elem := range arr {
		str, isStr := elem.(string)
		if !isStr {
			return nil, false
		}
		out[i] = str
	}
	return out, true
}

// UnmarshalJSON decodes scalar fields strictly as int and list fields strictly
// as []string (ignoring null list values as unset/inherit).
func (p *Policy) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" {
		*p = nil
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err != nil {
		return err
	}
	out := make(Policy, len(rawMap))
	for name, rawVal := range rawMap {
		if err := decodePolicyEntry(out, name, rawVal); err != nil {
			return err
		}
	}
	*p = out
	return nil
}

func decodePolicyEntry(dst Policy, name string, rawVal json.RawMessage) error {
	f, ok := known[name]
	if !ok {
		var unknown any
		if err := json.Unmarshal(rawVal, &unknown); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		dst[name] = unknown
		return nil
	}
	if f.Kind == List {
		if strings.TrimSpace(string(rawVal)) == "null" {
			return nil
		}
		var list []string
		if err := json.Unmarshal(rawVal, &list); err != nil {
			return fmt.Errorf("%s: want string array: %w", name, err)
		}
		dst[name] = nonNilSlice(list)
		return nil
	}
	var n int
	if err := json.Unmarshal(rawVal, &n); err != nil {
		return fmt.Errorf("%s: want integer: %w", name, err)
	}
	dst[name] = n
	return nil
}

// Validate rejects unknown field names, wrong value types, and out-of-range
// scalar or invalid application-list values.
func (p Policy) Validate() error {
	for name, v := range p {
		f, ok := known[name]
		if !ok {
			return fmt.Errorf("unknown sync-policy field %q", name)
		}
		if err := validateField(f, v); err != nil {
			return err
		}
	}
	return nil
}

func validateField(f Field, raw any) error {
	if f.Kind == List {
		items, ok := asStringSlice(raw)
		if !ok {
			return fmt.Errorf("sync-policy field %q must be a string list", f.Name)
		}
		return validateListField(f.Name, items)
	}
	v, ok := raw.(int)
	if !ok {
		return fmt.Errorf("sync-policy field %q must be an integer", f.Name)
	}
	if f.Kind == Bool && v != 0 && v != 1 {
		return fmt.Errorf("sync-policy field %q is a toggle: want 0 or 1, got %d", f.Name, v)
	}
	if f.Kind == Num && !numericValid(f.Name, v) {
		return fmt.Errorf("sync-policy field %q is out of range: got %d", f.Name, v)
	}
	return nil
}

func validateListField(name string, items []string) error {
	if len(items) > MaxAppListEntries {
		return fmt.Errorf("sync-policy field %q exceeds maximum %d entries", name, MaxAppListEntries)
	}
	for idx, entry := range items {
		if name == FieldApprovedApplicationList && !validSHA1Hash(entry) {
			return fmt.Errorf("sync-policy field %q[%d] must be a valid 40-char hex or 20-byte base64 SHA-1 hash", name, idx)
		}
		if name == FieldUnapprovedInROMApplicationList && !validAppName(entry) {
			return fmt.Errorf("sync-policy field %q[%d] is not a valid ROM application name", name, idx)
		}
	}
	return nil
}

func hasSurroundingSpaceOrCtrl(s string) bool {
	if strings.TrimSpace(s) != s {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return true
		}
	}
	return false
}

func validSHA1Hash(s string) bool {
	if s == "" || hasSurroundingSpaceOrCtrl(s) {
		return false
	}
	if len(s) == 40 {
		return isHexString(s)
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(dec) != 20 {
		return false
	}
	return base64.StdEncoding.EncodeToString(dec) == s
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

func validAppName(s string) bool {
	if s == "" || len(s) > MaxAppNameBytes || hasSurroundingSpaceOrCtrl(s) {
		return false
	}
	if s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, "/\\")
}

func cloneValue(v any) any {
	if items, ok := asStringSlice(v); ok {
		return slices.Clone(nonNilSlice(items))
	}
	return v
}

// Merge resolves a base layer beneath an override layer: scalars and list
// fields present in override completely replace those in base, while unset
// fields inherit from base. Neither input is mutated.
func Merge(base, override Policy) Policy {
	out := make(Policy, len(base)+len(override))
	for k, v := range base {
		out[k] = cloneValue(v)
	}
	for k, v := range override {
		out[k] = cloneValue(v)
	}
	return out
}

// Clone returns an independent deep copy, or nil for a nil/empty policy so
// storage does not persist an empty object.
func (p Policy) Clone() Policy {
	if len(p) == 0 {
		return nil
	}
	out := make(Policy, len(p))
	for k, v := range p {
		out[k] = cloneValue(v)
	}
	return out
}

// Key returns a stable 32-bit FNV-1a policy-generation token for p, or "1" when
// p is empty. Both scalar values and configured application lists contribute in
// canonical Fields order so any policy change rotates the device key.
func Key(p Policy) string {
	if len(p) == 0 {
		return "1"
	}
	var buf []byte
	for _, f := range Fields {
		buf = appendPolicyKeyToken(buf, f, p)
	}
	sum := fnv1a32(buf)
	if sum <= 1 {
		sum += 2
	}
	return strconv.FormatUint(uint64(sum), 10)
}

func appendPolicyKeyToken(buf []byte, f Field, p Policy) []byte {
	if f.Kind == List {
		items, ok := p.List(f.Name)
		if !ok {
			return buf
		}
		buf = append(buf, f.Name...)
		buf = append(buf, '=')
		buf = append(buf, strings.Join(items, ",")...)
		return append(buf, ';')
	}
	v, ok := p.Int(f.Name)
	if !ok {
		return buf
	}
	buf = append(buf, f.Name...)
	buf = append(buf, '=')
	buf = strconv.AppendInt(buf, int64(v), 10)
	return append(buf, ';')
}

// fnv1a32 is 32-bit FNV-1a over b, the same function hash/fnv's New32a computes,
// written out so the key has no write call whose error would have to be discarded.
func fnv1a32(b []byte) uint32 {
	const offset, prime = 2166136261, 16777619
	h := uint32(offset)
	for _, c := range b {
		h ^= uint32(c)
		h *= prime
	}
	return h
}
