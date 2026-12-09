package activesync

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"hermex/internal/serve"
	"hermex/internal/wbxml"
)

// DefaultMaxRequestBody caps a command's WBXML request body; it is the fallback when no
// operator limit has been set.
const DefaultMaxRequestBody = 4 << 20

// reqBodyLimit holds the operator-set WBXML request-body cap (bytes; 0 = use the
// default), set by SetMaxRequestBody and read live at each request, so the ActiveSync
// daemon's poll can apply an edit without a restart. ActiveSync is a per-process
// singleton, so a package-level value is the right scope.
var reqBodyLimit atomic.Int64

// SetMaxRequestBody sets the maximum accepted WBXML request body in bytes (0 restores
// the built-in default). It is safe to call concurrently with request handling, so an
// operator's edit applies without a restart.
func SetMaxRequestBody(n int64) {
	if n < 0 {
		n = 0
	}
	reqBodyLimit.Store(n)
}

// maxBodyLimit resolves the live request-body cap: the operator-set value, or the
// built-in default when none is set.
func maxBodyLimit() int64 {
	if v := reqBodyLimit.Load(); v > 0 {
		return v
	}
	return DefaultMaxRequestBody
}

// readWBXML reads and decodes the WBXML request body.
func readWBXML(r *http.Request) (*wbxml.Node, error) {
	body, err := serve.ReadBody(r.Body, maxBodyLimit())
	if err != nil {
		return nil, err
	}
	return wbxml.Unmarshal(body)
}

// writeWBXML encodes a response tree and writes it with the EAS content type.
func writeWBXML(w http.ResponseWriter, root *wbxml.Node) {
	w.Header().Set("Content-Type", "application/vnd.ms-sync.wbxml")
	if _, err := w.Write(wbxml.Marshal(root)); err != nil {
		// The status line is already sent; the device went away mid-reply, and
		// the request log records the request itself.
		log.Printf("activesync: write reply: %v", err)
	}
}

// supportedProtocols is the set of EAS protocol versions advertised and served,
// lowest to highest. Modern clients (iOS, Outlook mobile) negotiate 16.1 and may
// refuse to connect unless it is advertised; the 14.x pair keeps older clients
// working. Versions below 14.0 are omitted: their schema predates AirSyncBase, which
// every body-carrying response here relies on.
var supportedProtocols = []string{"14.0", "14.1", "16.0", "16.1"}

// highestProtocol is the newest version supported, reported in MS-Server-ActiveSync.
const highestProtocol = "16.1"

// defaultProtocol is the version assumed when a request carries no
// MS-ASProtocolVersion header (the conservative floor).
const defaultProtocol = "14.1"

// asRequest holds the command parameters carried in the request line, from
// either the plain query string or the MS-ASHTTP base64-packed form.
type asRequest struct {
	cmd            string
	user           string
	deviceID       string
	deviceType     string
	policyKey      string
	attachmentName string
}

// MS-ASHTTP §2.2.1.1.1.1.3 packed command parameter TLV tags.
const (
	paramTagAttachmentName byte = 0
	paramTagUser           byte = 8
)

// commandNames maps the MS-ASHTTP base64 command codes to their command names.
var commandNames = map[byte]string{
	0:  "Sync",
	1:  "SendMail",
	2:  "SmartForward",
	3:  "SmartReply",
	4:  "GetAttachment",
	5:  "GetHierarchy",
	9:  "FolderSync",
	10: "FolderCreate",
	11: "FolderDelete",
	12: "FolderUpdate",
	13: "MoveItems",
	14: "GetItemEstimate",
	15: "MeetingResponse",
	16: "Search",
	17: "Settings",
	18: "Ping",
	19: "ItemOperations",
	20: "Provision",
	21: "ResolveRecipients",
	22: "ValidateCert",
	23: "Find",
}

// protocolVersion reports the negotiated protocol version from the request header.
// A version the client chose from the advertised set is honored; an absent or
// unadvertised version falls back to the conservative floor.
func protocolVersion(r *http.Request) string {
	v := r.Header.Get("MS-ASProtocolVersion")
	if v != "" && slices.Contains(supportedProtocols, v) {
		return v
	}
	return defaultProtocol
}

// parseQuery extracts the command parameters from the request. ActiveSync sends
// them either as a plain query string (Cmd=...&User=...&DeviceId=...) or, since
// 12.1, as a single base64-packed token (MS-ASHTTP §2.2.1.1.1.1). Per MS-ASHTTP
// §2.2.1.1.2.8, plain-query requests carry the policy key in X-MS-PolicyKey.
func parseQuery(r *http.Request) (asRequest, error) {
	headerKey := strings.TrimSpace(r.Header.Get("X-MS-PolicyKey"))
	if cmd := r.URL.Query().Get("Cmd"); cmd != "" {
		q := r.URL.Query()
		if !validPlainDeviceID(q.Get("DeviceId")) {
			return asRequest{}, errBadDeviceID
		}
		pk := headerKey
		if pk == "" {
			pk = q.Get("PolicyKey")
		}
		return asRequest{
			cmd:            cmd,
			user:           q.Get("User"),
			deviceID:       q.Get("DeviceId"),
			deviceType:     q.Get("DeviceType"),
			policyKey:      pk,
			attachmentName: q.Get("AttachmentName"),
		}, nil
	}
	if r.URL.RawQuery == "" {
		return asRequest{}, errors.New("missing command")
	}
	req, err := parseBase64Query(r.URL.RawQuery)
	if err != nil {
		return asRequest{}, err
	}
	if req.policyKey == "" {
		req.policyKey = headerKey
	}
	return req, nil
}

// parseBase64Query decodes the MS-ASHTTP base64-packed command string. The
// decoded layout is: protocol version (1), command code (1), locale (2),
// device id (length-prefixed), policy key (length-prefixed, 0 or 4 bytes),
// device type (length-prefixed), then optional command-parameter TLVs
// (MS-ASHTTP 2.2.1.1.1.1.1).
func parseBase64Query(raw string) (asRequest, error) {
	data, err := decodeBase64(raw)
	if err != nil {
		return asRequest{}, err
	}
	p := &packed{b: data}
	p.skip(1) // protocol version (the header is authoritative)
	code, ok := p.byte()
	if !ok {
		return asRequest{}, errBadPacked
	}
	p.skip(2) // locale
	// The Device ID length MUST be greater than 0 (MS-ASHTTP 2.2.1.1.1.1). The
	// field may be a binary GUID, so its bytes are not checked.
	devID, ok := p.lenPrefixed()
	if !ok || len(devID) == 0 {
		return asRequest{}, errBadPacked
	}
	policy, ok := p.lenPrefixed()
	if !ok {
		return asRequest{}, errBadPacked
	}
	devType, ok := p.lenPrefixed()
	if !ok {
		return asRequest{}, errBadPacked
	}
	req := asRequest{
		cmd:        commandNames[code],
		deviceID:   packedDeviceID(devID),
		deviceType: string(devType),
	}
	if len(policy) == 4 {
		key := uint32(policy[0]) | uint32(policy[1])<<8 | uint32(policy[2])<<16 | uint32(policy[3])<<24
		req.policyKey = strconv.FormatUint(uint64(key), 10)
	}
	if err := parsePackedParams(p, &req); err != nil {
		return asRequest{}, err
	}
	return req, nil
}

// parsePackedParams reads trailing MS-ASHTTP 2.2.1.1.1.1.1 Encoded Parameter
// TLVs (1-byte Tag, 1-byte Length, Value bytes) into req.
func parsePackedParams(p *packed, req *asRequest) error {
	for p.off < len(p.b) {
		tag, ok := p.byte()
		if !ok {
			return errBadPacked
		}
		val, ok := p.lenPrefixed()
		if !ok {
			return errBadPacked
		}
		switch tag {
		case paramTagAttachmentName:
			req.attachmentName = string(val)
		case paramTagUser:
			req.user = string(val)
		}
	}
	return nil
}

// errBadDeviceID reports a plain-query DeviceId outside the MS-ASHTTP grammar.
var errBadDeviceID = errors.New("malformed DeviceId")

// validPlainDeviceID reports whether a plain-query DeviceId matches the MS-ASHTTP
// device-id ABNF rule, 1*32(ALPHA / DIGIT). The value comes from the client and
// keys the device's stored state, so anything else is refused.
func validPlainDeviceID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, c := range []byte(id) {
		if !isASCIIAlnum(c) {
			return false
		}
	}
	return true
}

// isASCIIAlnum reports whether c is an ABNF ALPHA or DIGIT.
func isASCIIAlnum(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return false
}

// packedDeviceID turns a packed Device ID into the string that keys the device's
// state. An ID that is already 1 to 32 alphanumerics is used as sent, so it
// matches the same device's plain-query requests; any other ID, such as a binary
// GUID, is written as uppercase hex, because the state is stored as JSON and
// cannot carry arbitrary bytes unchanged.
func packedDeviceID(raw []byte) string {
	if s := string(raw); validPlainDeviceID(s) {
		return s
	}
	return strings.ToUpper(hex.EncodeToString(raw))
}

// errBadPacked reports a malformed base64-packed command string.
var errBadPacked = errors.New("malformed base64 command")

// decodeBase64 decodes the packed query, trying the encodings ActiveSync
// clients use: URL-safe and standard, each with and without padding.
func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{
		base64.URLEncoding, base64.RawURLEncoding,
		base64.StdEncoding, base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errBadPacked
}

// packed reads the MS-ASHTTP base64-packed structure with bounds checks.
type packed struct {
	b   []byte
	off int
}

func (p *packed) byte() (byte, bool) {
	if p.off >= len(p.b) {
		return 0, false
	}
	v := p.b[p.off]
	p.off++
	return v, true
}

func (p *packed) skip(n int) {
	p.off += n
}

// lenPrefixed reads a single length byte then that many value bytes.
func (p *packed) lenPrefixed() ([]byte, bool) {
	n, ok := p.byte()
	if !ok {
		return nil, false
	}
	if p.off+int(n) > len(p.b) {
		return nil, false
	}
	v := p.b[p.off : p.off+int(n)]
	p.off += int(n)
	return v, true
}

// supportedCommands is the MS-ASCMD command set this server dispatches, advertised
// to clients in the OPTIONS response. It must stay in step with the dispatch
// switch (server.go): a client reads this header to learn which commands the
// server supports, so a command omitted here is one the client will not use even
// though the server handles it.
var supportedCommands = []string{
	"Provision", "FolderSync", "FolderCreate", "FolderDelete", "FolderUpdate",
	"Sync", "GetItemEstimate", "Ping", "SendMail", "SmartForward", "SmartReply",
	"GetAttachment", "MeetingResponse", "Settings", "ItemOperations", "MoveItems",
	"ResolveRecipients", "Search", "Find", "ValidateCert",
}

// handleOptions answers an EAS OPTIONS request with the capability headers: the
// supported protocol versions and the advertised command set (MS-ASHTTP §3.1).
func (s *Server) handleOptions(w http.ResponseWriter) {
	w.Header().Set("MS-Server-ActiveSync", highestProtocol)
	w.Header().Set("MS-ASProtocolVersions", strings.Join(supportedProtocols, ","))
	w.Header().Set("MS-ASProtocolCommands", strings.Join(supportedCommands, ","))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}
