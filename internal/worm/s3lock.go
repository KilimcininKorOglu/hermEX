package worm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- AWS S3 Object Lock mandates Content-MD5 header integrity checksum
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const s3EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// S3LockStore writes and inspects immutable objects using AWS S3 Object Lock APIs.
type S3LockStore struct {
	endpoint  *url.URL
	region    string
	bucket    string
	prefix    string
	accessKey string
	secretKey string
	pathStyle bool
	sseMode   string
	kmsKeyID  string
	client    *http.Client
}

// NewS3LockStore validates endpoint safety and builds an SSRF-guarded S3 Object Lock client.
func NewS3LockStore(t directory.WORMTarget) (*S3LockStore, error) {
	if err := ssrfguard.ValidateURL(t.S3Endpoint, t.AllowInternal); err != nil {
		return nil, fmt.Errorf("worm: invalid s3 endpoint: %w", err)
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(t.S3Endpoint), "/"))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(t.S3Bucket) == "" || t.S3AccessKey == "" || t.S3SecretKey == "" {
		return nil, errors.New("worm: s3 bucket, access key, and secret key are required")
	}
	region := strings.TrimSpace(t.S3Region)
	if region == "" {
		region = "us-east-1"
	}
	return &S3LockStore{
		endpoint:  u,
		region:    region,
		bucket:    strings.TrimSpace(t.S3Bucket),
		prefix:    strings.Trim(strings.TrimSpace(t.S3Prefix), "/"),
		accessKey: t.S3AccessKey,
		secretKey: t.S3SecretKey,
		pathStyle: t.S3PathStyle,
		sseMode:   strings.TrimSpace(t.S3SSE),
		kmsKeyID:  strings.TrimSpace(t.S3KMSKeyID),
		client:    newGuardedHTTPClient(t.AllowInternal, 45*time.Second),
	}, nil
}

func newGuardedHTTPClient(allowInternal bool, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         ssrfguard.GuardedDial(allowInternal),
			TLSHandshakeTimeout: ssrfguard.DialTimeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *S3LockStore) effectiveKey(key string) (string, error) {
	clean := path.Clean("/" + strings.TrimSpace(key))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." || strings.Contains(clean, "..") {
		return "", fmt.Errorf("worm: invalid object key %q", key)
	}
	if s.prefix == "" {
		return clean, nil
	}
	return path.Clean(s.prefix + "/" + clean), nil
}

func (s *S3LockStore) buildURL(fullKey string, q url.Values) (*url.URL, string) {
	u := *s.endpoint
	basePath := strings.TrimRight(u.Path, "/")
	if s.pathStyle {
		u.Path = basePath + "/" + s.bucket
		if fullKey != "" {
			u.Path += "/" + fullKey
		}
	} else {
		u.Host = s.bucket + "." + u.Host
		if fullKey != "" {
			u.Path = basePath + "/" + fullKey
		} else {
			u.Path = basePath + "/"
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return &u, encodeURIPath(u.Path)
}

func encodeURIPath(rawPath string) string {
	segs := strings.Split(rawPath, "/")
	for i := range segs {
		segs[i] = awsURIEncode(segs[i], false)
	}
	return strings.Join(segs, "/")
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isAWSUnreserved(c) || (!encodeSlash && c == '/') {
			b = append(b, c)
		} else {
			b = append(b, fmt.Sprintf("%%%02X", c)...)
		}
	}
	return string(b)
}

func isAWSUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func (s *S3LockStore) signAndDo(ctx context.Context, method, fullKey string, q url.Values, extra map[string]string, data []byte) (*http.Response, error) {
	reqURL, canonURI := s.buildURL(fullKey, q)
	var body io.Reader
	if len(data) > 0 {
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = int64(len(data))
	now := time.Now().UTC()
	payloadHash := s3EmptySHA256
	if len(data) > 0 {
		sum := sha256.Sum256(data)
		payloadHash = hex.EncodeToString(sum[:])
	}
	req.Host = reqURL.Host
	req.Header.Set("Host", reqURL.Host)
	req.Header.Set("x-amz-date", now.Format("20060102T150405Z"))
	req.Header.Set("x-amz-content-sha256", payloadHash)
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", s.sigV4Header(now, method, canonURI, q, req.Header, payloadHash))
	return s.client.Do(req)
}

func (s *S3LockStore) sigV4Header(now time.Time, method, canonURI string, q url.Values, hdr http.Header, payloadHash string) string {
	dateStamp := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	canonHeaders, signedHeaders := canonicalizeHeaders(hdr)
	canonQuery := canonicalizeQuery(q)
	canonReq := method + "\n" + canonURI + "\n" + canonQuery + "\n" + canonHeaders + "\n" + signedHeaders + "\n" + payloadHash
	scope := dateStamp + "/" + s.region + "/s3/aws4_request"
	crSum := sha256.Sum256([]byte(canonReq))
	strToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crSum[:])
	sigKey := deriveSigV4Key(s.secretKey, dateStamp, s.region, "s3")
	sig := hex.EncodeToString(hmacSHA256Bytes(sigKey, []byte(strToSign)))
	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKey, scope, signedHeaders, sig)
}

func canonicalizeHeaders(hdr http.Header) (string, string) {
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-md5" || strings.HasPrefix(lk, "x-amz-") {
			keys = append(keys, lk)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for i := range keys {
		lines = append(lines, keys[i]+":"+strings.TrimSpace(hdr.Get(keys[i]))+"\n")
	}
	return strings.Join(lines, ""), strings.Join(keys, ";")
}

func canonicalizeQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for i := range keys {
		ek := awsURIEncode(keys[i], true)
		vals := append([]string(nil), q[keys[i]]...)
		sort.Strings(vals)
		for j := range vals {
			parts = append(parts, ek+"="+awsURIEncode(vals[j], true))
		}
	}
	return strings.Join(parts, "&")
}

func deriveSigV4Key(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256Bytes([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	kService := hmacSHA256Bytes(kRegion, []byte(service))
	return hmacSHA256Bytes(kService, []byte("aws4_request"))
}

func hmacSHA256Bytes(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write(data); err != nil {
		return nil
	}
	return mac.Sum(nil)
}

func contentMD5Base64(data []byte) string {
	sum := md5.Sum(data) // #nosec G401 -- required by S3 Object Lock PutObject/Retention/LegalHold API
	return base64.StdEncoding.EncodeToString(sum[:])
}

type s3ObjectLockConfigXML struct {
	ObjectLockEnabled string `xml:"ObjectLockEnabled"`
}

// Test checks bucket reachability and verifies Object Lock is enabled on the bucket.
func (s *S3LockStore) Test(ctx context.Context) error {
	headResp, err := s.signAndDo(ctx, http.MethodHead, "", nil, nil, nil)
	if err != nil {
		return err
	}
	closeQuiet(headResp.Body)
	if headResp.StatusCode < 200 || headResp.StatusCode >= 300 {
		return fmt.Errorf("worm: s3 head bucket status %d", headResp.StatusCode)
	}
	lockResp, err := s.signAndDo(ctx, http.MethodGet, "", url.Values{"object-lock": {""}}, nil, nil)
	if err != nil {
		return err
	}
	defer closeQuiet(lockResp.Body)
	if lockResp.StatusCode < 200 || lockResp.StatusCode >= 300 {
		return fmt.Errorf("worm: s3 object-lock configuration status %d", lockResp.StatusCode)
	}
	var cfg s3ObjectLockConfigXML
	if dErr := xml.NewDecoder(lockResp.Body).Decode(&cfg); dErr != nil {
		return fmt.Errorf("worm: decode object-lock config: %w", dErr)
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.ObjectLockEnabled), "Enabled") {
		return errors.New("worm: s3 bucket does not have Object Lock enabled")
	}
	return nil
}

// PutLockedObject uploads data with S3 Object Lock retention headers and Content-MD5.
func (s *S3LockStore) PutLockedObject(ctx context.Context, key string, data []byte, contentType, lockMode string, retainUntil time.Time, legalHold bool) (PutResult, error) {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return PutResult{}, err
	}
	hdrs := map[string]string{
		"Content-Type":                        contentType,
		"Content-MD5":                         contentMD5Base64(data),
		"x-amz-object-lock-mode":              lockMode,
		"x-amz-object-lock-retain-until-date": retainUntil.UTC().Format("2006-01-02T15:04:05.000Z"),
	}
	if legalHold {
		hdrs["x-amz-object-lock-legal-hold"] = "ON"
	}
	if s.sseMode != "" {
		hdrs["x-amz-server-side-encryption"] = s.sseMode
		if s.sseMode == "aws:kms" && s.kmsKeyID != "" {
			hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = s.kmsKeyID
		}
	}
	resp, err := s.signAndDo(ctx, http.MethodPut, fullKey, nil, hdrs, data)
	if err != nil {
		return PutResult{}, err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PutResult{}, fmt.Errorf("worm: s3 put locked object status %d", resp.StatusCode)
	}
	return PutResult{
		VersionID: strings.TrimSpace(resp.Header.Get("x-amz-version-id")),
		ETag:      strings.Trim(resp.Header.Get("ETag"), `"`),
	}, nil
}

// GetObject fetches the locked object bytes (optionally pinned to versionID).
func (s *S3LockStore) GetObject(ctx context.Context, key, versionID string) ([]byte, error) {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return nil, err
	}
	q := versionQuery(versionID)
	resp, err := s.signAndDo(ctx, http.MethodGet, fullKey, q, nil, nil)
	if err != nil {
		return nil, err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("worm: s3 get object status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

type s3RetentionXML struct {
	XMLName         xml.Name `xml:"Retention"`
	Mode            string   `xml:"Mode"`
	RetainUntilDate string   `xml:"RetainUntilDate"`
}

type s3LegalHoldXML struct {
	XMLName xml.Name `xml:"LegalHold"`
	Status  string   `xml:"Status"`
}

// GetObjectRetention reads the object's S3 Object Lock mode and retain-until timestamp.
func (s *S3LockStore) GetObjectRetention(ctx context.Context, key, versionID string) (LockState, error) {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return LockState{}, err
	}
	q := versionQuery(versionID)
	q.Set("retention", "")
	resp, err := s.signAndDo(ctx, http.MethodGet, fullKey, q, nil, nil)
	if err != nil {
		return LockState{}, err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return LockState{}, fmt.Errorf("worm: s3 get retention status %d", resp.StatusCode)
	}
	var out s3RetentionXML
	if dErr := xml.NewDecoder(resp.Body).Decode(&out); dErr != nil {
		return LockState{}, dErr
	}
	until, pErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(out.RetainUntilDate))
	if pErr != nil {
		return LockState{}, pErr
	}
	return LockState{LockMode: strings.ToUpper(strings.TrimSpace(out.Mode)), RetainUntil: until.UTC()}, nil
}

// PutObjectRetention extends retention mode/date using Content-MD5.
func (s *S3LockStore) PutObjectRetention(ctx context.Context, key, versionID, lockMode string, retainUntil time.Time) error {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return err
	}
	body, err := xml.Marshal(s3RetentionXML{
		Mode:            lockMode,
		RetainUntilDate: retainUntil.UTC().Format("2006-01-02T15:04:05.000Z"),
	})
	if err != nil {
		return err
	}
	q := versionQuery(versionID)
	q.Set("retention", "")
	hdrs := map[string]string{"Content-Type": "application/xml", "Content-MD5": contentMD5Base64(body)}
	resp, err := s.signAndDo(ctx, http.MethodPut, fullKey, q, hdrs, body)
	if err != nil {
		return err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("worm: s3 put retention status %d", resp.StatusCode)
	}
	return nil
}

// GetObjectLegalHold queries the object's S3 Object Lock legal hold status.
func (s *S3LockStore) GetObjectLegalHold(ctx context.Context, key, versionID string) (bool, error) {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return false, err
	}
	q := versionQuery(versionID)
	q.Set("legal-hold", "")
	resp, err := s.signAndDo(ctx, http.MethodGet, fullKey, q, nil, nil)
	if err != nil {
		return false, err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("worm: s3 get legal-hold status %d", resp.StatusCode)
	}
	var out s3LegalHoldXML
	if dErr := xml.NewDecoder(resp.Body).Decode(&out); dErr != nil {
		return false, dErr
	}
	return strings.EqualFold(strings.TrimSpace(out.Status), "ON"), nil
}

// PutObjectLegalHold sets ON or OFF legal hold on one object version.
func (s *S3LockStore) PutObjectLegalHold(ctx context.Context, key, versionID string, hold bool) error {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return err
	}
	status := "OFF"
	if hold {
		status = "ON"
	}
	body, err := xml.Marshal(s3LegalHoldXML{Status: status})
	if err != nil {
		return err
	}
	q := versionQuery(versionID)
	q.Set("legal-hold", "")
	hdrs := map[string]string{"Content-Type": "application/xml", "Content-MD5": contentMD5Base64(body)}
	resp, err := s.signAndDo(ctx, http.MethodPut, fullKey, q, hdrs, body)
	if err != nil {
		return err
	}
	defer closeQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("worm: s3 put legal-hold status %d", resp.StatusCode)
	}
	return nil
}

func versionQuery(versionID string) url.Values {
	q := url.Values{}
	if v := strings.TrimSpace(versionID); v != "" {
		q.Set("versionId", v)
	}
	return q
}

func closeQuiet(c io.Closer) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil {
		return
	}
}
