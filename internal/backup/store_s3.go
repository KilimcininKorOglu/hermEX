package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	s3EmptySHA256     = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3UnsignedPayload = "UNSIGNED-PAYLOAD"
	s3PartSize        = 8 * 1024 * 1024
	s3MultipartThresh = 16 * 1024 * 1024
	s3MaxParts        = 10000
)

type s3Store struct {
	endpoint   *url.URL
	region     string
	bucket     string
	prefix     string
	accessKey  string
	secretKey  string
	pathStyle  bool
	sseMode    string
	kmsKeyID   string
	client     *http.Client
	partSize   int64
	threshSize int64
}

func newS3Store(t directory.BackupTarget) (*s3Store, error) {
	if err := ssrfguard.ValidateURL(t.S3Endpoint, t.AllowInternal); err != nil {
		return nil, fmt.Errorf("backup: invalid s3 endpoint: %w", err)
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(t.S3Endpoint), "/"))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(t.S3Bucket) == "" || t.S3AccessKey == "" || t.S3SecretKey == "" {
		return nil, errors.New("backup: s3 bucket, access key, and secret key are required")
	}
	region := strings.TrimSpace(t.S3Region)
	if region == "" {
		region = "us-east-1"
	}
	return &s3Store{
		endpoint:   u,
		region:     region,
		bucket:     strings.TrimSpace(t.S3Bucket),
		prefix:     strings.Trim(strings.TrimSpace(t.S3Prefix), "/"),
		accessKey:  t.S3AccessKey,
		secretKey:  t.S3SecretKey,
		pathStyle:  t.S3PathStyle,
		sseMode:    strings.TrimSpace(t.S3SSE),
		kmsKeyID:   strings.TrimSpace(t.S3KMSKeyID),
		client:     newSSRFGuardedUploadClient(t.AllowInternal),
		partSize:   s3PartSize,
		threshSize: s3MultipartThresh,
	}, nil
}

func newSSRFGuardedUploadClient(allowInternal bool) *http.Client {
	return &http.Client{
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

func (s *s3Store) effectiveKey(key string) (string, error) {
	clean, err := SanitizeKey(key)
	if err != nil {
		return "", err
	}
	if s.prefix == "" {
		return clean, nil
	}
	return path.Clean(s.prefix + "/" + clean), nil
}

func (s *s3Store) stripPrefix(fullKey string) string {
	if s.prefix == "" {
		return fullKey
	}
	return strings.TrimPrefix(fullKey, s.prefix+"/")
}

func (s *s3Store) buildURL(fullKey string, q url.Values) (*url.URL, string) {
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
	return &u, encodeS3URIPath(u.Path)
}

func encodeS3URIPath(rawPath string) string {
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

func (s *s3Store) signAndDo(ctx context.Context, method, fullKey string, q url.Values, extra map[string]string, body io.ReadSeeker, contentLen int64) (*http.Response, error) {
	reqURL, canonURI := s.buildURL(fullKey, q)
	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), body)
	if err != nil {
		return nil, err
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	now := time.Now().UTC()
	payloadHash := computePayloadHash(body, contentLen)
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

func computePayloadHash(body io.ReadSeeker, contentLen int64) string {
	if body == nil || contentLen == 0 {
		return s3EmptySHA256
	}
	if contentLen > 0 && contentLen <= 1024*1024 {
		h := sha256.New()
		if _, err := io.Copy(h, body); err == nil {
			if _, sErr := body.Seek(0, io.SeekStart); sErr == nil {
				return hex.EncodeToString(h.Sum(nil))
			}
		}
	}
	return s3UnsignedPayload
}

func (s *s3Store) sigV4Header(now time.Time, method, canonURI string, q url.Values, hdr http.Header, payloadHash string) string {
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
		if lk == "host" || strings.HasPrefix(lk, "x-amz-") {
			keys = append(keys, lk)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+":"+strings.TrimSpace(hdr.Get(k))+"\n")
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
	for _, k := range keys {
		ek := awsURIEncode(k, true)
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEncode(v, true))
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

func (s *s3Store) sseHeaders() map[string]string {
	if s.sseMode == "" {
		return nil
	}
	out := map[string]string{"x-amz-server-side-encryption": s.sseMode}
	if s.sseMode == "aws:kms" && s.kmsKeyID != "" {
		out["x-amz-server-side-encryption-aws-kms-key-id"] = s.kmsKeyID
	}
	return out
}

func (s *s3Store) Test(ctx context.Context) error {
	resp, err := s.signAndDo(ctx, http.MethodHead, "", nil, nil, nil, 0)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("backup: s3 head bucket status %d", resp.StatusCode)
}

func (s *s3Store) PutFile(ctx context.Context, key, localPath string) error {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return err
	}
	// #nosec G304 -- localPath is caller-staged backup file
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(f)
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() >= s.threshSize {
		return s.putMultipart(ctx, fullKey, f, info.Size())
	}
	return s.putSingle(ctx, fullKey, f, info.Size())
}

func (s *s3Store) putSingle(ctx context.Context, fullKey string, f *os.File, size int64) error {
	resp, err := s.signAndDo(ctx, http.MethodPut, fullKey, nil, s.sseHeaders(), f, size)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	msg, rErr := io.ReadAll(io.LimitReader(resp.Body, 512))
	if rErr != nil {
		return fmt.Errorf("backup: s3 put status %d", resp.StatusCode)
	}
	return fmt.Errorf("backup: s3 put status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
}

type initiateMultipartResult struct {
	UploadID string `xml:"UploadId"`
}

type completeMultipartPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

type completeMultipartReq struct {
	XMLName xml.Name                `xml:"CompleteMultipartUpload"`
	Parts   []completeMultipartPart `xml:"Part"`
}

func (s *s3Store) putMultipart(ctx context.Context, fullKey string, f *os.File, size int64) error {
	uploadID, err := s.initMultipart(ctx, fullKey)
	if err != nil {
		return err
	}
	parts, err := s.uploadAllParts(ctx, fullKey, uploadID, f, size)
	if err != nil {
		s.abortMultipart(fullKey, uploadID)
		return err
	}
	if err := s.completeMultipart(ctx, fullKey, uploadID, parts); err != nil {
		s.abortMultipart(fullKey, uploadID)
		return err
	}
	return nil
}

func (s *s3Store) initMultipart(ctx context.Context, fullKey string) (string, error) {
	q := url.Values{"uploads": {""}}
	resp, err := s.signAndDo(ctx, http.MethodPost, fullKey, q, s.sseHeaders(), nil, 0)
	if err != nil {
		return "", err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("backup: s3 initiate multipart status %d", resp.StatusCode)
	}
	var out initiateMultipartResult
	if err := xml.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.UploadID == "" {
		return "", errors.New("backup: s3 empty multipart UploadId")
	}
	return out.UploadID, nil
}

func (s *s3Store) uploadAllParts(ctx context.Context, fullKey, uploadID string, f *os.File, totalSize int64) ([]completeMultipartPart, error) {
	partSize := s.partSize
	if totalSize/partSize >= s3MaxParts {
		partSize = (totalSize / s3MaxParts) + 1
	}
	var parts []completeMultipartPart
	partNum := 1
	for off := int64(0); off < totalSize; off += partSize {
		n := min(partSize, totalSize-off)
		etag, err := s.uploadOnePart(ctx, fullKey, uploadID, partNum, io.NewSectionReader(f, off, n), n)
		if err != nil {
			return nil, err
		}
		parts = append(parts, completeMultipartPart{PartNumber: partNum, ETag: etag})
		partNum++
	}
	return parts, nil
}

func (s *s3Store) uploadOnePart(ctx context.Context, fullKey, uploadID string, partNum int, sr *io.SectionReader, size int64) (string, error) {
	q := url.Values{
		"partNumber": {strconv.Itoa(partNum)},
		"uploadId":   {uploadID},
	}
	resp, err := s.signAndDo(ctx, http.MethodPut, fullKey, q, nil, sr, size)
	if err != nil {
		return "", err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("backup: s3 upload part %d status %d", partNum, resp.StatusCode)
	}
	return strings.TrimSpace(resp.Header.Get("ETag")), nil
}

func (s *s3Store) completeMultipart(ctx context.Context, fullKey, uploadID string, parts []completeMultipartPart) error {
	body, err := xml.Marshal(completeMultipartReq{Parts: parts})
	if err != nil {
		return err
	}
	q := url.Values{"uploadId": {uploadID}}
	resp, err := s.signAndDo(ctx, http.MethodPost, fullKey, q, nil, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("backup: s3 complete multipart status %d", resp.StatusCode)
	}
	return nil
}

func (s *s3Store) abortMultipart(fullKey, uploadID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := s.signAndDo(ctx, http.MethodDelete, fullKey, url.Values{"uploadId": {uploadID}}, nil, nil, 0)
	if err == nil {
		closeBodyQuiet(resp.Body)
	}
}

func (s *s3Store) GetFile(ctx context.Context, key, localPath string) error {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return err
	}
	resp, err := s.signAndDo(ctx, http.MethodGet, fullKey, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("backup: s3 get status %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepathDir(localPath), 0o750); err != nil {
		return err
	}
	return atomicfile.WriteFunc(localPath, 0o600, func(w io.Writer) error {
		_, err := io.Copy(w, resp.Body)
		return err
	})
}

func filepathDir(p string) string {
	idx := strings.LastIndexAny(p, `/\`)
	if idx <= 0 {
		return "."
	}
	return p[:idx]
}

func (s *s3Store) Head(ctx context.Context, key string) (RemoteObject, bool, error) {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	resp, err := s.signAndDo(ctx, http.MethodHead, fullKey, nil, nil, nil, 0)
	if err != nil {
		return RemoteObject{}, false, err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return RemoteObject{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return RemoteObject{}, false, fmt.Errorf("backup: s3 head status %d", resp.StatusCode)
	}
	cleanKey, err := SanitizeKey(key)
	if err != nil {
		return RemoteObject{}, false, err
	}
	return RemoteObject{
		Key:       cleanKey,
		SizeBytes: resp.ContentLength,
		ETag:      strings.Trim(resp.Header.Get("ETag"), `"`),
	}, true, nil
}

type listBucketV2Result struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
	} `xml:"Contents"`
}

func (s *s3Store) List(ctx context.Context, prefix string) ([]RemoteObject, error) {
	fullPrefix := s.prefix
	trimPref := strings.Trim(strings.TrimSpace(prefix), "/")
	if trimPref != "" {
		if fullPrefix == "" {
			fullPrefix = trimPref
		} else {
			fullPrefix = fullPrefix + "/" + trimPref
		}
	}
	var out []RemoteObject
	var token string
	for {
		res, err := s.listOnePage(ctx, fullPrefix, token)
		if err != nil {
			return nil, err
		}
		for _, item := range res.Contents {
			lm, pErr := time.Parse(time.RFC3339, item.LastModified)
			if pErr != nil {
				lm = time.Time{}
			}
			out = append(out, RemoteObject{
				Key:          s.stripPrefix(item.Key),
				SizeBytes:    item.Size,
				LastModified: lm.UTC(),
				ETag:         strings.Trim(item.ETag, `"`),
			})
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			break
		}
		token = res.NextContinuationToken
	}
	return out, nil
}

func (s *s3Store) listOnePage(ctx context.Context, fullPrefix, contToken string) (listBucketV2Result, error) {
	q := url.Values{"list-type": {"2"}}
	if fullPrefix != "" {
		q.Set("prefix", fullPrefix)
	}
	if contToken != "" {
		q.Set("continuation-token", contToken)
	}
	resp, err := s.signAndDo(ctx, http.MethodGet, "", q, nil, nil, 0)
	if err != nil {
		return listBucketV2Result{}, err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return listBucketV2Result{}, fmt.Errorf("backup: s3 list status %d", resp.StatusCode)
	}
	var out listBucketV2Result
	if err := xml.NewDecoder(resp.Body).Decode(&out); err != nil {
		return listBucketV2Result{}, err
	}
	return out, nil
}

func (s *s3Store) Delete(ctx context.Context, key string) error {
	fullKey, err := s.effectiveKey(key)
	if err != nil {
		return err
	}
	resp, err := s.signAndDo(ctx, http.MethodDelete, fullKey, nil, nil, nil, 0)
	if err != nil {
		return err
	}
	defer closeBodyQuiet(resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("backup: s3 delete status %d", resp.StatusCode)
}

func closeBodyQuiet(c io.Closer) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil {
		return
	}
}

func closeBodyQuietFunc(fn func() error) {
	if fn == nil {
		return
	}
	if err := fn(); err != nil {
		return
	}
}
