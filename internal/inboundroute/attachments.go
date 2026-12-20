package inboundroute

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// RenderedAttachment is the attachment representation serialized into webhook JSON payloads.
type RenderedAttachment struct {
	ID            string `json:"id"`
	Filename      string `json:"filename"`
	ContentType   string `json:"content_type"`
	SizeBytes     int64  `json:"size_bytes"`
	SHA256        string `json:"sha256"`
	ContentID     string `json:"content_id,omitempty"`
	Inline        bool   `json:"inline,omitempty"`
	DownloadURL   string `json:"download_url,omitempty"`
	ExpiresAt     int64  `json:"expires_at,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	Omitted       bool   `json:"omitted,omitempty"`
}

// AttachmentStore persists temporary encrypted blobs for signed_url mode.
type AttachmentStore interface {
	StoreInboundRouteAttachment(att directory.InboundRouteAttachment) error
	InboundAttachmentSigningKey() ([]byte, bool)
}

func newAttachmentUID() (string, error) {
	var raw [16]byte
	n, err := rand.Read(raw[:])
	if err != nil {
		return "", err
	}
	if n != len(raw) {
		return "", errors.New("inboundroute: short random read")
	}
	return "iatt_" + hex.EncodeToString(raw[:]), nil
}

// SignAttachmentToken computes the hex HMAC-SHA256 signature binding uid and exp.
func SignAttachmentToken(key []byte, uid string, exp int64) (string, error) {
	if len(key) == 0 {
		return "", errors.New("inboundroute: attachment signing key is required")
	}
	mac := hmac.New(sha256.New, key)
	msg := uid + "." + strconv.FormatInt(exp, 10)
	if _, err := mac.Write([]byte(msg)); err != nil {
		return "", err
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// SignAttachmentURL constructs a time-limited HMAC-signed public download URL.
func SignAttachmentURL(key []byte, baseURL, uid string, exp int64) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return "", errors.New("inboundroute: base URL is required for signed attachment links")
	}
	sig, err := SignAttachmentToken(key, uid, exp)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("exp", strconv.FormatInt(exp, 10))
	q.Set("sig", sig)
	return fmt.Sprintf("%s/inbound-attachments/%s?%s", base, url.PathEscape(uid), q.Encode()), nil
}

// VerifyAttachmentSig checks constant-time HMAC equality and expiry against now.
func VerifyAttachmentSig(key []byte, uid string, exp int64, sig string, now int64) bool {
	if len(key) == 0 || uid == "" || exp <= now {
		return false
	}
	expected, err := SignAttachmentToken(key, uid, exp)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(expected)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

// PrepareAttachments converts parsed attachments according to route.AttachmentMode.
func PrepareAttachments(
	store AttachmentStore,
	route directory.InboundRoute,
	deliveryUID string,
	atts []ParsedAttachment,
	now int64,
) ([]RenderedAttachment, error) {
	if len(atts) == 0 {
		return []RenderedAttachment{}, nil
	}
	cfg, err := ParseTemplateConfig(route.TemplateConfig)
	if err != nil {
		return nil, err
	}
	out := make([]RenderedAttachment, 0, len(atts))
	for i := range atts {
		rendered, rErr := prepareSingleAttachment(store, route, cfg, deliveryUID, atts[i], now)
		if rErr != nil {
			return nil, rErr
		}
		out = append(out, rendered)
	}
	return out, nil
}

func prepareSingleAttachment(
	store AttachmentStore,
	route directory.InboundRoute,
	cfg TemplateConfig,
	deliveryUID string,
	a ParsedAttachment,
	now int64,
) (RenderedAttachment, error) {
	uid, err := newAttachmentUID()
	if err != nil {
		return RenderedAttachment{}, err
	}
	ra := RenderedAttachment{
		ID:          uid,
		Filename:    a.Filename,
		ContentType: a.ContentType,
		SizeBytes:   a.SizeBytes,
		SHA256:      a.SHA256,
		ContentID:   a.ContentID,
		Inline:      a.Inline,
	}
	switch route.AttachmentMode {
	case directory.InboundAttachInlineBase64:
		applyInlineBase64(&ra, a.Data, route.InlineMaxBytes)
	case directory.InboundAttachSignedURL:
		if err := applySignedAttachment(store, route, cfg, deliveryUID, &ra, a.Data, now); err != nil {
			return RenderedAttachment{}, err
		}
	}
	return ra, nil
}

func applyInlineBase64(ra *RenderedAttachment, data []byte, maxBytes int) {
	if maxBytes <= 0 {
		maxBytes = directory.DefaultInboundInlineMaxBytes
	}
	if len(data) > maxBytes {
		ra.Omitted = true
		return
	}
	ra.ContentBase64 = base64.StdEncoding.EncodeToString(data)
}

func applySignedAttachment(
	store AttachmentStore,
	route directory.InboundRoute,
	cfg TemplateConfig,
	deliveryUID string,
	ra *RenderedAttachment,
	data []byte,
	now int64,
) error {
	if store == nil {
		ra.Omitted = true
		return nil
	}
	key, hasKey := store.InboundAttachmentSigningKey()
	if !hasKey {
		ra.Omitted = true
		return nil
	}
	ttl := route.SignedURLTTLSec
	if ttl <= 0 {
		ttl = directory.DefaultInboundSignedURLTTL
	}
	exp := now + int64(ttl)
	baseURL := cfg.BaseURL
	if baseURL == "" && route.DomainName != "" {
		baseURL = "https://mail." + route.DomainName
	}
	signedURL, err := SignAttachmentURL(key, baseURL, ra.ID, exp)
	if err != nil {
		return err
	}
	if err = store.StoreInboundRouteAttachment(directory.InboundRouteAttachment{
		UID: ra.ID, RouteID: route.ID, DeliveryUID: deliveryUID,
		Filename: ra.Filename, ContentType: ra.ContentType,
		SizeBytes: ra.SizeBytes, SHA256Hex: ra.SHA256,
		Data: data, ExpiresAt: exp, CreatedAt: now,
	}); err != nil {
		return err
	}
	ra.DownloadURL = signedURL
	ra.ExpiresAt = exp
	return nil
}
