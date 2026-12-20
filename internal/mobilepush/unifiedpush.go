package mobilepush

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

type rsaPrivateKeyAlias = rsa.PrivateKey

// ValidateUnifiedPushEndpoint verifies SSRF rules plus domain allow/block host policies.
func ValidateUnifiedPushEndpoint(rawURL string, cfg directory.MobilePushConfig) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("mobilepush: UnifiedPush endpoint is required")
	}
	if err := ssrfguard.ValidateURL(trimmed, cfg.UnifiedPushAllowInternal); err != nil {
		return err
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return errors.New("mobilepush: invalid UnifiedPush URL")
	}
	host := strings.ToLower(u.Hostname())
	blocked := directory.ParseCSVHostList(cfg.UnifiedPushBlockedHosts)
	for i := range blocked {
		if hostMatchesRule(host, blocked[i]) {
			return fmt.Errorf("mobilepush: UnifiedPush host %q is blocked", host)
		}
	}
	allowed := directory.ParseCSVHostList(cfg.UnifiedPushAllowedHosts)
	if len(allowed) == 0 {
		return nil
	}
	for i := range allowed {
		if hostMatchesRule(host, allowed[i]) {
			return nil
		}
	}
	return fmt.Errorf("mobilepush: UnifiedPush host %q is not in allowed_hosts", host)
}

func hostMatchesRule(host, rule string) bool {
	if strings.HasPrefix(rule, "*.") {
		suffix := rule[1:]
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == rule
}

// SendUnifiedPush delivers one RFC 8030 push notification with optional RFC 8291 encryption and VAPID.
func SendUnifiedPush(
	ctx context.Context,
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	deliv directory.MobilePushDelivery,
	hostname string,
	vapidSecret []byte,
	now time.Time,
) SendResult {
	endpoint := strings.TrimSpace(dev.DeviceToken)
	if err := ValidateUnifiedPushEndpoint(endpoint, cfg); err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	plain, err := buildUnifiedPushPayload(cfg, dev, deliv)
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	body, cType, cEnc, eerr := encodeUnifiedPushBody(cfg, dev, plain)
	if eerr != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: eerr.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	setUnifiedPushHeaders(req, endpoint, cType, cEnc, cfg, hostname, vapidSecret, now)
	cli := ssrfguard.Client(cfg.UnifiedPushAllowInternal)
	cli.Timeout = 10 * time.Second
	resp, err := cli.Do(req)
	if err != nil {
		return SendResult{Outcome: OutcomeRetry, ErrMsg: err.Error()}
	}
	return classifyUnifiedPushResponse(resp, now)
}

func buildUnifiedPushPayload(cfg directory.MobilePushConfig, dev directory.MobilePushDevice, deliv directory.MobilePushDelivery) ([]byte, error) {
	msg := map[string]any{
		"event":     deliv.EventType,
		"mailbox":   deliv.Mailbox,
		"unread":    deliv.UnreadCount,
		"coalesced": deliv.CoalescedCount,
	}
	if effectivePreview(cfg, dev, deliv) {
		msg["sender"] = deliv.PreviewSender
		msg["subject"] = deliv.PreviewSubject
	}
	return json.Marshal(msg)
}

func encodeUnifiedPushBody(cfg directory.MobilePushConfig, dev directory.MobilePushDevice, plain []byte) ([]byte, string, string, error) {
	hasKeys := strings.TrimSpace(dev.P256dh) != "" && strings.TrimSpace(dev.AuthSecret) != ""
	if cfg.UnifiedPushRequireEncryption && !hasKeys {
		return nil, "", "", errors.New("mobilepush: UnifiedPush encryption keys are required by policy")
	}
	if !hasKeys {
		return plain, "application/json", "", nil
	}
	enc, err := EncryptWebPush(dev.P256dh, dev.AuthSecret, plain)
	if err != nil {
		return nil, "", "", err
	}
	return enc, "application/octet-stream", "aes128gcm", nil
}

func setUnifiedPushHeaders(
	req *http.Request,
	endpoint, cType, cEnc string,
	cfg directory.MobilePushConfig,
	hostname string,
	vapidSecret []byte,
	now time.Time,
) {
	req.Header.Set("Content-Type", cType)
	req.Header.Set("TTL", "86400")
	req.Header.Set("Urgency", "high")
	req.Header.Set("Topic", "hermex-mail")
	if cEnc != "" {
		req.Header.Set("Content-Encoding", cEnc)
	}
	if !cfg.UnifiedPushVAPIDEnabled || len(vapidSecret) == 0 {
		return
	}
	key, pub, err := DeriveVAPIDKey(vapidSecret)
	if err != nil {
		return
	}
	if auth, aerr := BuildVAPIDAuthHeader(endpoint, hostname, key, pub, now); aerr == nil && auth != "" {
		req.Header.Set("Authorization", auth)
	}
}

func classifyUnifiedPushResponse(resp *http.Response, now time.Time) SendResult {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1024))
	closeErr := resp.Body.Close()
	preview := strings.TrimSpace(string(raw))
	res := SendResult{
		HTTPStatus: resp.StatusCode,
		Preview:    preview,
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), now),
	}
	if err := errors.Join(readErr, closeErr); err != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.ErrMsg = err.Error()
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.Outcome = OutcomeDelivered
		return res
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		res.Outcome = OutcomeDeadToken
		res.ErrMsg = nonEmptyErr(preview, "unifiedpush endpoint gone")
		return res
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		res.Outcome = OutcomeRetry
		res.ErrMsg = nonEmptyErr(preview, http.StatusText(resp.StatusCode))
		return res
	}
	res.Outcome = OutcomeFailed
	res.ErrMsg = nonEmptyErr(preview, http.StatusText(resp.StatusCode))
	return res
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil && secs > 0 {
		return clampRetry(time.Duration(secs) * time.Second)
	}
	if t, err := http.ParseTime(trimmed); err == nil && t.After(now) {
		return clampRetry(t.Sub(now))
	}
	return 0
}

func clampRetry(d time.Duration) time.Duration {
	if d < 5*time.Second {
		return 5 * time.Second
	}
	if d > 24*time.Hour {
		return 24 * time.Hour
	}
	return d
}

func nonEmptyErr(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return strings.TrimSpace(primary)
	}
	return fallback
}
