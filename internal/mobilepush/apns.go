package mobilepush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	apnsProdBaseURL    = "https://api.push.apple.com"
	apnsSandboxBaseURL = "https://api.sandbox.push.apple.com"
)

// SendOutcome classifies a provider HTTP response for retry and dead-token policy.
type SendOutcome string

const (
	OutcomeDelivered SendOutcome = "delivered"
	OutcomeRetry     SendOutcome = "retry"
	OutcomeFailed    SendOutcome = "failed"
	OutcomeDeadToken SendOutcome = "dead_token"
)

// SendResult describes the outcome of one provider push attempt.
type SendResult struct {
	Outcome    SendOutcome
	HTTPStatus int
	Preview    string
	ErrMsg     string
	RetryAfter time.Duration
}

type apnsErrorBody struct {
	Reason string `json:"reason"`
}

// SendAPNs delivers one notification via APNs HTTP/2 using JWT (.p8) or mTLS cert auth.
func SendAPNs(
	ctx context.Context,
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	deliv directory.MobilePushDelivery,
	tokenCache *APNsTokenCache,
	now time.Time,
) SendResult {
	baseURL := resolveAPNsBaseURL(cfg)
	endpoint := baseURL + "/3/device/" + strings.TrimSpace(dev.DeviceToken)
	allowInternal := cfg.APNSEndpointOverride != ""
	if err := ssrfguard.ValidateURL(endpoint, allowInternal); err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	payload, pushType, priority, err := buildAPNsPayload(cfg, dev, deliv)
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	cli, authErr := prepareAPNsRequest(req, cfg, dev, deliv.Mailbox, tokenCache, pushType, priority, now)
	if authErr != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: authErr.Error()}
	}
	resp, err := cli.Do(req)
	if err != nil {
		return SendResult{Outcome: OutcomeRetry, ErrMsg: err.Error()}
	}
	return classifyAPNsResponse(resp, now)
}

func resolveAPNsBaseURL(cfg directory.MobilePushConfig) string {
	if strings.TrimSpace(cfg.APNSEndpointOverride) != "" {
		return strings.TrimRight(strings.TrimSpace(cfg.APNSEndpointOverride), "/")
	}
	if cfg.APNSEnvironment == directory.MobilePushAPNSPodSandbox {
		return apnsSandboxBaseURL
	}
	return apnsProdBaseURL
}

func prepareAPNsRequest(
	req *http.Request,
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	mailbox string,
	tokenCache *APNsTokenCache,
	pushType, priority string,
	now time.Time,
) (*http.Client, error) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-push-type", pushType)
	req.Header.Set("apns-priority", priority)
	req.Header.Set("apns-collapse-id", collapseID(dev.ID, nonEmptyErr(mailbox, reqMailbox(dev))))
	topic := resolveAPNSTopic(cfg, dev)
	if topic != "" {
		req.Header.Set("apns-topic", topic)
	}
	allowInternal := cfg.APNSEndpointOverride != ""
	cli := ssrfguard.Client(allowInternal)
	cli.Timeout = 10 * time.Second
	if cfg.APNSAuthMode == directory.MobilePushAPNSAuthCert {
		tlsCfg, err := LoadAPNSTLSConfig(cfg.APNSCertPEM, cfg.APNSCertKeyPEM)
		if err != nil {
			return nil, err
		}
		if tr, ok := cli.Transport.(*http.Transport); ok {
			trClone := tr.Clone()
			trClone.TLSClientConfig = tlsCfg
			trClone.ForceAttemptHTTP2 = true
			cli.Transport = trClone
		}
		if topic == "" {
			if derived, derr := ExtractAPNSTopicFromCertPEM(cfg.APNSCertPEM); derr == nil && derived != "" {
				req.Header.Set("apns-topic", derived)
			}
		}
		return cli, nil
	}
	if tokenCache == nil {
		tokenCache = NewAPNsTokenCache()
	}
	tok, err := tokenCache.Token(cfg.APNSTeamID, cfg.APNSKeyID, cfg.APNSPrivateKeyPEM, now)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "bearer "+tok)
	return cli, nil
}

func resolveAPNSTopic(cfg directory.MobilePushConfig, dev directory.MobilePushDevice) string {
	if strings.TrimSpace(dev.Topic) != "" {
		return strings.TrimSpace(dev.Topic)
	}
	return strings.TrimSpace(cfg.APNSTopic)
}

func reqMailbox(dev directory.MobilePushDevice) string {
	if len(dev.Mailboxes) > 0 && strings.TrimSpace(dev.Mailboxes[0]) != "" {
		return dev.Mailboxes[0]
	}
	return "INBOX"
}

func collapseID(deviceID int64, mailbox string) string {
	id := "hermex-" + strconv.FormatInt(deviceID, 10) + "-" + strings.ToLower(strings.TrimSpace(mailbox))
	if len(id) > 64 {
		return id[:64]
	}
	return id
}

func buildAPNsPayload(
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	deliv directory.MobilePushDelivery,
) ([]byte, string, string, error) {
	if dev.Protocol == directory.MobilePushProtocolIMAPXApple {
		accID := strings.TrimSpace(dev.AccountID)
		if accID == "" {
			accID = dev.Username
		}
		b, err := json.Marshal(map[string]any{"aps": map[string]any{"account-id": accID}})
		return b, "background", "5", err
	}
	if effectivePreview(cfg, dev, deliv) {
		body := deliv.PreviewSubject
		if body == "" {
			body = "New message received"
		}
		title := deliv.PreviewSender
		if title == "" {
			title = "New email"
		}
		b, err := json.Marshal(map[string]any{
			"aps": map[string]any{
				"alert": map[string]string{"title": title, "body": body},
				"badge": deliv.UnreadCount,
				"sound": "default",
			},
			"hermex": map[string]any{
				"event":     deliv.EventType,
				"mailbox":   deliv.Mailbox,
				"unread":    deliv.UnreadCount,
				"coalesced": deliv.CoalescedCount,
			},
		})
		return b, "alert", "10", err
	}
	b, err := json.Marshal(map[string]any{
		"aps": map[string]any{
			"content-available": 1,
			"badge":             deliv.UnreadCount,
		},
		"hermex": map[string]any{
			"event":     deliv.EventType,
			"mailbox":   deliv.Mailbox,
			"unread":    deliv.UnreadCount,
			"coalesced": deliv.CoalescedCount,
		},
	})
	return b, "background", "5", err
}

func effectivePreview(cfg directory.MobilePushConfig, dev directory.MobilePushDevice, deliv directory.MobilePushDelivery) bool {
	if dev.Protocol == directory.MobilePushProtocolIMAPXApple || deliv.EventType == directory.MobilePushEventTest {
		return false
	}
	if dev.PayloadModeOverride == directory.MobilePushPayloadWakeup {
		return false
	}
	return cfg.PayloadMode == directory.MobilePushPayloadPreview && (deliv.PreviewSender != "" || deliv.PreviewSubject != "")
}

func classifyAPNsResponse(resp *http.Response, now time.Time) SendResult {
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
	var apnsErr apnsErrorBody
	if jerr := json.Unmarshal(raw, &apnsErr); jerr != nil {
		apnsErr.Reason = ""
	}
	if isAPNsDeadToken(resp.StatusCode, apnsErr.Reason) {
		res.Outcome = OutcomeDeadToken
		res.ErrMsg = nonEmptyErr(apnsErr.Reason, "apns token unregistered")
		return res
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		res.Outcome = OutcomeRetry
		res.ErrMsg = nonEmptyErr(apnsErr.Reason, http.StatusText(resp.StatusCode))
		return res
	}
	res.Outcome = OutcomeFailed
	res.ErrMsg = nonEmptyErr(apnsErr.Reason, http.StatusText(resp.StatusCode))
	return res
}

func isAPNsDeadToken(status int, reason string) bool {
	if status == http.StatusGone {
		return true
	}
	switch reason {
	case "BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic":
		return true
	}
	return false
}
