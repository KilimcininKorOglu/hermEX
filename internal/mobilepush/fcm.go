package mobilepush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

type fcmTokenResp struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

type fcmErrResp struct {
	Error struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Details []struct {
			ErrorCode string `json:"errorCode"`
		} `json:"details"`
	} `json:"error"`
}

// SendFCM delivers one notification using the FCM HTTP v1 API with cached OAuth2 bearer auth.
func SendFCM(
	ctx context.Context,
	cfg directory.MobilePushConfig,
	dev directory.MobilePushDevice,
	deliv directory.MobilePushDelivery,
	tokenCache *FCMTokenCache,
	now time.Time,
) SendResult {
	creds, rsaKey, err := ParseServiceAccountJSON(cfg.FCMServiceAccount)
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	project := strings.TrimSpace(cfg.FCMProjectID)
	if project == "" {
		project = strings.TrimSpace(creds.ProjectID)
	}
	if project == "" {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: "mobilepush: FCM project_id is required"}
	}
	if strings.TrimSpace(cfg.FCMTokenURLOverride) != "" {
		creds.TokenURI = strings.TrimSpace(cfg.FCMTokenURLOverride)
	}
	allowInternal := cfg.FCMEndpointOverride != "" || cfg.FCMTokenURLOverride != ""
	endpoint := resolveFCMEndpoint(cfg, project)
	if verr := ssrfguard.ValidateURL(endpoint, allowInternal); verr != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: verr.Error()}
	}
	accessTok, terr := fetchFCMToken(ctx, creds, rsaKey, tokenCache, allowInternal, now)
	if terr != nil {
		return SendResult{Outcome: OutcomeRetry, ErrMsg: terr.Error()}
	}
	body, berr := buildFCMPayload(cfg, dev, deliv)
	if berr != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: berr.Error()}
	}
	return postFCMMessage(ctx, endpoint, accessTok, body, allowInternal, now)
}

func resolveFCMEndpoint(cfg directory.MobilePushConfig, project string) string {
	base := "https://fcm.googleapis.com"
	if strings.TrimSpace(cfg.FCMEndpointOverride) != "" {
		base = strings.TrimRight(strings.TrimSpace(cfg.FCMEndpointOverride), "/")
	}
	return base + "/v1/projects/" + url.PathEscape(project) + "/messages:send"
}

func fetchFCMToken(
	ctx context.Context,
	creds ServiceAccountCreds,
	rsaKey any,
	cache *FCMTokenCache,
	allowInternal bool,
	now time.Time,
) (string, error) {
	if cache == nil {
		cache = NewFCMTokenCache()
	}
	cacheKey := hashString(creds.ClientEmail + "|" + creds.TokenURI)
	cache.mu.Lock()
	if item, ok := cache.items[cacheKey]; ok && now.Before(item.expiresAt) {
		cache.mu.Unlock()
		return item.value, nil
	}
	cache.mu.Unlock()
	if err := ssrfguard.ValidateURL(creds.TokenURI, allowInternal); err != nil {
		return "", err
	}
	typedKey, ok := rsaKey.(*rsaPrivateKeyAlias)
	if !ok {
		return "", errors.New("mobilepush: unexpected FCM key type")
	}
	assertion, err := SignFCMJWTAssertion(creds, typedKey, now)
	if err != nil {
		return "", err
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, creds.TokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cli := ssrfguard.Client(allowInternal)
	cli.Timeout = 10 * time.Second
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	return parseFCMTokenResponse(resp, cache, cacheKey, now)
}

func parseFCMTokenResponse(resp *http.Response, cache *FCMTokenCache, cacheKey string, now time.Time) (string, error) {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return "", errors.Join(readErr, closeErr)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", errors.Join(errors.New("mobilepush: FCM token exchange HTTP "+strconv.Itoa(resp.StatusCode)), closeErr)
	}
	var out fcmTokenResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", errors.Join(err, closeErr)
	}
	if out.AccessToken == "" {
		return "", errors.Join(errors.New("mobilepush: empty FCM access_token"), closeErr)
	}
	ttl := max(out.ExpiresIn-60, 60)
	cache.mu.Lock()
	cache.items[cacheKey] = cachedToken{value: out.AccessToken, expiresAt: now.Add(time.Duration(ttl) * time.Second)}
	cache.mu.Unlock()
	return out.AccessToken, closeErr
}

func buildFCMPayload(cfg directory.MobilePushConfig, dev directory.MobilePushDevice, deliv directory.MobilePushDelivery) ([]byte, error) {
	msg := map[string]any{
		"token": strings.TrimSpace(dev.DeviceToken),
		"data": map[string]string{
			"event":     deliv.EventType,
			"mailbox":   deliv.Mailbox,
			"unread":    strconv.Itoa(deliv.UnreadCount),
			"coalesced": strconv.Itoa(deliv.CoalescedCount),
		},
		"android": map[string]any{
			"priority":     "HIGH",
			"collapse_key": collapseID(dev.ID, deliv.Mailbox),
		},
	}
	if effectivePreview(cfg, dev, deliv) {
		msg["notification"] = map[string]string{
			"title": nonEmptyErr(deliv.PreviewSender, "New email"),
			"body":  nonEmptyErr(deliv.PreviewSubject, "New message received"),
		}
	}
	return json.Marshal(map[string]any{"message": msg})
}

func postFCMMessage(ctx context.Context, endpoint, accessTok string, body []byte, allowInternal bool, now time.Time) SendResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return SendResult{Outcome: OutcomeFailed, ErrMsg: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessTok)
	cli := ssrfguard.Client(allowInternal)
	cli.Timeout = 10 * time.Second
	resp, err := cli.Do(req)
	if err != nil {
		return SendResult{Outcome: OutcomeRetry, ErrMsg: err.Error()}
	}
	return classifyFCMResponse(resp, now)
}

func classifyFCMResponse(resp *http.Response, now time.Time) SendResult {
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2048))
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
	var fe fcmErrResp
	if jerr := json.Unmarshal(raw, &fe); jerr != nil {
		fe.Error.Status = ""
	}
	if isFCMDeadToken(resp.StatusCode, fe) {
		res.Outcome = OutcomeDeadToken
		res.ErrMsg = nonEmptyErr(fe.Error.Message, "fcm token unregistered")
		return res
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		res.Outcome = OutcomeRetry
		res.ErrMsg = nonEmptyErr(fe.Error.Message, http.StatusText(resp.StatusCode))
		return res
	}
	res.Outcome = OutcomeFailed
	res.ErrMsg = nonEmptyErr(fe.Error.Message, http.StatusText(resp.StatusCode))
	return res
}

func isFCMDeadToken(status int, fe fcmErrResp) bool {
	if status == http.StatusNotFound {
		return true
	}
	for i := range fe.Error.Details {
		if fe.Error.Details[i].ErrorCode == "UNREGISTERED" {
			return true
		}
	}
	return fe.Error.Status == "UNREGISTERED" || (status == http.StatusBadRequest && strings.Contains(strings.ToLower(fe.Error.Message), "registration token"))
}
