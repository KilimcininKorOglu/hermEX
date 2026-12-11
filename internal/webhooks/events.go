package webhooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/observability"
	"hermex/internal/ssrfguard"
)

// EventEnvelope describes the JSON wire payload sent to subscribers.
type EventEnvelope struct {
	ID         string         `json:"id"`
	Event      string         `json:"event"`
	OccurredAt int64          `json:"occurred_at"`
	DomainID   int64          `json:"domain_id"`
	Domain     string         `json:"domain"`
	Actor      string         `json:"actor"`
	Data       map[string]any `json:"data"`
}

// ParseCustomHeaders parses custom webhook HTTP headers while blocking reserved signature/host headers.
func ParseCustomHeaders(raw string) (map[string]string, error) {
	hdrs, err := observability.ParseOTLPHeaders(raw)
	if err != nil {
		return nil, err
	}
	for key := range hdrs {
		if isReservedWebhookHeader(key) {
			return nil, fmt.Errorf("webhooks: forbidden custom header %q", key)
		}
	}
	return hdrs, nil
}

func isReservedWebhookHeader(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "webhook-id", "webhook-timestamp", "webhook-signature",
		"x-hermex-event", "x-hermex-delivery", "x-hermex-timestamp", "x-hermex-signature-256":
		return true
	}
	return false
}

// ValidateSubscriptionConfig checks URL/SSRF rules, custom headers, scope, and event patterns.
func ValidateSubscriptionConfig(sub directory.WebhookSubscription) error {
	if strings.TrimSpace(sub.Name) == "" {
		return errors.New("webhooks: subscription name is required")
	}
	if err := ssrfguard.ValidateURL(sub.URL, sub.AllowInternal); err != nil {
		return err
	}
	if _, err := ParseCustomHeaders(sub.CustomHeaders); err != nil {
		return err
	}
	if len(sub.Events) == 0 {
		return errors.New("webhooks: at least one event pattern is required")
	}
	for idx := range sub.Events {
		if !directory.ValidWebhookEventPattern(sub.Events[idx]) {
			return fmt.Errorf("webhooks: unsupported event pattern %q", sub.Events[idx])
		}
	}
	return nil
}

// MarshalTestEnvelope builds a deterministic synthetic webhook.test JSON payload.
func MarshalTestEnvelope(uid string, sub directory.WebhookSubscription, now int64) ([]byte, error) {
	env := EventEnvelope{
		ID:         uid,
		Event:      directory.WebhookEventTest,
		OccurredAt: now,
		DomainID:   sub.DomainID,
		Domain:     sub.DomainName,
		Actor:      "system",
		Data: map[string]any{
			"subscription_id":   sub.ID,
			"subscription_name": sub.Name,
			"scope_type":        sub.ScopeType,
			"test":              true,
		},
	}
	return json.Marshal(env)
}
