package federation

import (
	"time"

	"hermex/internal/directory"
)

// Sharing detail levels mirrored from directory for callers of this package.
const (
	DetailNone             = directory.FederationDetailNone
	DetailAvailabilityOnly = directory.FederationDetailAvailabilityOnly
	DetailLimitedDetails   = directory.FederationDetailLimitedDetails
)

// DetailRank orders sharing levels from most restrictive to most permissive.
func DetailRank(level string) int {
	switch level {
	case DetailAvailabilityOnly:
		return 1
	case DetailLimitedDetails:
		return 2
	default:
		return 0
	}
}

// MinDetailLevel returns the stricter of two federation sharing detail levels.
func MinDetailLevel(a, b string) string {
	if DetailRank(a) <= DetailRank(b) {
		return normalizeDetail(a)
	}
	return normalizeDetail(b)
}

func normalizeDetail(level string) string {
	switch level {
	case DetailAvailabilityOnly, DetailLimitedDetails:
		return level
	default:
		return DetailNone
	}
}

// QueryRequest describes one Free/Busy availability query across organizations.
type QueryRequest struct {
	Caller   string    `json:"caller"`
	Target   string    `json:"target"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Protocol string    `json:"protocol"`
}

// Event is a normalized busy block returned by federation queries. Private
// events never carry Subject or Location across organizational boundaries.
type Event struct {
	StartTime string `json:"start_time"`
	EndTime   string `json:"end_time"`
	BusyType  string `json:"busy_type"`
	Status    int32  `json:"status"`
	Subject   string `json:"subject,omitempty"`
	Location  string `json:"location,omitempty"`
	IsPrivate bool   `json:"is_private,omitempty"`
}

// WorkingHours carries the target mailbox's working hours summary.
type WorkingHours struct {
	Timezone    string `json:"timezone"`
	StartMinute int    `json:"start_minute"`
	EndMinute   int    `json:"end_minute"`
	WorkDays    []int  `json:"work_days"`
}

// QueryResult is the shared outcome consumed by EWS, Webmail, CalDAV, and ActiveSync.
type QueryResult struct {
	Allowed      bool          `json:"allowed"`
	Federated    bool          `json:"federated"`
	Status       string        `json:"status"`
	DetailLevel  string        `json:"detail_level"`
	Events       []Event       `json:"events"`
	WorkingHours *WorkingHours `json:"working_hours,omitempty"`
	Reason       string        `json:"reason,omitempty"`
}

// TokenClaims holds the signed claims inside a cross-org Free/Busy JWT.
type TokenClaims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Subject  string `json:"sub"`
	Target   string `json:"tgt"`
	Detail   string `json:"dtl,omitempty"`
	JTI      string `json:"jti"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// MaskEvents enforces detail level and strict private-item redaction.
func MaskEvents(events []Event, detailLevel string) []Event {
	out := make([]Event, 0, len(events))
	for i := range events {
		ev := events[i]
		if detailLevel != DetailLimitedDetails || ev.IsPrivate {
			ev.Subject = ""
			ev.Location = ""
		}
		out = append(out, ev)
	}
	return out
}
