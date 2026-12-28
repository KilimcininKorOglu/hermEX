package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Policy bounds for Webmail RSS/Atom feed fetching and storage.
const (
	DefaultRSSHTTPTimeoutSec    = 10
	MinRSSHTTPTimeoutSec        = 2
	MaxRSSHTTPTimeoutSec        = 30
	DefaultRSSMinRefreshSec     = 300
	MinRSSMinRefreshSec         = 60
	MaxRSSMinRefreshSec         = 86400
	DefaultRSSDefaultRefreshSec = 3600
	MaxRSSDefaultRefreshSec     = 7 * 86400
	DefaultRSSMaxFeedBytes      = 5 * 1024 * 1024
	MinRSSMaxFeedBytes          = 64 * 1024
	MaxRSSMaxFeedBytes          = 20 * 1024 * 1024
	DefaultRSSMaxFeedsPerUser   = 20
	MinRSSMaxFeedsPerUser       = 1
	MaxRSSMaxFeedsPerUser       = 100
	DefaultRSSMaxItemsPerFeed   = 50
	MinRSSMaxItemsPerFeed       = 5
	MaxRSSMaxItemsPerFeed       = 500
)

// RSSSettings stores operator policy for Webmail RSS/Atom feed subscriptions.
type RSSSettings struct {
	Enabled           bool  `json:"enabled"`
	AllowInternalHTTP bool  `json:"allow_internal_http"`
	HTTPTimeoutSec    int   `json:"http_timeout_sec"`
	MinRefreshSec     int   `json:"min_refresh_sec"`
	DefaultRefreshSec int   `json:"default_refresh_sec"`
	MaxFeedBytes      int   `json:"max_feed_bytes"`
	MaxFeedsPerUser   int   `json:"max_feeds_per_user"`
	MaxItemsPerFeed   int   `json:"max_items_per_feed"`
	UpdatedAt         int64 `json:"updated_at"`
}

// DefaultRSSSettings returns safe defaults with SSRF protection enabled.
func DefaultRSSSettings() RSSSettings {
	return RSSSettings{
		Enabled:           true,
		AllowInternalHTTP: false,
		HTTPTimeoutSec:    DefaultRSSHTTPTimeoutSec,
		MinRefreshSec:     DefaultRSSMinRefreshSec,
		DefaultRefreshSec: DefaultRSSDefaultRefreshSec,
		MaxFeedBytes:      DefaultRSSMaxFeedBytes,
		MaxFeedsPerUser:   DefaultRSSMaxFeedsPerUser,
		MaxItemsPerFeed:   DefaultRSSMaxItemsPerFeed,
	}
}

// ValidateRSSSettings checks numeric bounds and refresh interval ordering.
func ValidateRSSSettings(s RSSSettings) error {
	if s.HTTPTimeoutSec < MinRSSHTTPTimeoutSec || s.HTTPTimeoutSec > MaxRSSHTTPTimeoutSec {
		return fmt.Errorf("directory: http_timeout_sec must be between %d and %d", MinRSSHTTPTimeoutSec, MaxRSSHTTPTimeoutSec)
	}
	if s.MinRefreshSec < MinRSSMinRefreshSec || s.MinRefreshSec > MaxRSSMinRefreshSec {
		return fmt.Errorf("directory: min_refresh_sec must be between %d and %d", MinRSSMinRefreshSec, MaxRSSMinRefreshSec)
	}
	if s.DefaultRefreshSec < s.MinRefreshSec || s.DefaultRefreshSec > MaxRSSDefaultRefreshSec {
		return fmt.Errorf("directory: default_refresh_sec must be between %d and %d", s.MinRefreshSec, MaxRSSDefaultRefreshSec)
	}
	return validateRSSCapacities(s)
}

func validateRSSCapacities(s RSSSettings) error {
	if s.MaxFeedBytes < MinRSSMaxFeedBytes || s.MaxFeedBytes > MaxRSSMaxFeedBytes {
		return fmt.Errorf("directory: max_feed_bytes must be between %d and %d", MinRSSMaxFeedBytes, MaxRSSMaxFeedBytes)
	}
	if s.MaxFeedsPerUser < MinRSSMaxFeedsPerUser || s.MaxFeedsPerUser > MaxRSSMaxFeedsPerUser {
		return fmt.Errorf("directory: max_feeds_per_user must be between %d and %d", MinRSSMaxFeedsPerUser, MaxRSSMaxFeedsPerUser)
	}
	if s.MaxItemsPerFeed < MinRSSMaxItemsPerFeed || s.MaxItemsPerFeed > MaxRSSMaxItemsPerFeed {
		return fmt.Errorf("directory: max_items_per_feed must be between %d and %d", MinRSSMaxItemsPerFeed, MaxRSSMaxItemsPerFeed)
	}
	return nil
}

// GetRSSSettings reads the global RSS policy row, returning defaults and
// found=false when no row has been stored yet.
func (d *SQLDirectory) GetRSSSettings() (RSSSettings, bool, error) {
	var s RSSSettings
	err := d.db.QueryRow(
		`SELECT enabled, allow_internal_http, http_timeout_sec, min_refresh_sec,
		        default_refresh_sec, max_feed_bytes, max_feeds_per_user, max_items_per_feed, updated_at
		   FROM rss_settings WHERE id = 1`,
	).Scan(
		&s.Enabled, &s.AllowInternalHTTP, &s.HTTPTimeoutSec, &s.MinRefreshSec,
		&s.DefaultRefreshSec, &s.MaxFeedBytes, &s.MaxFeedsPerUser, &s.MaxItemsPerFeed, &s.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultRSSSettings(), false, nil
	}
	if err != nil {
		return DefaultRSSSettings(), false, err
	}
	return s, true, nil
}

// SetRSSSettings validates and upserts the global RSS policy row.
func (d *SQLDirectory) SetRSSSettings(s RSSSettings) error {
	if err := ValidateRSSSettings(s); err != nil {
		return err
	}
	_, err := d.db.Exec(
		`INSERT INTO rss_settings (
		   id, enabled, allow_internal_http, http_timeout_sec, min_refresh_sec,
		   default_refresh_sec, max_feed_bytes, max_feeds_per_user, max_items_per_feed, updated_at
		 ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE
		   enabled = VALUES(enabled),
		   allow_internal_http = VALUES(allow_internal_http),
		   http_timeout_sec = VALUES(http_timeout_sec),
		   min_refresh_sec = VALUES(min_refresh_sec),
		   default_refresh_sec = VALUES(default_refresh_sec),
		   max_feed_bytes = VALUES(max_feed_bytes),
		   max_feeds_per_user = VALUES(max_feeds_per_user),
		   max_items_per_feed = VALUES(max_items_per_feed),
		   updated_at = VALUES(updated_at)`,
		s.Enabled, s.AllowInternalHTTP, s.HTTPTimeoutSec, s.MinRefreshSec,
		s.DefaultRefreshSec, s.MaxFeedBytes, s.MaxFeedsPerUser, s.MaxItemsPerFeed, time.Now().Unix(),
	)
	return err
}
