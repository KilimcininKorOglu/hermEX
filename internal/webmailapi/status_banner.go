package webmailapi

import (
	"net/http"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type statusSnapshotReader interface {
	BuildPublicStatusSnapshot(nowMs int64) (directory.StatusPublicSnapshot, error)
}

type statusBannerItem struct {
	ID             int64    `json:"id"`
	Kind           string   `json:"kind"`
	Title          string   `json:"title"`
	Status         string   `json:"status"`
	Impact         string   `json:"impact"`
	Components     []string `json:"components"`
	ScheduledStart int64    `json:"scheduled_start,omitempty"`
	ScheduledEnd   int64    `json:"scheduled_end,omitempty"`
	LatestMessage  string   `json:"latest_message,omitempty"`
}

type statusBannerResponse struct {
	Enabled       bool               `json:"enabled"`
	OverallStatus string             `json:"overall_status"`
	Incidents     []statusBannerItem `json:"incidents"`
	Maintenances  []statusBannerItem `json:"maintenances"`
}

// handleStatusBanner serves active incidents and scheduled maintenance windows
// for the Webmail announcement banner without leaking internal probe details.
func (s *Server) handleStatusBanner(w http.ResponseWriter, _ *http.Request) {
	out := statusBannerResponse{
		Enabled:       false,
		OverallStatus: directory.StatusCompOperational,
		Incidents:     []statusBannerItem{},
		Maintenances:  []statusBannerItem{},
	}
	reader, ok := s.auth.(statusSnapshotReader)
	if !ok {
		writeJSON(w, http.StatusOK, out)
		return
	}
	snap, err := reader.BuildPublicStatusSnapshot(time.Now().UnixMilli())
	if err != nil {
		logError("status-banner", err, logging.Fields{"path": "/api/v1/status/banner"})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load status banner"})
		return
	}
	out.Enabled = snap.Enabled
	if !snap.Enabled {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out.OverallStatus = snap.OverallStatus
	out.Incidents = toStatusBannerItems(snap.ActiveIncidents)
	out.Maintenances = toStatusBannerItems(snap.Maintenances)
	writeJSON(w, http.StatusOK, out)
}

func toStatusBannerItems(items []directory.StatusIncident) []statusBannerItem {
	out := make([]statusBannerItem, 0, len(items))
	for i := range items {
		inc := items[i]
		latest := ""
		if len(inc.Updates) > 0 {
			latest = inc.Updates[0].Message
		}
		out = append(out, statusBannerItem{
			ID:             inc.ID,
			Kind:           inc.Kind,
			Title:          inc.Title,
			Status:         inc.Status,
			Impact:         inc.Impact,
			Components:     inc.Components,
			ScheduledStart: inc.ScheduledStart,
			ScheduledEnd:   inc.ScheduledEnd,
			LatestMessage:  latest,
		})
	}
	return out
}
