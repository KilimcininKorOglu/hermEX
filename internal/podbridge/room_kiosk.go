package podbridge

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/roomkiosk"
)

// RoomKioskReq wraps a remote room-kiosk calendar operation targeting the room's owning pod.
type RoomKioskReq struct {
	Action          string                         `json:"action"`
	RoomEmail       string                         `json:"room_email"`
	RoomName        string                         `json:"room_name,omitempty"`
	Capacity        int                            `json:"capacity,omitempty"`
	Config          directory.RoomKioskConfig      `json:"config,omitempty"`
	Policy          directory.RoomKioskSettings    `json:"policy,omitempty"`
	Checkins        []directory.RoomMeetingCheckin `json:"checkins,omitempty"`
	FallbackTZ      string                         `json:"fallback_tz,omitempty"`
	BookNow         roomkiosk.BookNowRequest       `json:"book_now,omitempty"`
	MaxMinutes      int                            `json:"max_minutes,omitempty"`
	ICalUID         string                         `json:"ical_uid,omitempty"`
	OccurrenceStart time.Time                      `json:"occurrence_start,omitempty"`
	OrganizerEmail  string                         `json:"organizer_email,omitempty"`
	Subject         string                         `json:"subject,omitempty"`
	NotifyOrganizer bool                           `json:"notify_organizer,omitempty"`
}

// RoomKioskResp carries the typed response of a remote room-kiosk operation.
type RoomKioskResp struct {
	State   *roomkiosk.DisplayState  `json:"state,omitempty"`
	BookNow *roomkiosk.BookNowResult `json:"book_now,omitempty"`
	Release *roomkiosk.ReleaseResult `json:"release,omitempty"`
}

// RoomKiosk executes a room-kiosk calendar operation on remote nodeID.
func (c *Client) RoomKiosk(ctx context.Context, nodeID int, req RoomKioskReq) (RoomKioskResp, error) {
	var resp RoomKioskResp
	if err := c.postNodeJSON(ctx, nodeID, PathRoomKiosk, req, &resp); err != nil {
		return RoomKioskResp{}, err
	}
	return resp, nil
}

func (h *Handler) handleRoomKiosk(w http.ResponseWriter, r *http.Request) {
	var req RoomKioskReq
	if !decodeJSONReq(w, r, &req) {
		return
	}
	st, ok := h.openExistingUserStore(w, strings.ToLower(strings.TrimSpace(req.RoomEmail)))
	if !ok {
		return
	}
	defer h.closeLogged(st, "podbridge.room_kiosk.close", req.RoomEmail)

	resp, status, err := dispatchRoomKiosk(st, req)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResp(w, resp)
}

func dispatchRoomKiosk(st *objectstore.Store, req RoomKioskReq) (RoomKioskResp, int, error) {
	now := time.Now().UTC()
	switch req.Action {
	case "state":
		return podKioskState(st, req, now)
	case "book_now":
		return podKioskBookNow(st, req, now)
	case "end_early":
		return podKioskEndEarly(st, req, now)
	case "release":
		return podKioskRelease(st, req, now)
	default:
		return RoomKioskResp{}, http.StatusBadRequest, errors.New("unknown room kiosk action")
	}
}

func podKioskState(st *objectstore.Store, req RoomKioskReq, now time.Time) (RoomKioskResp, int, error) {
	ds, err := roomkiosk.BuildDisplayState(st, req.Config, req.Policy, req.RoomName, req.Capacity, req.Checkins, now, req.FallbackTZ)
	if err != nil {
		return RoomKioskResp{}, http.StatusInternalServerError, err
	}
	return RoomKioskResp{State: &ds}, http.StatusOK, nil
}

func podKioskBookNow(st *objectstore.Store, req RoomKioskReq, now time.Time) (RoomKioskResp, int, error) {
	res, err := roomkiosk.BookNow(st, req.RoomEmail, req.BookNow, req.MaxMinutes, now)
	if errors.Is(err, roomkiosk.ErrSlotConflict) {
		return RoomKioskResp{}, http.StatusConflict, err
	}
	if err != nil {
		return RoomKioskResp{}, http.StatusBadRequest, err
	}
	return RoomKioskResp{BookNow: &res}, http.StatusOK, nil
}

func podKioskEndEarly(st *objectstore.Store, req RoomKioskReq, now time.Time) (RoomKioskResp, int, error) {
	res, err := roomkiosk.EndEarly(st, req.ICalUID, req.OccurrenceStart, now)
	if errors.Is(err, roomkiosk.ErrMeetingNotFound) {
		return RoomKioskResp{}, http.StatusNotFound, err
	}
	if err != nil {
		return RoomKioskResp{}, http.StatusInternalServerError, err
	}
	return RoomKioskResp{Release: &res}, http.StatusOK, nil
}

func podKioskRelease(st *objectstore.Store, req RoomKioskReq, now time.Time) (RoomKioskResp, int, error) {
	res, err := roomkiosk.ReleaseOccurrence(st, nil, req.RoomEmail, req.ICalUID, req.OccurrenceStart, req.OrganizerEmail, req.Subject, req.NotifyOrganizer, now)
	if err != nil {
		return RoomKioskResp{}, http.StatusInternalServerError, err
	}
	return RoomKioskResp{Release: &res}, http.StatusOK, nil
}
