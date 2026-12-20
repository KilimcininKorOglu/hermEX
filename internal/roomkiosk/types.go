// Package roomkiosk implements meeting room door-tablet scheduling, check-in,
// no-show auto-release, ad-hoc booking, and catering/equipment notifications.
package roomkiosk

import "time"

// Display status values rendered by the door tablet UI.
const (
	StatusFree        = "free"
	StatusCheckinOpen = "checkin_open"
	StatusBusy        = "busy"
)

// DisplayMeeting represents one calendar occurrence projected for the room tablet.
type DisplayMeeting struct {
	EventID        int64     `json:"eventId,omitempty"`
	ICalUID        string    `json:"icalUid"`
	Start          time.Time `json:"start"`
	End            time.Time `json:"end"`
	Subject        string    `json:"subject"`
	OrganizerName  string    `json:"organizerName,omitempty"`
	OrganizerEmail string    `json:"organizerEmail,omitempty"`
	IsPrivate      bool      `json:"isPrivate,omitempty"`
	IsRecurring    bool      `json:"isRecurring,omitempty"`
	CheckedIn      bool      `json:"checkedIn,omitempty"`
	Status         string    `json:"status,omitempty"`
}

// DisplayState holds the complete real-time state rendered at /rooms/<slug>/display.
type DisplayState struct {
	RoomEmail        string           `json:"roomEmail"`
	RoomName         string           `json:"roomName"`
	Slug             string           `json:"slug"`
	Capacity         int              `json:"capacity"`
	LocationLabel    string           `json:"locationLabel,omitempty"`
	Floor            string           `json:"floor,omitempty"`
	Building         string           `json:"building,omitempty"`
	Amenities        []string         `json:"amenities"`
	LinkedEquipment  []string         `json:"linkedEquipment"`
	Timezone         string           `json:"timezone"`
	ServerTime       time.Time        `json:"serverTime"`
	Status           string           `json:"status"`
	PINRequired      bool             `json:"pinRequired"`
	CheckinRequired  bool             `json:"checkinRequired"`
	CheckinOpenMin   int              `json:"checkinOpenMinutes"`
	AutoReleaseMin   int              `json:"autoReleaseMinutes"`
	AllowServices    bool             `json:"allowServiceRequests"`
	CanCheckIn       bool             `json:"canCheckIn"`
	CanEndEarly      bool             `json:"canEndEarly"`
	ReleaseDeadline  *time.Time       `json:"releaseDeadline,omitempty"`
	BookNowDurations []int            `json:"bookNowDurations"`
	Current          *DisplayMeeting  `json:"current,omitempty"`
	Next             *DisplayMeeting  `json:"next,omitempty"`
	Upcoming         []DisplayMeeting `json:"upcoming"`
}

// BookNowRequest describes an instant ad-hoc booking from the room tablet.
type BookNowRequest struct {
	DurationMinutes int    `json:"durationMinutes"`
	Subject         string `json:"subject,omitempty"`
	OrganizerName   string `json:"organizerName,omitempty"`
	OrganizerEmail  string `json:"organizerEmail,omitempty"`
}

// BookNowResult summarizes a newly created ad-hoc room booking.
type BookNowResult struct {
	EventID        int64     `json:"eventId"`
	ICalUID        string    `json:"icalUid"`
	Start          time.Time `json:"start"`
	End            time.Time `json:"end"`
	Subject        string    `json:"subject"`
	OrganizerName  string    `json:"organizerName,omitempty"`
	OrganizerEmail string    `json:"organizerEmail,omitempty"`
}

// EndEarlyRequest targets the active meeting occurrence to shorten or free.
type EndEarlyRequest struct {
	ICalUID         string    `json:"icalUid"`
	OccurrenceStart time.Time `json:"occurrenceStart"`
}

// ReleaseResult reports the outcome of releasing an unchecked-in occurrence.
type ReleaseResult struct {
	Released bool   `json:"released"`
	Series   bool   `json:"series"`
	Notified bool   `json:"notified"`
	Reason   string `json:"reason,omitempty"`
}

// ReleaseCandidate represents an unmasked meeting eligible for no-show auto-release.
type ReleaseCandidate struct {
	ICalUID        string
	Start          time.Time
	End            time.Time
	Subject        string
	OrganizerEmail string
}
