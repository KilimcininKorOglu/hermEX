// Package mailcard extracts schema.org JSON-LD and Microdata summary cards
// from HTML email bodies with strict depth, size, and URL safety guards.
package mailcard

import (
	"strings"

	"golang.org/x/net/html"
)

const (
	// CardTypeFlight represents a schema.org FlightReservation summary.
	CardTypeFlight = "flight"
	// CardTypeLodging represents a schema.org LodgingReservation summary.
	CardTypeLodging = "lodging"
	// CardTypeParcel represents a schema.org ParcelDelivery summary.
	CardTypeParcel = "parcel"
	// CardTypeEvent represents a schema.org EventReservation summary.
	CardTypeEvent = "event"
	// CardTypeInvoice represents a schema.org Invoice or Order summary.
	CardTypeInvoice = "invoice"
)

const (
	maxParseDepth   = 16
	maxJSONLDBlocks = 16
	maxFieldLen     = 240
	maxURLLen       = 2048
	maxActions      = 4
	maxFields       = 10
	defaultMaxCards = 4
	defaultMaxBytes = 512 << 10
)

// Options controls which markup sources and bounds apply during extraction.
type Options struct {
	AllowJSONLD          bool
	AllowMicrodata       bool
	AllowExternalActions bool
	MaxCards             int
	MaxHTMLBytes         int
}

// CardField is one sanitized key-value entry shown on a summary card.
type CardField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CardAction is one validated https:// link button extracted from markup.
type CardAction struct {
	Kind   string `json:"kind"`
	Label  string `json:"label,omitempty"`
	URL    string `json:"url"`
	Domain string `json:"domain"`
}

// CardCalendar carries normalized fields for one-click calendar event import.
type CardCalendar struct {
	Summary     string `json:"summary"`
	Start       string `json:"start"`
	End         string `json:"end,omitempty"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description,omitempty"`
	AllDay      bool   `json:"allDay,omitempty"`
}

// Card is one normalized, sanitized structured email summary card.
type Card struct {
	Type     string        `json:"type"`
	Source   string        `json:"source"`
	Title    string        `json:"title"`
	Subtitle string        `json:"subtitle,omitempty"`
	Status   string        `json:"status,omitempty"`
	Code     string        `json:"code,omitempty"`
	CodeKey  string        `json:"codeKey,omitempty"`
	Fields   []CardField   `json:"fields,omitempty"`
	Actions  []CardAction  `json:"actions,omitempty"`
	Calendar *CardCalendar `json:"calendar,omitempty"`
}

// Extract parses schema.org JSON-LD and Microdata blocks from htmlBody and
// returns normalized cards bounded by opts.
func Extract(htmlBody string, opts Options) []Card {
	if !opts.AllowJSONLD && !opts.AllowMicrodata {
		return nil
	}
	maxCards := opts.MaxCards
	if maxCards <= 0 {
		maxCards = defaultMaxCards
	}
	maxBytes := opts.MaxHTMLBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	if htmlBody == "" || len(htmlBody) > maxBytes {
		return nil
	}
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return nil
	}
	var raw []rawEntity
	if opts.AllowJSONLD {
		raw = append(raw, extractJSONLD(doc)...)
	}
	if opts.AllowMicrodata {
		raw = append(raw, extractMicrodata(doc)...)
	}
	return normalizeEntities(raw, maxCards, opts.AllowExternalActions)
}

type rawEntity struct {
	source string
	node   map[string]any
}
