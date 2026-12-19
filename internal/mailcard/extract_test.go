package mailcard

import (
	"strings"
	"testing"
)

func TestExtractJSONLDAllCardTypes(t *testing.T) {
	html := `<html><head><script type="application/ld+json">{
		"@context": "https://schema.org",
		"@graph": [
			{
				"@type": "FlightReservation",
				"reservationNumber": "ABC123",
				"reservationStatus": "https://schema.org/ReservationConfirmed",
				"checkinUrl": "https://airline.example/checkin",
				"underName": {"@type": "Person", "name": "Alice Kaya"},
				"reservationFor": {
					"@type": "Flight",
					"flightNumber": "TK1983",
					"airline": {"@type": "Airline", "name": "Turkish Airlines"},
					"departureAirport": {"@type": "Airport", "name": "Istanbul", "iataCode": "IST"},
					"arrivalAirport": {"@type": "Airport", "name": "London", "iataCode": "LHR"},
					"departureTime": "2026-12-22T08:15:00+03:00",
					"arrivalTime": "2026-12-22T10:30:00+00:00",
					"departureGate": "B4"
				}
			},
			{
				"@type": "LodgingReservation",
				"reservationNumber": "HTL-77",
				"checkinTime": "2026-12-22",
				"checkoutTime": "2026-12-25",
				"reservationFor": {"@type": "Hotel", "name": "Grand Hotel", "address": {"streetAddress": "1 Main St", "addressLocality": "London"}}
			},
			{
				"@type": "ParcelDelivery",
				"trackingNumber": "TRK-99",
				"carrier": {"@type": "Organization", "name": "FastShip"},
				"deliveryStatus": "https://schema.org/OrderInTransit",
				"expectedArrivalUntil": "2026-12-23",
				"trackingUrl": "https://carrier.example/track/TRK-99",
				"itemShipped": [{"@type": "Product", "name": "Mechanical Keyboard"}]
			},
			{
				"@type": "EventReservation",
				"reservationNumber": "EVT-55",
				"reservationFor": {"@type": "Event", "name": "GoConf 2026", "startDate": "2026-12-28T18:00:00Z", "location": {"@type": "Place", "name": "Hall A"}}
			},
			{
				"@type": "Invoice",
				"confirmationNumber": "INV-2026-01",
				"paymentStatus": "https://schema.org/PaymentDue",
				"provider": {"@type": "Organization", "name": "Cloud Host"},
				"totalPaymentDue": {"@type": "PriceSpecification", "price": "149.90", "currency": "USD"},
				"paymentDueDate": "2026-12-30",
				"url": "https://billing.example/inv/1"
			}
		]
	}</script></head><body>ok</body></html>`

	cards := Extract(html, Options{AllowJSONLD: true, AllowMicrodata: true, AllowExternalActions: true, MaxCards: 10})
	if len(cards) != 5 {
		t.Fatalf("got %d cards, want 5: %+v", len(cards), cards)
	}
	wantTypes := []string{CardTypeFlight, CardTypeLodging, CardTypeParcel, CardTypeEvent, CardTypeInvoice}
	for i := range wantTypes {
		if cards[i].Type != wantTypes[i] {
			t.Fatalf("card[%d].Type = %q, want %q", i, cards[i].Type, wantTypes[i])
		}
	}
	if cards[0].Code != "ABC123" || cards[0].Calendar == nil || len(cards[0].Actions) != 1 || cards[0].Actions[0].Domain != "airline.example" {
		t.Fatalf("unexpected flight card: %+v", cards[0])
	}
	if cards[4].Code != "INV-2026-01" || cards[4].Subtitle != "149.90 USD" {
		t.Fatalf("unexpected invoice card: %+v", cards[4])
	}
}

func TestExtractMicrodataAndSecurityGuards(t *testing.T) {
	html := `<div itemscope itemtype="http://schema.org/ParcelDelivery">
		<span itemprop="trackingNumber">MD-42</span>
		<div itemprop="carrier" itemscope itemtype="http://schema.org/Organization">
			<meta itemprop="name" content="CargoX"/>
		</div>
		<a itemprop="trackingUrl" href="javascript:alert(1)">BadJS</a>
		<a itemprop="url" href="http://insecure.example/t">BadHTTP</a>
		<div itemprop="potentialAction" itemscope itemtype="http://schema.org/TrackAction">
			<meta itemprop="target" content="https://user:pass@evil.example/t"/>
		</div>
		<div itemprop="potentialAction" itemscope itemtype="http://schema.org/TrackAction">
			<meta itemprop="target" content="https://cargox.example/track/MD-42"/>
			<meta itemprop="name" content="Track package"/>
		</div>
	</div>
	<script type="application/ld+json">{malformed json</script>
	<div itemscope itemtype="http://schema.org/ParcelDelivery">
		<span itemprop="trackingNumber">MD-42</span>
		<div itemprop="carrier" itemscope itemtype="http://schema.org/Organization">
			<meta itemprop="name" content="CargoX"/>
		</div>
	</div>`

	cards := Extract(html, Options{AllowJSONLD: true, AllowMicrodata: true, AllowExternalActions: true, MaxCards: 4})
	if len(cards) != 1 {
		t.Fatalf("expected deduplicated 1 card, got %d: %+v", len(cards), cards)
	}
	if cards[0].Source != "microdata" || cards[0].Code != "MD-42" {
		t.Fatalf("unexpected microdata card: %+v", cards[0])
	}
	if len(cards[0].Actions) != 1 || cards[0].Actions[0].Domain != "cargox.example" {
		t.Fatalf("unsafe action URL leaked: %+v", cards[0].Actions)
	}
	noActions := Extract(html, Options{AllowMicrodata: true, AllowExternalActions: false, MaxCards: 4})
	if len(noActions) != 1 || len(noActions[0].Actions) != 0 {
		t.Fatalf("expected actions stripped when disabled, got %+v", noActions)
	}
	if oversized := Extract(strings.Repeat("a", 600), Options{AllowMicrodata: true, MaxHTMLBytes: 100}); len(oversized) != 0 {
		t.Fatalf("expected oversized HTML skipped, got %+v", oversized)
	}
}
