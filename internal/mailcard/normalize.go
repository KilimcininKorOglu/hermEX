package mailcard

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
)

func normalizeEntities(raw []rawEntity, maxCards int, allowExternal bool) []Card {
	seen := make(map[string]bool)
	var out []Card
	for i := range raw {
		if len(out) >= maxCards {
			break
		}
		card, ok := buildCard(raw[i], allowExternal)
		if !ok {
			continue
		}
		sig := cardDedupKey(card)
		if seen[sig] {
			continue
		}
		seen[sig] = true
		out = append(out, card)
	}
	return out
}

func cardDedupKey(c Card) string {
	return strings.ToLower(c.Type + "|" + c.Code + "|" + c.Title)
}

func buildCard(ent rawEntity, allowExternal bool) (Card, bool) {
	typ := strings.ToLower(schemaTypeOf(ent.node))
	var card Card
	var ok bool
	switch typ {
	case "flightreservation":
		card, ok = buildFlightCard(ent.node)
	case "lodgingreservation":
		card, ok = buildLodgingCard(ent.node)
	case "parceldelivery":
		card, ok = buildParcelCard(ent.node)
	case "eventreservation":
		card, ok = buildEventCard(ent.node)
	case "invoice", "order":
		card, ok = buildInvoiceCard(ent.node, typ)
	default:
		return Card{}, false
	}
	if !ok {
		return Card{}, false
	}
	card.Source = ent.source
	if allowExternal {
		card.Actions = extractCardActions(ent.node, card.Type)
	}
	if len(card.Fields) > maxFields {
		card.Fields = card.Fields[:maxFields]
	}
	return card, true
}

func buildFlightCard(n map[string]any) (Card, bool) {
	res := mapOf(n, "reservationFor")
	depAir := airportCode(res, "departureAirport")
	arrAir := airportCode(res, "arrivalAirport")
	flightNum := firstNonEmpty(strOf(res, "flightNumber"), strOf(n, "flightNumber"))
	airline := nestedName(res, "airline")
	pnr := strOf(n, "reservationNumber")
	depTime := strOf(res, "departureTime")
	arrTime := strOf(res, "arrivalTime")
	title := cleanText(strings.TrimSpace(joinNonEmpty(" ", airline, flightNum)))
	if title == "" && depAir != "" && arrAir != "" {
		title = depAir + " -> " + arrAir
	}
	if title == "" && pnr == "" {
		return Card{}, false
	}
	if title == "" {
		title = pnr
	}
	subtitle := ""
	if depAir != "" && arrAir != "" {
		subtitle = depAir + " -> " + arrAir
	}
	fields := collectFields(
		CardField{Key: "departure", Value: formatAirportTime(depAir, depTime)},
		CardField{Key: "arrival", Value: formatAirportTime(arrAir, arrTime)},
		CardField{Key: "gate", Value: strOf(res, "departureGate")},
		CardField{Key: "terminal", Value: strOf(res, "departureTerminal")},
		CardField{Key: "seat", Value: firstNonEmpty(nestedField(n, "reservedTicket", "ticketedSeat", "seatNumber"), strOf(n, "airplaneSeat"))},
		CardField{Key: "passenger", Value: nestedName(n, "underName")},
	)
	return Card{
		Type: CardTypeFlight, Title: title, Subtitle: subtitle,
		Status: stripSchemaPrefix(strOf(n, "reservationStatus")),
		Code:   pnr, CodeKey: "pnr", Fields: fields,
		Calendar: buildCalendarPayload(title, depTime, arrTime, airportName(res, "departureAirport"), joinNonEmpty(" | ", subtitle, pnr), false),
	}, true
}

func buildLodgingCard(n map[string]any) (Card, bool) {
	res := mapOf(n, "reservationFor")
	hotel := firstNonEmpty(strOf(res, "name"), strOf(n, "name"))
	code := strOf(n, "reservationNumber")
	if hotel == "" && code == "" {
		return Card{}, false
	}
	checkIn := strOf(n, "checkinTime")
	checkOut := strOf(n, "checkoutTime")
	addr := formatAddress(res["address"])
	phone := strOf(res, "telephone")
	title := firstNonEmpty(hotel, code)
	fields := collectFields(
		CardField{Key: "checkIn", Value: checkIn},
		CardField{Key: "checkOut", Value: checkOut},
		CardField{Key: "address", Value: addr},
		CardField{Key: "phone", Value: phone},
		CardField{Key: "guest", Value: nestedName(n, "underName")},
	)
	return Card{
		Type: CardTypeLodging, Title: title, Subtitle: addr,
		Status: stripSchemaPrefix(strOf(n, "reservationStatus")),
		Code:   code, CodeKey: "confirmation", Fields: fields,
		Calendar: buildCalendarPayload(title, checkIn, checkOut, addr, code, isDateOnly(checkIn)),
	}, true
}

func buildParcelCard(n map[string]any) (Card, bool) {
	tracking := strOf(n, "trackingNumber")
	carrier := firstNonEmpty(nestedName(n, "carrier"), nestedName(n, "provider"))
	status := stripSchemaPrefix(firstNonEmpty(strOf(n, "deliveryStatus"), strOf(n, "orderStatus")))
	eta := firstNonEmpty(strOf(n, "expectedArrivalUntil"), strOf(n, "expectedArrivalFrom"))
	item := firstItemName(n)
	if tracking == "" && carrier == "" && item == "" {
		return Card{}, false
	}
	title := firstNonEmpty(item, carrier, tracking)
	fields := collectFields(
		CardField{Key: "carrier", Value: carrier},
		CardField{Key: "eta", Value: eta},
		CardField{Key: "origin", Value: formatAddress(n["originAddress"])},
		CardField{Key: "destination", Value: formatAddress(n["deliveryAddress"])},
	)
	return Card{
		Type: CardTypeParcel, Title: title, Subtitle: carrier,
		Status: status, Code: tracking, CodeKey: "tracking", Fields: fields,
	}, true
}

func buildEventCard(n map[string]any) (Card, bool) {
	res := mapOf(n, "reservationFor")
	name := firstNonEmpty(strOf(res, "name"), strOf(n, "name"))
	code := strOf(n, "reservationNumber")
	if name == "" && code == "" {
		return Card{}, false
	}
	start := strOf(res, "startDate")
	end := strOf(res, "endDate")
	loc := formatLocation(res["location"])
	seat := firstNonEmpty(nestedField(n, "reservedTicket", "ticketedSeat", "seatNumber"), nestedField(n, "reservedTicket", "ticketedSeat", "seatSection"))
	title := firstNonEmpty(name, code)
	fields := collectFields(
		CardField{Key: "start", Value: start},
		CardField{Key: "end", Value: end},
		CardField{Key: "location", Value: loc},
		CardField{Key: "seat", Value: seat},
		CardField{Key: "attendee", Value: nestedName(n, "underName")},
	)
	return Card{
		Type: CardTypeEvent, Title: title, Subtitle: loc,
		Status: stripSchemaPrefix(strOf(n, "reservationStatus")),
		Code:   code, CodeKey: "ticket", Fields: fields,
		Calendar: buildCalendarPayload(title, start, end, loc, code, isDateOnly(start)),
	}, true
}

func buildInvoiceCard(n map[string]any, typ string) (Card, bool) {
	code := firstNonEmpty(strOf(n, "confirmationNumber"), strOf(n, "orderNumber"), strOf(n, "identifier"))
	provider := firstNonEmpty(nestedName(n, "provider"), nestedName(n, "merchant"), nestedName(n, "seller"), nestedName(n, "broker"))
	status := stripSchemaPrefix(firstNonEmpty(strOf(n, "paymentStatus"), strOf(n, "orderStatus")))
	amount := formatInvoiceAmount(n, typ)
	due := firstNonEmpty(strOf(n, "paymentDueDate"), strOf(n, "paymentDue"), strOf(n, "orderDate"))
	if code == "" && provider == "" && amount == "" {
		return Card{}, false
	}
	title := firstNonEmpty(strOf(n, "description"), provider, code)
	codeKey := "invoiceNumber"
	if typ == "order" {
		codeKey = "orderNumber"
	}
	fields := collectFields(
		CardField{Key: "provider", Value: provider},
		CardField{Key: "amount", Value: amount},
		CardField{Key: "dueDate", Value: due},
		CardField{Key: "customer", Value: nestedName(n, "customer")},
	)
	return Card{
		Type: CardTypeInvoice, Title: title, Subtitle: amount,
		Status: status, Code: code, CodeKey: codeKey, Fields: fields,
	}, true
}

func formatInvoiceAmount(n map[string]any, typ string) string {
	if due := mapOf(n, "totalPaymentDue"); len(due) > 0 {
		val := firstNonEmpty(strOf(due, "value"), strOf(due, "price"))
		cur := firstNonEmpty(strOf(due, "currency"), strOf(due, "priceCurrency"))
		if val != "" {
			return joinNonEmpty(" ", val, cur)
		}
	}
	price := firstNonEmpty(strOf(n, "price"), strOf(n, "totalPrice"))
	cur := firstNonEmpty(strOf(n, "priceCurrency"), strOf(n, "currency"))
	if typ == "order" && price == "" {
		return ""
	}
	return joinNonEmpty(" ", price, cur)
}

func extractCardActions(n map[string]any, cardType string) []CardAction {
	var actions []CardAction
	add := func(kind, rawURL, label string) {
		if len(actions) >= maxActions {
			return
		}
		safeURL, domain := sanitizeHTTPSURL(rawURL)
		if safeURL == "" || hasActionURL(actions, safeURL) {
			return
		}
		actions = append(actions, CardAction{Kind: kind, Label: cleanText(label), URL: safeURL, Domain: domain})
	}
	add("checkin", strOf(n, "checkinUrl"), "")
	add("track", strOf(n, "trackingUrl"), "")
	add(defaultActionKind(cardType), firstNonEmpty(strOf(n, "url"), strOf(n, "modifyReservationUrl")), "")
	if pot := n["potentialAction"]; pot != nil {
		for _, act := range sliceOfMaps(pot) {
			kind := actionKindOf(act)
			add(kind, firstNonEmpty(strOf(act, "target"), strOf(act, "url")), strOf(act, "name"))
		}
	}
	return actions
}

func defaultActionKind(cardType string) string {
	if cardType == CardTypeParcel {
		return "track"
	}
	if cardType == CardTypeInvoice {
		return "pay"
	}
	return "view"
}

func actionKindOf(act map[string]any) string {
	t := strings.ToLower(schemaTypeOf(act))
	switch {
	case strings.Contains(t, "track"):
		return "track"
	case strings.Contains(t, "pay"):
		return "pay"
	case strings.Contains(t, "checkin"):
		return "checkin"
	default:
		return "view"
	}
}

func hasActionURL(actions []CardAction, target string) bool {
	for i := range actions {
		if actions[i].URL == target {
			return true
		}
	}
	return false
}

// sanitizeHTTPSURL accepts only credential-free https:// URLs with a non-empty host.
func sanitizeHTTPSURL(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxURLLen {
		return "", ""
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return "", ""
	}
	if u.User != nil || u.Hostname() == "" {
		return "", ""
	}
	return u.String(), strings.ToLower(u.Hostname())
}

func buildCalendarPayload(summary, start, end, location, description string, allDay bool) *CardCalendar {
	s := strings.TrimSpace(start)
	if s == "" || !looksLikeDate(s) {
		return nil
	}
	cal := &CardCalendar{
		Summary:     cleanText(summary),
		Start:       s,
		Location:    cleanText(location),
		Description: cleanText(description),
		AllDay:      allDay,
	}
	if e := strings.TrimSpace(end); looksLikeDate(e) {
		cal.End = e
	}
	return cal
}

func looksLikeDate(s string) bool {
	if isDateOnly(s) {
		return true
	}
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return true
	}
	if _, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return true
	}
	_, err := time.Parse("2006-01-02T15:04", s)
	return err == nil
}

func isDateOnly(s string) bool {
	if len(s) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

func schemaTypeOf(n map[string]any) string {
	raw, ok := n["@type"]
	if !ok {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return stripSchemaPrefix(v)
	case []any:
		for i := range v {
			if s, isStr := v[i].(string); isStr {
				if clean := stripSchemaPrefix(s); clean != "" {
					return clean
				}
			}
		}
	}
	return ""
}

func stripSchemaPrefix(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, pfx := range []string{"https://schema.org/", "http://schema.org/"} {
		if strings.HasPrefix(lower, pfx) {
			return cleanText(s[len(pfx):])
		}
	}
	if strings.Contains(s, "://") {
		return ""
	}
	return cleanText(s)
}

func mapOf(n map[string]any, key string) map[string]any {
	v, ok := n[key]
	if !ok {
		return nil
	}
	if m, isMap := v.(map[string]any); isMap {
		return m
	}
	if list, isList := v.([]any); isList && len(list) > 0 {
		if m, isMap := list[0].(map[string]any); isMap {
			return m
		}
	}
	return nil
}

func sliceOfMaps(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		var out []map[string]any
		for i := range x {
			if m, ok := x[i].(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func strOf(n map[string]any, key string) string {
	if n == nil {
		return ""
	}
	v, ok := n[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return cleanText(x)
	case float64:
		return cleanText(fmt.Sprintf("%g", x))
	case []any:
		if len(x) > 0 {
			if s, isStr := x[0].(string); isStr {
				return cleanText(s)
			}
		}
	}
	return ""
}

func nestedName(n map[string]any, key string) string {
	if m := mapOf(n, key); len(m) > 0 {
		return strOf(m, "name")
	}
	return strOf(n, key)
}

func nestedField(n map[string]any, k1, k2, k3 string) string {
	return strOf(mapOf(mapOf(n, k1), k2), k3)
}

func airportCode(res map[string]any, key string) string {
	m := mapOf(res, key)
	if len(m) == 0 {
		return strOf(res, key)
	}
	return firstNonEmpty(strOf(m, "iataCode"), strOf(m, "name"))
}

func airportName(res map[string]any, key string) string {
	m := mapOf(res, key)
	return joinNonEmpty(" ", strOf(m, "name"), strOf(m, "iataCode"))
}

func formatAirportTime(code, ts string) string {
	return joinNonEmpty(" ", code, ts)
}

func formatLocation(v any) string {
	if s, ok := v.(string); ok {
		return cleanText(s)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	return joinNonEmpty(", ", strOf(m, "name"), formatAddress(m["address"]))
}

func formatAddress(v any) string {
	if s, ok := v.(string); ok {
		return cleanText(s)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	return joinNonEmpty(", ", strOf(m, "streetAddress"), strOf(m, "addressLocality"), strOf(m, "postalCode"), strOf(m, "addressCountry"))
}

func firstItemName(n map[string]any) string {
	items := sliceOfMaps(n["itemShipped"])
	if len(items) == 0 {
		return ""
	}
	return strOf(items[0], "name")
}

func collectFields(cands ...CardField) []CardField {
	var out []CardField
	for i := range cands {
		if cands[i].Value != "" {
			out = append(out, cands[i])
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if vals[i] != "" {
			return vals[i]
		}
	}
	return ""
}

func joinNonEmpty(sep string, vals ...string) string {
	var parts []string
	for i := range vals {
		if vals[i] != "" {
			parts = append(parts, vals[i])
		}
	}
	return strings.Join(parts, sep)
}

func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > maxFieldLen {
		return string([]rune(s)[:maxFieldLen])
	}
	return s
}
