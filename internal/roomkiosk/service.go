package roomkiosk

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/itip"
	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

// NotifyCatering emails the configured catering contact when a service request is created or cancelled.
func NotifyCatering(
	send MailSender,
	fromAddr, notifyEmail string,
	req directory.RoomServiceRequest,
	action string,
	now time.Time,
) error {
	to := strings.TrimSpace(notifyEmail)
	from := strings.TrimSpace(fromAddr)
	if send == nil || to == "" || from == "" {
		return nil
	}
	subj := fmt.Sprintf("Room Service [%s]: %s (%s)", action, nonEmpty(req.ItemName, req.RequestType), req.RoomEmail)
	body := fmt.Sprintf(
		"Room: %s\nType: %s\nItem: %s\nQuantity: %d\nStatus: %s\nRequester: %s\nNotes: %s\n",
		req.RoomEmail, req.RequestType, req.ItemName, req.Quantity, req.Status, req.RequesterEmail, req.Notes,
	)
	msg := &oxcmail.Message{
		Props: mapi.PropertyValues{
			{Tag: mapi.PrSubject, Value: subj},
			{Tag: mapi.PrBody, Value: body},
			{Tag: mapi.PrSenderSmtpAddress, Value: from},
			{Tag: mapi.PrSenderEmailAddress, Value: from},
			{Tag: mapi.PrSenderAddrType, Value: "SMTP"},
			{Tag: mapi.PrClientSubmitTime, Value: mapi.UnixToNTTime(now)},
		},
		Recipients: []mapi.PropertyValues{{
			{Tag: mapi.PrRecipientType, Value: int32(mapi.RecipTo)},
			{Tag: mapi.PrSmtpAddress, Value: to},
		}},
	}
	oxcmail.EnsureMessageID(&msg.Props)
	raw, err := oxcmail.Export(msg, oxcmail.Options{})
	if err != nil {
		return err
	}
	return send(from, []string{to}, raw, now)
}

// SendEquipmentInvite mails an iTIP REQUEST to a linked DT_EQUIPMENT mailbox.
func SendEquipmentInvite(
	send MailSender,
	organizer, equipmentEmail, roomEmail, icalUID, subject string,
	start, end, now time.Time,
) error {
	if send == nil || strings.TrimSpace(equipmentEmail) == "" || strings.TrimSpace(organizer) == "" {
		return nil
	}
	uid := nonEmpty(icalUID, newKioskUID())
	ics := buildEquipmentITIP("REQUEST", organizer, equipmentEmail, roomEmail, uid, subject, start, end, now)
	raw, err := itip.Message(itip.Mail{
		From:     organizer,
		To:       []string{equipmentEmail},
		Subject:  "Equipment Reservation: " + nonEmpty(subject, roomEmail),
		Text:     fmt.Sprintf("Equipment %s reserved for room %s.", equipmentEmail, roomEmail),
		Calendar: ics,
		Method:   "REQUEST",
	})
	if err != nil {
		return err
	}
	return send(organizer, []string{equipmentEmail}, raw, now)
}

// CancelEquipmentInvite mails an iTIP CANCEL to release a linked DT_EQUIPMENT mailbox.
func CancelEquipmentInvite(
	send MailSender,
	organizer, equipmentEmail, roomEmail, icalUID, subject string,
	start, end, now time.Time,
) error {
	if send == nil || strings.TrimSpace(equipmentEmail) == "" || strings.TrimSpace(organizer) == "" {
		return nil
	}
	uid := nonEmpty(icalUID, newKioskUID())
	ics := buildEquipmentITIP("CANCEL", organizer, equipmentEmail, roomEmail, uid, subject, start, end, now)
	raw, err := itip.Message(itip.Mail{
		From:     organizer,
		To:       []string{equipmentEmail},
		Subject:  "Cancelled Equipment Reservation: " + nonEmpty(subject, roomEmail),
		Text:     fmt.Sprintf("Equipment %s reservation released for room %s.", equipmentEmail, roomEmail),
		Calendar: ics,
		Method:   "CANCEL",
	})
	if err != nil {
		return err
	}
	return send(organizer, []string{equipmentEmail}, raw, now)
}

func buildEquipmentITIP(method, organizer, equipmentEmail, roomEmail, uid, subject string, start, end, now time.Time) []byte {
	status := "CONFIRMED"
	if method == "CANCEL" {
		status = "CANCELLED"
	}
	lines := []string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//hermEX//roomkiosk//EN",
		"METHOD:" + method,
		"BEGIN:VEVENT",
		"UID:" + uid,
		"DTSTAMP:" + now.UTC().Format("20060102T150405Z"),
		"DTSTART:" + start.UTC().Format("20060102T150405Z"),
		"DTEND:" + end.UTC().Format("20060102T150405Z"),
		"SUMMARY:" + escapeICalText(nonEmpty(subject, "Room Equipment")),
		"LOCATION:" + escapeICalText(roomEmail),
		"STATUS:" + status,
		"ORGANIZER:mailto:" + strings.ToLower(strings.TrimSpace(organizer)),
		"ATTENDEE;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:" + strings.ToLower(strings.TrimSpace(equipmentEmail)),
		"END:VEVENT",
		"END:VCALENDAR",
		"",
	}
	return []byte(strings.Join(lines, "\r\n"))
}
