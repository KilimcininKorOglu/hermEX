import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { setDisplayTimeZone } from "@/utils/date"
import { emptyEventForm, eventFormError, eventFormOf, eventKey, eventPayload, movedEventPayload, parseAttendees, pickerWindow, recurrenceToForm, rscaleToForm, skipToForm, splitRooms, withoutRoom, withRoom } from "./eventForm"

// The form's inputs are wall clocks in the display zone, whatever zone the
// browser is in. New York is UTC-4 on 25 September 2026.
beforeEach(() => setDisplayTimeZone("America/New_York"))
afterEach(() => setDisplayTimeZone(""))

// localISO is the instant of h:m on 25 September 2026 in New York.
const localISO = (h: number, m: number) => new Date(Date.UTC(2026, 8, 25, h + 4, m)).toISOString()

describe("movedEventPayload", () => {
  it("moves the event to the new window and keeps its zone and other fields", () => {
    const ev = {
      uid: "7", summary: "Standup", start: localISO(9, 0), end: localISO(9, 30), recurrence: "FREQ=DAILY",
      timezone: "Europe/Istanbul", attendees: ["a@hermex.test"], categories: ["Red"], reminderMinutes: 10,
      organizer: "alice@hermex.test", tracking: [{ email: "a@hermex.test", response: 3 }],
    }
    const start = new Date(2026, 8, 25, 10, 0)
    const end = new Date(2026, 8, 25, 10, 30)
    expect(movedEventPayload(ev, start, end)).toEqual({
      summary: "Standup", start: start.toISOString(), end: end.toISOString(), allDay: undefined, calendarId: "calendar",
      location: undefined, description: undefined, attendees: ["a@hermex.test"], optionalAttendees: undefined,
      recurrence: "FREQ=DAILY", reminderMinutes: 10, busyStatus: undefined, sensitivity: undefined, categories: ["Red"],
      timezone: "Europe/Istanbul",
    })
  })
})

describe("eventFormOf", () => {
  it("fills a timed event's inputs in the display zone and keeps every field", () => {
    const form = eventFormOf({
      uid: "1", summary: "Review", start: localISO(10, 30), end: localISO(11, 0), location: "Room 1", description: "Notes",
      attendees: ["a@hermex.test", "b@hermex.test"], optionalAttendees: ["c@hermex.test"], recurrence: "FREQ=WEEKLY;BYDAY=MO",
      calendarId: "work", reminderMinutes: 15, busyStatus: 0, sensitivity: 2, categories: ["Red"],
    })
    expect(form).toEqual({
      summary: "Review", start: "2026-09-25T10:30", end: "2026-09-25T11:00", allDay: false, location: "Room 1", description: "Notes",
      attendees: "a@hermex.test, b@hermex.test", optionalAttendees: "c@hermex.test", recurrence: "WEEKLY", rscale: "", skip: "", timezone: "America/New_York", exDates: [], calendarId: "work",
      reminder: "15", busyStatus: "0", sensitivity: "2", sensitivityLabelId: "", categories: ["Red"], sendInvite: false,
    })
  })

  it("opens an instance of a series at the series' own first span", () => {
    const form = eventFormOf({
      uid: "5", summary: "Standup", start: localISO(14, 0), end: localISO(14, 30), recurrence: "FREQ=DAILY",
      occurrence: localISO(9, 0), seriesStart: localISO(9, 0), seriesEnd: localISO(9, 30),
    })
    expect(form.start).toBe("2026-09-25T09:00")
    expect(form.end).toBe("2026-09-25T09:30")
  })

  it("reads an all-day event as dates and absent or neutral values as empty", () => {
    const form = eventFormOf({ uid: "2", summary: "Holiday", start: "2026-09-25", allDay: true, reminderMinutes: 0, sensitivity: 0 })
    expect(form).toEqual({ ...emptyEventForm(), summary: "Holiday", start: "2026-09-25", allDay: true })
  })
})

describe("eventKey", () => {
  it("tells the instances of one series apart and keeps a single event's uid", () => {
    expect(eventKey({ uid: "5", summary: "s", start: "x", occurrence: "2026-03-30T07:00:00Z" })).toBe("5@2026-03-30T07:00:00Z")
    expect(eventKey({ uid: "5", summary: "s", start: "x", occurrence: "2026-03-31T07:00:00Z" })).toBe("5@2026-03-31T07:00:00Z")
    expect(eventKey({ uid: "6", summary: "s", start: "x" })).toBe("6")
  })
})

describe("eventFormError", () => {
  it("requires a title, then a start", () => {
    expect(eventFormError(emptyEventForm())).toBe("calendar.titleRequired")
    expect(eventFormError({ ...emptyEventForm(), summary: "  " })).toBe("calendar.titleRequired")
    expect(eventFormError({ ...emptyEventForm(), summary: "A" })).toBe("calendar.startRequired")
    expect(eventFormError({ ...emptyEventForm(), summary: "A", start: "2026-09-25T10:00" })).toBeNull()
  })
})

describe("eventPayload", () => {
  it("sends a timed event as instants anchored to the zone", () => {
    const payload = eventPayload({
      ...emptyEventForm(), summary: " Review ", start: "2026-09-25T10:30", end: "2026-09-25T11:00", attendees: "a@x; b@x",
      optionalAttendees: "c@x", recurrence: "DAILY", timezone: "", reminder: "30", busyStatus: "1", sensitivity: "3", categories: ["Red"], sendInvite: true,
    }, "Europe/Istanbul")
    expect(payload).toEqual({
      summary: "Review", start: new Date(Date.UTC(2026, 8, 25, 7, 30)).toISOString(), end: new Date(Date.UTC(2026, 8, 25, 8, 0)).toISOString(), allDay: undefined, location: undefined, description: undefined,
      attendees: ["a@x", "b@x"], optionalAttendees: ["c@x"], recurrence: "FREQ=DAILY", exDates: undefined, calendarId: "calendar", reminderMinutes: 30,
      busyStatus: 1, sensitivity: 3, categories: ["Red"], sendInvite: true, timezone: "Europe/Istanbul",
    })
  })

  it("sends an all-day event as floating dates without a zone and drops empty values", () => {
    const payload = eventPayload({ ...emptyEventForm(), summary: "Holiday", start: "2026-09-25", end: "2026-09-26", allDay: true, calendarId: "" }, "UTC")
    expect(payload).toEqual({
      summary: "Holiday", start: "2026-09-25", end: "2026-09-26", allDay: true, location: undefined, description: undefined,
      attendees: undefined, optionalAttendees: undefined, recurrence: undefined, exDates: undefined, calendarId: "calendar", reminderMinutes: undefined,
      busyStatus: undefined, sensitivity: undefined, categories: undefined, sendInvite: undefined, timezone: undefined,
    })
  })

  it("round-trips an edited event without losing a field", () => {
    const ev = { uid: "3", summary: "Sync", start: localISO(9, 0), end: localISO(9, 30), attendees: ["a@x"], optionalAttendees: ["b@x"], recurrence: "FREQ=MONTHLY", calendarId: "work", reminderMinutes: 10, busyStatus: 2, sensitivity: 2, categories: ["Blue"] }
    const { uid: _uid, ...stored } = ev
    expect(eventPayload(eventFormOf(ev), "UTC")).toEqual({ ...stored, allDay: undefined, location: undefined, description: undefined, exDates: undefined, sendInvite: undefined, timezone: "America/New_York" })
  })

  // The server takes only the PidLidBusyStatus values 0-4. Another client (a
  // MAPI write) can store a value outside them; editing such an event must not
  // send that value back, or the save is refused, so the form leaves the busy
  // status unset and the server keeps the stored value.
  it("does not send back a busy status outside 0-4", () => {
    for (const busyStatus of [5, -1, 9]) {
      const ev = { uid: "4", summary: "Old", start: localISO(9, 0), end: localISO(9, 30), busyStatus }
      expect(eventPayload(eventFormOf(ev), "UTC").busyStatus).toBeUndefined()
    }
    const ev = { uid: "5", summary: "Home", start: localISO(9, 0), end: localISO(9, 30), busyStatus: 4 }
    expect(eventPayload(eventFormOf(ev), "UTC").busyStatus).toBe(4)
  })
})

describe("rooms", () => {
  const room = { email: "Room1@hermex.test", name: "Room 1", capacity: 8 }
  const other = { email: "room2@hermex.test", name: "Room 2" }

  it("splits people from booked rooms case-insensitively", () => {
    expect(splitRooms("a@x, room1@hermex.test", [room, other])).toEqual({ people: ["a@x"], selectedRooms: [room] })
  })

  it("books a room once and keeps an existing location", () => {
    const booked = withRoom({ ...emptyEventForm(), attendees: "a@x" }, room)
    expect(booked.attendees).toBe("a@x, Room1@hermex.test")
    expect(booked.location).toBe("Room 1")
    expect(withRoom(booked, room).attendees).toBe("a@x, Room1@hermex.test")
    expect(withRoom({ ...emptyEventForm(), location: "HQ" }, room).location).toBe("HQ")
  })

  it("removes a room whatever the case of its address", () => {
    expect(withoutRoom({ ...emptyEventForm(), attendees: "a@x, room1@HERMEX.test" }, room).attendees).toBe("a@x")
  })
})

describe("pickerWindow", () => {
  it("spans the event, defaults to an hour, and is absent for an all-day or unstarted event", () => {
    expect(pickerWindow({ ...emptyEventForm(), start: "2026-09-25T10:30", end: "2026-09-25T12:00" })).toEqual({ start: localISO(10, 30), end: localISO(12, 0) })
    expect(pickerWindow({ ...emptyEventForm(), start: "2026-09-25T10:30" })).toEqual({ start: localISO(10, 30), end: localISO(11, 30) })
    expect(pickerWindow({ ...emptyEventForm(), start: "2026-09-25", allDay: true })).toBeUndefined()
    expect(pickerWindow(emptyEventForm())).toBeUndefined()
  })
})

describe("parseAttendees and recurrenceToForm", () => {
  it("split addresses and read the frequency", () => {
    expect(parseAttendees(" a@x,, b@x ;c@x ")).toEqual(["a@x", "b@x", "c@x"])
    expect(recurrenceToForm("FREQ=YEARLY;INTERVAL=2")).toBe("YEARLY")
    expect(recurrenceToForm(undefined)).toBe("")
  })

  it("round-trips RFC 7529 RSCALE and SKIP fields and ignores SKIP without RSCALE", () => {
    // Source: RFC 7529 §4 (SKIP is valid only when RSCALE is present) and §5 (islamicc alias).
    expect(rscaleToForm("RSCALE=islamicc;FREQ=YEARLY")).toBe("ISLAMIC-CIVIL")
    expect(skipToForm("RSCALE=HEBREW;FREQ=YEARLY;SKIP=FORWARD")).toBe("FORWARD")
    const form = eventFormOf({
      uid: "rs-1", summary: "Anniversary", start: "2024-02-08", allDay: true,
      recurrence: "RSCALE=HEBREW;FREQ=YEARLY;SKIP=FORWARD",
    })
    expect(form.rscale).toBe("HEBREW")
    expect(form.skip).toBe("FORWARD")
    expect(eventPayload(form, "UTC").recurrence).toBe("RSCALE=HEBREW;FREQ=YEARLY;SKIP=FORWARD")
    const withoutScale = eventPayload({ ...emptyEventForm(), summary: "X", start: "2026-01-01", allDay: true, recurrence: "YEARLY", rscale: "", skip: "FORWARD" }, "UTC")
    expect(withoutScale.recurrence).toBe("FREQ=YEARLY")
  })
})
