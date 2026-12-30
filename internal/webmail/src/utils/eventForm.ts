import type { CalendarEvent, Room } from "@/utils/api"
import { getDisplayTimeZone, zonedInputFromISOInZone, zonedInputToISOInZone } from "@/utils/date"

// EventForm is the calendar event editor's state. Every field is the text an
// input holds, so an absent value is "" rather than undefined.
export interface EventForm {
  summary: string
  start: string
  end: string
  allDay: boolean
  location: string
  description: string
  attendees: string
  optionalAttendees: string // comma/space-separated optional attendee addresses (OPT-PARTICIPANT)
  recurrence: string // "" | DAILY | WEEKLY | MONTHLY | YEARLY
  rscale: string // "" | GREGORIAN | ISLAMIC-CIVIL | ISLAMIC-TBLA | HEBREW | ETHIOPIC | COPTIC | PERSIAN
  skip: string // "" | OMIT | BACKWARD | FORWARD
  timezone: string // IANA zone anchoring civil wall clock across DST
  exDates: string[] // excluded RFC3339 or YYYY-MM-DD occurrence instants
  calendarId: string // target calendar ("calendar" = default)
  reminder: string // "" = none, else a minute offset ("15", "30", "60", ...)
  busyStatus: string // "" = default (busy), else "0".."4" (free/tentative/busy/oof/working elsewhere)
  sensitivity: string // "" = normal, else "2" (private) or "3" (confidential)
  sensitivityLabelId: string // "" = none, else enterprise sensitivity label UUID
  categories: string[] // selected category names
  sendInvite: boolean // email a METHOD:REQUEST invite to attendees on save
}

// EventPayload is the body the create and update endpoints accept.
export type EventPayload = Omit<CalendarEvent, "uid"> & { sendInvite?: boolean }

export function emptyEventForm(): EventForm {
  return {
    summary: "",
    start: "",
    end: "",
    allDay: false,
    location: "",
    description: "",
    attendees: "",
    optionalAttendees: "",
    recurrence: "",
    rscale: "",
    skip: "",
    timezone: getDisplayTimeZone() || "UTC",
    exDates: [],
    calendarId: "calendar",
    reminder: "",
    busyStatus: "",
    sensitivity: "",
    sensitivityLabelId: "",
    categories: [],
    sendInvite: false,
  }
}

// parseAttendees splits a comma/space/semicolon-separated address string into
// a clean list of addresses.
export function parseAttendees(s: string): string[] {
  return s
    .split(/[\s,;]+/)
    .map((a) => a.trim())
    .filter(Boolean)
}

// rfc3339ToLocalInput converts an RFC3339 instant to the value a
// datetime-local input expects: "YYYY-MM-DDTHH:mm" in the event/display zone.
function rfc3339ToLocalInput(value: string, timeZone?: string): string {
  return zonedInputFromISOInZone(value, timeZone)
}

// localInputToRFC3339 converts a datetime-local value, a wall clock in the
// event/display zone, to an RFC3339 instant.
function localInputToRFC3339(value: string, timeZone?: string): string {
  return zonedInputToISOInZone(value, timeZone)
}

// recurrenceToForm maps a stored RRULE value to the form's frequency selector.
export function recurrenceToForm(rrule?: string): string {
  if (!rrule) return ""
  const m = /FREQ=([A-Z]+)/i.exec(rrule)
  return m ? m[1].toUpperCase() : ""
}

// rscaleToForm extracts an RFC 7529 RSCALE token from a stored RRULE value.
export function rscaleToForm(rrule?: string): string {
  if (!rrule) return ""
  const m = /(?:^|;)RSCALE=([A-Z0-9-]+)/i.exec(rrule)
  if (!m) return ""
  const upper = m[1].toUpperCase()
  return upper === "ISLAMICC" ? "ISLAMIC-CIVIL" : upper
}

// skipToForm extracts an RFC 7529 SKIP directive from a stored RRULE value.
export function skipToForm(rrule?: string): string {
  if (!rrule) return ""
  const m = /(?:^|;)SKIP=(OMIT|BACKWARD|FORWARD)(?:;|$)/i.exec(rrule)
  return m ? m[1].toUpperCase() : ""
}

function buildRRule(freq: string, rscale: string, skip: string): string | undefined {
  if (!freq) return undefined
  const parts: string[] = []
  if (rscale) parts.push(`RSCALE=${rscale}`)
  parts.push(`FREQ=${freq}`)
  if (rscale && skip) parts.push(`SKIP=${skip}`)
  return parts.join(";")
}

// inputValue renders a stored start or end for the date input (all-day) or the
// datetime-local input (timed).
function inputValue(allDay: boolean, value: string, timeZone?: string): string {
  return allDay ? value.slice(0, 10) : rfc3339ToLocalInput(value, timeZone)
}

// numberText renders n for a select, or "" when it is absent or keep rejects it.
function numberText(n: number | undefined, keep: (n: number) => boolean): string {
  return n != null && keep(n) ? String(n) : ""
}

// eventKey identifies one listed row: a series lists one row per instance under
// the series' uid, so the instance's occurrence tells them apart.
export function eventKey(ev: CalendarEvent): string {
  return ev.occurrence ? `${ev.uid}@${ev.occurrence}` : ev.uid
}

// seriesSpan is the span the editor edits: the series' own first span for an
// instance row, else the event's.
function seriesSpan(ev: CalendarEvent): { start: string; end?: string } {
  return ev.seriesStart ? { start: ev.seriesStart, end: ev.seriesEnd } : { start: ev.start, end: ev.end }
}

function eventFormTexts(ev: CalendarEvent): Pick<EventForm, "location" | "description" | "attendees" | "optionalAttendees" | "calendarId" | "sensitivityLabelId" | "categories"> {
  return {
    location: ev.location ?? "",
    description: ev.description ?? "",
    attendees: (ev.attendees ?? []).join(", "),
    optionalAttendees: (ev.optionalAttendees ?? []).join(", "),
    calendarId: ev.calendarId ?? "calendar",
    sensitivityLabelId: ev.sensitivityLabelId ?? "",
    categories: ev.categories ?? [],
  }
}

// eventFormOf fills the editor from a stored event. An instance of a series
// opens the series, so its times are the series' first ones.
export function eventFormOf(ev: CalendarEvent): EventForm {
  const allDay = !!ev.allDay
  const span = seriesSpan(ev)
  const tz = ev.timezone || getDisplayTimeZone() || "UTC"
  return {
    summary: ev.summary,
    start: inputValue(allDay, span.start, tz),
    end: span.end ? inputValue(allDay, span.end, tz) : "",
    allDay,
    ...eventFormTexts(ev),
    recurrence: recurrenceToForm(ev.recurrence),
    rscale: rscaleToForm(ev.recurrence),
    skip: skipToForm(ev.recurrence),
    timezone: tz,
    exDates: ev.exDates ? [...ev.exDates] : [],
    reminder: numberText(ev.reminderMinutes, (n) => n !== 0),
    // Only the PidLidBusyStatus values the server accepts; a value another client
    // stored outside them is left unset so the server keeps it.
    busyStatus: numberText(ev.busyStatus, (n) => n >= 0 && n <= 4),
    sensitivity: numberText(ev.sensitivity, (n) => n > 0),
    sendInvite: false,
  }
}

// eventFormError returns the i18n key of the first reason the form cannot be
// saved, or null when it can.
export function eventFormError(form: EventForm): string | null {
  if (!form.summary.trim()) return "calendar.titleRequired"
  if (!form.start) return "calendar.startRequired"
  return null
}

// splitRooms separates the attendee string into people and booked rooms, so
// the editor shows rooms as their own chips. The saved value keeps both.
export function splitRooms(attendees: string, rooms: Room[]): { people: string[]; selectedRooms: Room[] } {
  const list = parseAttendees(attendees)
  const roomEmails = new Set(rooms.map((r) => r.email.toLowerCase()))
  return {
    people: list.filter((e) => !roomEmails.has(e.toLowerCase())),
    selectedRooms: rooms.filter((r) => list.some((e) => e.toLowerCase() === r.email.toLowerCase())),
  }
}

// withRoom books room: it adds the room's address to the attendees once and
// uses the room's name as the location when none is set.
export function withRoom(form: EventForm, room: Room): EventForm {
  const list = parseAttendees(form.attendees)
  if (!list.includes(room.email)) list.push(room.email)
  return { ...form, attendees: list.join(", "), location: form.location || room.name }
}

// withoutRoom removes room's address from the attendees.
export function withoutRoom(form: EventForm, room: Room): EventForm {
  const attendees = parseAttendees(form.attendees).filter((e) => e.toLowerCase() !== room.email.toLowerCase())
  return { ...form, attendees: attendees.join(", ") }
}

// pickerWindow is the time window the attendee picker shows free/busy for: the
// event's own span, or an hour from the start when no end is set. An all-day
// or unstarted event has none.
export function pickerWindow(form: EventForm): { start: string; end: string } | undefined {
  if (!form.start || form.allDay) return undefined
  const tz = form.timezone || getDisplayTimeZone() || "UTC"
  const start = localInputToRFC3339(form.start, tz)
  const end = form.end ? localInputToRFC3339(form.end, tz) : new Date(Date.parse(start) + 60 * 60 * 1000).toISOString()
  return { start, end }
}

function instant(allDay: boolean, value: string, timeZone?: string): string {
  return allDay ? value : localInputToRFC3339(value, timeZone)
}

function listOrUndefined(list: string[]): string[] | undefined {
  return list.length > 0 ? list : undefined
}

function numberOrUndefined(s: string): number | undefined {
  return s ? Number(s) : undefined
}

// movedEventPayload builds the update body for a drag-move or resize: the
// stored event with the new start and end. It keeps the event's time zone,
// because a timed event saved without one loses the zone that holds a
// recurrence at the same wall time across DST.
export function movedEventPayload(ev: CalendarEvent, start: Date, end: Date): EventPayload {
  return {
    summary: ev.summary,
    start: start.toISOString(),
    end: end.toISOString(),
    allDay: ev.allDay,
    calendarId: ev.calendarId ?? "calendar",
    location: ev.location,
    description: ev.description,
    attendees: ev.attendees,
    optionalAttendees: ev.optionalAttendees,
    recurrence: ev.recurrence,
    exDates: ev.exDates,
    reminderMinutes: ev.reminderMinutes,
    busyStatus: ev.busyStatus,
    sensitivity: ev.sensitivity,
    sensitivityLabelId: ev.sensitivityLabelId,
    categories: ev.categories,
    timezone: ev.timezone,
  }
}

function optString(v: string): string | undefined {
  return v || undefined
}

// eventPayload builds the create/update body from the form. timezone anchors a
// timed event to the selected zone so a recurrence keeps its wall time across
// DST; an all-day event stays a floating date.
export function eventPayload(form: EventForm, fallbackTimezone: string): EventPayload {
  const tz = form.timezone || fallbackTimezone || "UTC"
  return {
    summary: form.summary.trim(),
    start: instant(form.allDay, form.start, tz),
    end: form.end ? instant(form.allDay, form.end, tz) : undefined,
    allDay: form.allDay || undefined,
    location: optString(form.location),
    description: optString(form.description),
    attendees: listOrUndefined(parseAttendees(form.attendees)),
    optionalAttendees: listOrUndefined(parseAttendees(form.optionalAttendees)),
    recurrence: buildRRule(form.recurrence, form.rscale, form.skip),
    exDates: listOrUndefined(form.exDates),
    calendarId: form.calendarId || "calendar",
    reminderMinutes: numberOrUndefined(form.reminder),
    busyStatus: numberOrUndefined(form.busyStatus),
    sensitivity: numberOrUndefined(form.sensitivity),
    sensitivityLabelId: optString(form.sensitivityLabelId),
    categories: listOrUndefined(form.categories),
    sendInvite: form.sendInvite || undefined,
    timezone: form.allDay ? undefined : tz,
  }
}
