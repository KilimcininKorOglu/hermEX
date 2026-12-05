import { afterEach, beforeEach, describe, expect, it } from "vitest"
import { setDisplayTimeZone } from "@/utils/date"
import type { Mail } from "@/utils/api"
import {
  answerNoteKey,
  draftOptions,
  draftTitleKey,
  emailDetailOf,
  followupPatch,
  mailAuthLevel,
  proposalRange,
  proposeWindow,
  readerShortcut,
  recallable,
  recallOutcome,
  replySubject,
  senderInitials,
  toDatetimeLocal,
  type EmailDetail,
} from "./emailDetail"

const mail: Mail = {
  id: "inbox:7", from: "ada@hermex.test", fromName: "", to: ["bob@hermex.test"], subject: "Hi", body: "b", preview: "",
  date: "2026-09-25T10:00:00Z", read: true, starred: true, folder: "Inbox", hasAttachments: false, size: 1,
  smimeEncrypted: true, followupStatus: 2, followupColor: 3, followupDue: "2026-09-30T10:00:00Z",
}

describe("emailDetailOf", () => {
  it("falls back to the address for a sender without a name and reads absent lists as empty", () => {
    const email = emailDetailOf(mail, { content: "<p>x</p>", smimeSigned: true, smimeVerified: false, smimeSignedBy: "ada@hermex.test" })
    expect(email).toEqual({
      id: "inbox:7", from: "ada@hermex.test", fromEmail: "ada@hermex.test", to: ["bob@hermex.test"], toNames: [], cc: [], ccNames: [],
      subject: "Hi", date: "2026-09-25T10:00:00Z", content: "<p>x</p>", flagged: true, followupStatus: 2, followupColor: 3,
      followupDue: "2026-09-30T10:00:00Z", labels: [], attachments: [], folder: "Inbox", smimeSigned: true, smimeEncrypted: true,
      smimeVerified: false, smimeSignedBy: "ada@hermex.test", annotatable: false, receiptRequested: false,
    })
    expect(emailDetailOf({ ...mail, fromName: "Ada" }, { content: "" }).from).toBe("Ada")
    expect(emailDetailOf({ ...mail, annotatable: true }, { content: "" }).annotatable).toBe(true)
    expect(emailDetailOf({ ...mail, receiptRequested: true }, { content: "" }).receiptRequested).toBe(true)
    expect(emailDetailOf({ ...mail, auth: { dkim: "pass", dkimDomain: "hermex.test" } }, { content: "" }).auth).toEqual({
      dkim: "pass",
      dkimDomain: "hermex.test",
    })
    const pgp = emailDetailOf(
      { ...mail, smimeEncrypted: false, pgpEncrypted: true, pgpInline: true },
      { content: "<p>pgp</p>", pgpSigned: true, pgpVerified: true, pgpSignedBy: "ada@hermex.test", pgpKeyFingerprint: "ABCD1234" },
    )
    expect(pgp.pgpEncrypted).toBe(true)
    expect(pgp.pgpSigned).toBe(true)
    expect(pgp.pgpVerified).toBe(true)
    expect(pgp.pgpSignedBy).toBe("ada@hermex.test")
    expect(pgp.pgpKeyFingerprint).toBe("ABCD1234")
    expect(pgp.pgpInline).toBe(true)
  })
})

describe("mailAuthLevel", () => {
  it("classifies verified, failed, partial, and absent auth verdicts", () => {
    expect(mailAuthLevel(undefined)).toBeNull()
    expect(mailAuthLevel({})).toBeNull()
    expect(mailAuthLevel({ dkim: "pass", spf: "pass", dmarc: "pass" })).toBe("verified")
    expect(mailAuthLevel({ dkim: "pass", spf: "pass" })).toBe("verified")
    expect(mailAuthLevel({ dkim: "fail", spf: "pass", dmarc: "pass" })).toBe("failed")
    expect(mailAuthLevel({ dkim: "pass", spf: "permerror", dmarc: "none" })).toBe("failed")
    expect(mailAuthLevel({ dkim: "none", spf: "pass", dmarc: "none" })).toBe("partial")
  })
})

describe("followupPatch", () => {
  const email = { followupColor: 3, followupDue: "2026-09-30T10:00:00Z" } as EmailDetail

  it("flags with a new colour and due date or keeps the current ones", () => {
    expect(followupPatch(email, "flag", 5, "2026-10-01T00:00:00Z")).toEqual({ flagged: true, followupStatus: 2, followupColor: 5, followupDue: "2026-10-01T00:00:00Z" })
    expect(followupPatch(email, "flag")).toEqual({ flagged: true, followupStatus: 2, followupColor: 3, followupDue: "2026-09-30T10:00:00Z" })
  })

  it("completes or clears, keeping the colour and dropping the due date", () => {
    expect(followupPatch(email, "complete", 5)).toEqual({ flagged: false, followupStatus: 1, followupColor: 3, followupDue: "" })
    expect(followupPatch(email, "clear")).toEqual({ flagged: false, followupStatus: 0, followupColor: 3, followupDue: "" })
  })
})

describe("recallable", () => {
  // The API names the folder by its slug, the part of the id before the colon.
  it("offers Recall for a message whose id the API files under the sent slug", () => {
    expect(recallable(emailDetailOf({ ...mail, id: "sent:19", folder: "sent" }, { content: "" }).folder)).toBe(true)
    expect(recallable(emailDetailOf(mail, { content: "" }).folder)).toBe(false)
  })
})

describe("recallOutcome", () => {
  it("reports no recipients, all, none and a part", () => {
    expect(recallOutcome({ recalled: 0, total: 0 })).toEqual({ level: "info", key: "emailDetail.recallNoRecipients" })
    expect(recallOutcome({ recalled: 2, total: 2 })).toEqual({ level: "success", key: "emailDetail.recallAll", params: { count: "2" } })
    expect(recallOutcome({ recalled: 0, total: 2 })).toEqual({ level: "warning", key: "emailDetail.recallNone" })
    expect(recallOutcome({ recalled: 1, total: 3 })).toEqual({ level: "warning", key: "emailDetail.recallPartial", params: { recalled: "1", total: "3" } })
  })
})

describe("readerShortcut", () => {
  const key = (k: string, extra: Partial<{ metaKey: boolean; ctrlKey: boolean; altKey: boolean; target: EventTarget | null }> = {}) =>
    ({ key: k, metaKey: false, ctrlKey: false, altKey: false, target: null, ...extra })

  it("maps r and a in every mode but off", () => {
    expect(readerShortcut(key("r"), "basic")).toBe("reply")
    expect(readerShortcut(key("a"), "extended")).toBe("replyAll")
    expect(readerShortcut(key("r"), "off")).toBeNull()
  })

  it("maps F, # and U only in the extended mode", () => {
    expect(readerShortcut(key("F"), "extended")).toBe("forward")
    expect(readerShortcut(key("#"), "extended")).toBe("delete")
    expect(readerShortcut(key("u"), "extended")).toBe("markUnread")
    expect(readerShortcut(key("f"), "basic")).toBeNull()
    expect(readerShortcut(key("x"), "extended")).toBeNull()
  })

  it("ignores a key with a modifier or typed into a field", () => {
    expect(readerShortcut(key("r", { ctrlKey: true }), "basic")).toBeNull()
    const input = document.createElement("input")
    expect(readerShortcut(key("r", { target: input }), "basic")).toBeNull()
  })
})

describe("propose-new-time", () => {
  // The inputs show the display zone's wall clock, whatever zone the browser is
  // in: New York is UTC-4 on this day.
  beforeEach(() => setDisplayTimeZone("America/New_York"))
  afterEach(() => setDisplayTimeZone(""))

  it("prefills the invite's window in the display zone and defaults the end to an hour later", () => {
    expect(proposeWindow({ start: "2026-09-25T14:00:00Z", end: "2026-09-25T14:30:00Z" })).toEqual({ start: "2026-09-25T10:00", end: "2026-09-25T10:30" })
    expect(proposeWindow({ start: "2026-09-25T14:00:00Z" })).toEqual({ start: "2026-09-25T10:00", end: "2026-09-25T11:00" })
  })

  it("sends the instants the display-zone inputs mean", () => {
    expect(proposalRange("2026-09-25T10:00", "")).toEqual({ start: "2026-09-25T14:00:00.000Z", end: "2026-09-25T15:00:00.000Z" })
    expect(proposalRange("2026-09-25T10:00", "2026-09-25T12:00")).toEqual({ start: "2026-09-25T14:00:00.000Z", end: "2026-09-25T16:00:00.000Z" })
  })
})

describe("meeting answers", () => {
  it("names the reader's own answer and an attendee's", () => {
    expect(answerNoteKey("accept", true)).toBe("emailDetail.youAccepted")
    expect(answerNoteKey("tentative", false)).toBe("emailDetail.theyTentative")
    expect(answerNoteKey("decline", false)).toBe("emailDetail.theyDeclined")
  })

  it("titles the answer dialog with the answer, or the answer and its proposal", () => {
    expect(draftTitleKey("accept", false)).toBe("emailDetail.accept")
    expect(draftTitleKey("tentative", true)).toBe("emailDetail.tentativeProposeNewTime")
    expect(draftTitleKey("decline", true)).toBe("emailDetail.declineProposeNewTime")
  })

  it("sends the note only when there is one, and the span only for a proposal", () => {
    expect(draftOptions("  ", false, "", "")).toEqual({ send: true })
    expect(draftOptions(" See you. ", false, "2026-09-25T10:00", "")).toEqual({ send: true, comment: "See you." })
    expect(draftOptions("", true, "2026-09-25T10:00", "2026-09-25T11:30")).toEqual({
      send: true, proposeStart: "2026-09-25T10:00:00.000Z", proposeEnd: "2026-09-25T11:30:00.000Z",
    })
    expect(draftOptions("", true, "2026-09-25T10:00", "").proposeEnd).toBe("2026-09-25T11:00:00.000Z")
  })
})

describe("small helpers", () => {
  it("prefixes Re: once, takes initials and renders a local input value", () => {
    expect(replySubject("Hi")).toBe("Re: Hi")
    expect(replySubject("Re: Hi")).toBe("Re: Hi")
    expect(senderInitials("Ada Byron Lovelace")).toBe("AB")
    expect(toDatetimeLocal(undefined)).toBe("")
    expect(toDatetimeLocal("nope")).toBe("")
  })
})
