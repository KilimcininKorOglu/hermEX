import type { AttachmentInfo, Mail, MailAuth, MailIRM, MailPrivacyInfo, MailSensitivity, MailStructuredCards, MailUnsubscribeInfo, MailVotingInfo, MeetingInvite, MeetingResponse, RsvpOptions } from "@/utils/api"
import { zonedInputFromISO, zonedInputToISO } from "@/utils/date"

// EmailDetail is the reading view's model of one message.
export interface EmailDetail {
  id: string
  from: string
  fromEmail: string
  to: string[]
  toNames: string[]
  cc?: string[]
  ccNames?: string[]
  subject: string
  date: string
  content: string
  flagged: boolean
  followupStatus?: number
  followupColor?: number
  followupDue?: string
  labels: string[]
  policyTag?: string
  retentionDays?: number
  retentionDate?: string
  archiveTag?: string
  archiveDate?: string
  attachments: AttachmentInfo[]
  folder: string
  smimeSigned?: boolean
  smimeEncrypted?: boolean
  smimeVerified?: boolean
  smimeSignedBy?: string
  pgpSigned?: boolean
  pgpEncrypted?: boolean
  pgpVerified?: boolean
  pgpSignedBy?: string
  pgpKeyFingerprint?: string
  pgpInline?: boolean
  // annotatable reports whether the mail has a Message-ID a note can link to.
  annotatable: boolean
  // receiptRequested asks the reader whether to send the pending read receipt.
  receiptRequested: boolean
  bimi?: { logoUrl: string; verified: boolean }
  auth?: MailAuth
  unsubscribe?: MailUnsubscribeInfo
  privacy?: MailPrivacyInfo
  structuredCards?: MailStructuredCards
  voting?: MailVotingInfo
  irm?: MailIRM
  sensitivityLabel?: MailSensitivity
  external?: boolean
  becAlert?: string
  becReason?: string
  becTarget?: string
  becAction?: string
}

// BodyView is the body the reader renders plus the S/MIME and OpenPGP signature
// states, which a client-side decryption can override.
export interface BodyView {
  content: string
  smimeSigned?: boolean
  smimeVerified?: boolean
  smimeSignedBy?: string
  pgpSigned?: boolean
  pgpVerified?: boolean
  pgpSignedBy?: string
  pgpKeyFingerprint?: string
  pgpInline?: boolean
}

function openpgpViewFields(result: Mail, view: BodyView): Partial<EmailDetail> {
  const pgpSigned = view.pgpSigned ?? result.pgpSigned
  const pgpVerified = view.pgpVerified ?? result.pgpVerified
  const pgpSignedBy = view.pgpSignedBy ?? result.pgpSignedBy
  const pgpKeyFingerprint = view.pgpKeyFingerprint ?? result.pgpKeyFingerprint
  const pgpInline = view.pgpInline ?? result.pgpInline
  return {
    ...(pgpSigned !== undefined ? { pgpSigned } : {}),
    ...(result.pgpEncrypted !== undefined ? { pgpEncrypted: result.pgpEncrypted } : {}),
    ...(pgpVerified !== undefined ? { pgpVerified } : {}),
    ...(pgpSignedBy !== undefined ? { pgpSignedBy } : {}),
    ...(pgpKeyFingerprint !== undefined ? { pgpKeyFingerprint } : {}),
    ...(pgpInline !== undefined ? { pgpInline } : {}),
  }
}

// emailDetailOf builds the reading view's model from the API message and the
// body the reader renders. The API returns a bare sender address (from) and a
// resolved display name (fromName, "" when unknown); recipients come as bare
// addresses with names at the same index.
export function emailDetailOf(result: Mail, view: BodyView): EmailDetail {
  return {
    id: result.id,
    from: result.fromName || result.from,
    fromEmail: result.from,
    to: result.to ?? [],
    toNames: result.toNames ?? [],
    cc: result.cc ?? [],
    ccNames: result.ccNames ?? [],
    subject: result.subject,
    date: result.date,
    content: view.content,
    flagged: !!result.starred,
    followupStatus: result.followupStatus,
    followupColor: result.followupColor,
    followupDue: result.followupDue,
    labels: result.labels ?? [],
    policyTag: result.policyTag,
    retentionDays: result.retentionDays,
    retentionDate: result.retentionDate,
    archiveTag: result.archiveTag,
    archiveDate: result.archiveDate,
    attachments: result.attachments ?? [],
    folder: result.folder ?? "",
    smimeSigned: view.smimeSigned,
    smimeEncrypted: result.smimeEncrypted,
    smimeVerified: view.smimeVerified,
    smimeSignedBy: view.smimeSignedBy,
    ...openpgpViewFields(result, view),
    annotatable: !!result.annotatable,
    receiptRequested: !!result.receiptRequested,
    ...(result.auth ? { auth: result.auth } : {}),
    ...(result.unsubscribe ? { unsubscribe: result.unsubscribe } : {}),
    ...(result.privacy ? { privacy: result.privacy } : {}),
    ...(result.structuredCards ? { structuredCards: result.structuredCards } : {}),
    ...(result.voting ? { voting: result.voting } : {}),
    ...(result.irm ? { irm: result.irm } : {}),
    ...(result.sensitivityLabel ? { sensitivityLabel: result.sensitivityLabel } : {}),
    ...(result.external ? { external: true } : {}),
    ...(result.becAlert ? { becAlert: result.becAlert } : {}),
    ...(result.becReason ? { becReason: result.becReason } : {}),
    ...(result.becTarget ? { becTarget: result.becTarget } : {}),
    ...(result.becAction ? { becAction: result.becAction } : {}),
  }
}

export type MailAuthLevel = "verified" | "partial" | "failed"

// mailAuthLevel summarizes SPF, DKIM, and DMARC verdicts from the server's
// own Authentication-Results header into a single indicator tier.
export function mailAuthLevel(auth?: MailAuth): MailAuthLevel | null {
  if (!auth || (!auth.dkim && !auth.spf && !auth.dmarc)) return null
  const values = [auth.dkim, auth.spf, auth.dmarc]
  if (values.some((v) => v === "fail" || v === "permerror")) return "failed"
  if (auth.dkim === "pass" && (auth.dmarc === "pass" || (!auth.dmarc && auth.spf === "pass"))) {
    return "verified"
  }
  return "partial"
}

export type FollowupAction = "flag" | "complete" | "clear"

// FOLLOWUP_STATUS is the follow-up flag status each action leaves: 2 flagged,
// 1 complete, 0 none.
const FOLLOWUP_STATUS: Record<FollowupAction, number> = { flag: 2, complete: 1, clear: 0 }

// FOLLOWUP_TOAST_KEYS is the i18n key each follow-up action confirms with.
export const FOLLOWUP_TOAST_KEYS: Record<FollowupAction, string> = {
  flag: "emailDetail.flaggedForFollowUp",
  complete: "emailDetail.followUpCompleted",
  clear: "emailDetail.followUpCleared",
}

// followupPatch returns the fields a follow-up action changes. Flagging keeps
// the current colour and due date unless new ones are given; completing keeps
// the colour and drops the due date; clearing does the same.
export function followupPatch(email: EmailDetail, action: FollowupAction, color?: number, due?: string): Partial<EmailDetail> {
  const flagging = action === "flag"
  return {
    flagged: flagging,
    followupStatus: FOLLOWUP_STATUS[action],
    followupColor: flagging ? color ?? email.followupColor : email.followupColor,
    followupDue: flagging ? due ?? email.followupDue : "",
  }
}

// recallable reports whether the reader offers Recall for a message in folder.
// The API names a message's folder by its slug (the part of the id before the
// colon), so the Sent folder is "sent", not its display name.
export function recallable(folder: string): boolean {
  return folder === "sent"
}

// RecallOutcome is how the reader reports a recall: the toast level and the
// i18n key with its parameters.
export interface RecallOutcome {
  level: "info" | "success" | "warning"
  key: string
  params?: Record<string, string>
}

// recallOutcome maps a recall result to the toast that reports it.
export function recallOutcome(res: { recalled: number; total: number }): RecallOutcome {
  if (res.total === 0) return { level: "info", key: "emailDetail.recallNoRecipients" }
  if (res.recalled === res.total) return { level: "success", key: "emailDetail.recallAll", params: { count: String(res.recalled) } }
  if (res.recalled === 0) return { level: "warning", key: "emailDetail.recallNone" }
  return { level: "warning", key: "emailDetail.recallPartial", params: { recalled: String(res.recalled), total: String(res.total) } }
}

export type ReaderAction =
  | "reply"
  | "replyAll"
  | "forward"
  | "delete"
  | "markUnread"
  | "archive"
  | "star"
  | "back"
  | "senderCleanup"

// BASIC_KEYS are the reading-view shortcuts every non-vim profile offers.
const BASIC_KEYS: Record<string, ReaderAction> = { r: "reply", a: "replyAll" }
const VIM_BASIC_KEYS: Record<string, ReaderAction> = { r: "reply", R: "replyAll" }
// EXTENDED_KEYS are the profile-specific reading-view shortcuts for extended mode.
const HERMEX_EXT_KEYS: Record<string, ReaderAction> = {
  f: "forward", F: "forward", "#": "delete", u: "markUnread", U: "markUnread", B: "senderCleanup",
}
const GMAIL_EXT_KEYS: Record<string, ReaderAction> = {
  f: "forward", F: "forward", "#": "delete", e: "archive", s: "star", u: "markUnread", U: "markUnread", B: "senderCleanup",
}
const OUTLOOK_EXT_KEYS: Record<string, ReaderAction> = {
  f: "forward", F: "forward", Delete: "delete", Backspace: "delete", e: "archive", s: "star", u: "markUnread", U: "markUnread", B: "senderCleanup",
}
const VIM_EXT_KEYS: Record<string, ReaderAction> = {
  f: "forward", F: "forward", x: "delete", E: "archive", m: "star", u: "markUnread", h: "back", B: "senderCleanup",
}

function extendedKeysFor(profile: string): Record<string, ReaderAction> {
  if (profile === "gmail") return GMAIL_EXT_KEYS
  if (profile === "outlook") return OUTLOOK_EXT_KEYS
  if (profile === "vim") return VIM_EXT_KEYS
  return HERMEX_EXT_KEYS
}

function isTypingTarget(el: HTMLElement | null): boolean {
  return !!el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)
}

// readerShortcut maps a key press to a reading-view action under the shortcut
// mode and profile. A key typed into a field, a key with a modifier, and every
// key in the "off" mode map to nothing.
export function readerShortcut(
  e: { key: string; metaKey: boolean; ctrlKey: boolean; altKey: boolean; target: EventTarget | null },
  mode: string,
  profile = "hermex",
): ReaderAction | null {
  if (mode === "off" || isTypingTarget(e.target as HTMLElement | null)) return null
  if (e.metaKey || e.ctrlKey || e.altKey) return null
  const basic = profile === "vim" ? VIM_BASIC_KEYS : BASIC_KEYS
  const extended = mode === "extended" ? extendedKeysFor(profile)[e.key] : undefined
  return basic[e.key] ?? extended ?? null
}

// toDatetimeLocal converts an RFC3339 instant to the "YYYY-MM-DDTHH:mm" value a
// native datetime-local input expects, in the display zone the page shows times
// in, so the input and the page never disagree.
export function toDatetimeLocal(iso?: string): string {
  return zonedInputFromISO(iso)
}

// fromDatetimeLocal is toDatetimeLocal the other way round: the instant a
// datetime-local value means in the display zone.
export function fromDatetimeLocal(value: string): string {
  return zonedInputToISO(value)
}

const HOUR_MS = 60 * 60 * 1000

// proposeWindow prefills the propose-new-time inputs with the invite's window:
// its start (now when absent) and its end (an hour later when absent).
export function proposeWindow(invite: Pick<MeetingInvite, "start" | "end">): { start: string; end: string } {
  const s = invite.start ? new Date(invite.start) : new Date()
  const e = invite.end ? new Date(invite.end) : new Date(s.getTime() + HOUR_MS)
  return { start: toDatetimeLocal(s.toISOString()), end: toDatetimeLocal(e.toISOString()) }
}

// proposalRange turns the propose-new-time inputs into the instants sent to
// the organizer; an empty end means an hour after the start.
export function proposalRange(start: string, end: string): { start: string; end: string } {
  const s = new Date(fromDatetimeLocal(start))
  const e = end ? new Date(fromDatetimeLocal(end)) : new Date(s.getTime() + HOUR_MS)
  return { start: s.toISOString(), end: e.toISOString() }
}

// RESPONSE_TOAST_KEYS is the i18n key each answer to a meeting request confirms
// with: accept and tentative put the meeting on the calendar, decline takes it off.
export const RESPONSE_TOAST_KEYS: Record<MeetingResponse, string> = {
  accept: "emailDetail.addedToCalendar",
  tentative: "emailDetail.markedTentative",
  decline: "emailDetail.removedFromCalendar",
}

// ANSWER_WORDS names each answer in the keys of the lines that state it.
const ANSWER_WORDS: Record<MeetingResponse, string> = { accept: "Accepted", tentative: "Tentative", decline: "Declined" }

// answerNoteKey is the i18n key of the line that states an answer: the reader's
// own answer to a request, or the answer an attendee sent.
export function answerNoteKey(response: MeetingResponse, own: boolean): string {
  return `emailDetail.${own ? "you" : "they"}${ANSWER_WORDS[response]}`
}

// draftTitleKey is the i18n key of the answer dialog's title: the answer, or the
// answer with the new time it proposes.
export function draftTitleKey(response: MeetingResponse, propose: boolean): string {
  if (!propose) return `emailDetail.${response}`
  return response === "decline" ? "emailDetail.declineProposeNewTime" : "emailDetail.tentativeProposeNewTime"
}

// draftOptions turns the answer dialog into what the answer sends: it is sent,
// with the note when there is one and the proposed span when it proposes one.
export function draftOptions(comment: string, propose: boolean, start: string, end: string): RsvpOptions {
  const opts: RsvpOptions = { send: true }
  const note = comment.trim()
  if (note) opts.comment = note
  if (propose) {
    const range = proposalRange(start, end)
    opts.proposeStart = range.start
    opts.proposeEnd = range.end
  }
  return opts
}

// replySubject prefixes "Re: " once.
export function replySubject(subject: string): string {
  return subject.startsWith("Re: ") ? subject : `Re: ${subject}`
}

// senderInitials takes the first letter of up to two words of the sender name.
export function senderInitials(name: string): string {
  return name.split(" ").map((n) => n[0]).join("").slice(0, 2)
}
