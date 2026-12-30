import type { VaultEnvelope } from './smimeVault'
import { sharedSenderIdentity } from './senderIdentity'
import { passwordChangeFailure } from './passwordChange'
import type {
  ClientAssertionPayload,
  ClientRegistrationPayload,
  ServerCreationOptions,
  ServerRequestOptions,
} from './webauthn'

const API_URL = (typeof window !== 'undefined' ? window.location.origin : '') + '/api/v1'

// maxBulkExport mirrors the server cap on a single bulk EML export; the UI warns
// when a selection exceeds it rather than letting the overflow drop silently.
export const maxBulkExport = 200

// ownerQuery builds the optional `owner=` query fragment used to target a shared
// mailbox. `sep` is "?" when the URL has no query yet, otherwise "&". Returns ""
// when no owner is given (personal mailbox), so the same call serves both.
function ownerQuery(owner: string | undefined, sep: '?' | '&'): string {
  return owner ? `${sep}owner=${encodeURIComponent(owner)}` : ''
}

// queryString encodes the parameters that carry a value, in the given order. An
// absent value or an empty string is left out; a number is kept even when it is 0.
export function queryString(params: Record<string, string | number | undefined>): string {
  const out = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') out.set(key, String(value))
  }
  return out.toString()
}

// ============================================================================
// Type Definitions
// ============================================================================

// MeResponse is the session probe. A session that has cleared the password but
// not the second factor is authenticated and carries secondFactorRequired, and
// describes nothing else about the mailbox.
interface MeResponse {
  authenticated: boolean
  email?: string
  isAdmin?: boolean
  has_avatar?: boolean
  onboarded?: boolean
  timezone?: string
  locale?: string
  theme?: string
  show_welcome_banner?: boolean
  high_contrast?: boolean
  must_change_password?: boolean
  second_factor_required?: boolean
  has_totp?: boolean
  has_webauthn?: boolean
}

// UserPrefs are the interface preferences the admin panel shares: the theme ("" when
// never chosen), the language ("" to follow the browser) and the welcome banner.
export interface UserPrefs {
  theme: string
  locale: string
  show_welcome_banner: boolean
  high_contrast?: boolean
}

// SecondFactorStatus is the caller's own enrollment. pending marks a setup that
// was started and never confirmed, which gates nothing.
export interface SecondFactorStatus {
  enabled: boolean
  pending: boolean
  recoveryRemaining: number
  webauthnCount?: number
}

export interface WebAuthnCredentialInfo {
  id: number
  name: string
  rpId: string
  alg: number
  transports?: string[]
  backupEligible: boolean
  backupState: boolean
  createdAt: number
  lastUsedAt: number
}

// AppPasswordEntry is one per-client credential as it is listed. The secret is
// absent: it exists in the response that minted it and nowhere else.
export interface AppPasswordEntry {
  id: number
  name: string
  createdAt: number
  lastUsedAt: number
}

export interface OAuthConsentInfo {
  client_id: string
  client_name: string
  redirect_uri: string
  scopes: string[]
  state: string
  email: string
}

export interface OAuthGrantEntry {
  id: number
  client_id: string
  client_name: string
  scopes: string
  expires_at: number
  last_used_at: number
  created_at: number
}

export interface UserMCPSettings {
  endpoint: string
  enabled: boolean
  allow_send: boolean
  allow_shared: boolean
  allow_public_folders: boolean
  rate_limit_per_min: number
  max_token_ttl_days: number
  max_body_bytes: number
  available_scopes: string[]
}

export interface UserMCPTokenInfo {
  id: number
  user_id: number
  username: string
  name: string
  prefix: string
  scopes: string[]
  created_at: number
  expires_at: number
  last_used_at: number
}

export interface UserMCPAuditEvent {
  id: number
  occurred_at: number
  action: string
  outcome: string
  auth_method: string
  auth_token_name: string
  target_type: string
  target: string
  remote_ip: string
}

export interface SSOProviderSummary {
  slug: string
  name: string
  provider_type: string
  matched?: boolean
}

interface SSOProvidersResponse {
  providers: SSOProviderSummary[]
  password_login_disabled: boolean
}

interface LogoutResponse {
  ok?: boolean
  logout_url?: string
}

export interface Mail {
  id: string
  from: string // bare sender address
  fromName: string // sender display name ("" when unknown)
  to: string[] // bare recipient addresses
  toNames?: string[] // display name per recipient (same index, "" when unknown)
  cc?: string[] // bare Cc addresses
  ccNames?: string[] // display name per Cc recipient (same index, "" when unknown)
  bcc?: string[] // bare Bcc addresses; only the author's own copy (a draft) carries them
  subject: string
  body: string
  bodyType?: string // "html" or "text"; a "text" body must be escaped before it is rendered
  preview: string
  snippet?: string
  highlightTerms?: string[]
  date: string
  read: boolean
  starred: boolean
  folder: string
  hasAttachments: boolean
  size: number
  senderTrusted?: boolean // sender is on the safe-sender allowlist → load remote images automatically
  labels?: string[]
  attachments?: AttachmentInfo[]
  importance?: string // "low" | "normal" | "high"
  sensitivity?: string // "personal" | "private" | "confidential"
  smimeSigned?: boolean // message carries an S/MIME signature
  smimeEncrypted?: boolean // message was S/MIME encrypted (decrypted for display)
  smimeVerified?: boolean // the signature verified successfully
  smimeSignedBy?: string // the signer's address
  pgpSigned?: boolean // message carries an OpenPGP signature
  pgpEncrypted?: boolean // message was OpenPGP encrypted (decrypted for display)
  pgpVerified?: boolean // the OpenPGP signature verified successfully
  pgpSignedBy?: string // the OpenPGP signer's address
  pgpKeyFingerprint?: string // signing key fingerprint when present
  pgpInline?: boolean // message uses legacy inline OpenPGP instead of PGP/MIME
  followupStatus?: number // follow-up flag: 0 none, 1 complete, 2 flagged
  followupColor?: number // follow-up flag colour: 1..6 (purple..red)
  followupDue?: string // follow-up due date (RFC3339), empty when unset
  policyTag?: string // MRM retention policy tag GUID
  retentionDays?: number
  retentionDate?: string // computed retention expiry RFC3339
  archiveTag?: string // MRM archive move tag GUID
  archiveDate?: string // computed archive move date RFC3339
  annotatable?: boolean // the mail has a Message-ID a note can link to (detail read only)
  receiptRequested?: boolean // the reader is asked whether to send the pending read receipt (detail read only)
  auth?: MailAuth // SPF/DKIM/DMARC verdicts from our own Authentication-Results header
  unsubscribe?: MailUnsubscribeInfo // RFC 8058/2369 unsubscribe metadata when present
  privacy?: MailPrivacyInfo // Server-side image proxy and tracking pixel blocking summary
  structuredCards?: MailStructuredCards // Extracted schema.org JSON-LD / Microdata summary cards
  voting?: MailVotingInfo // Exchange voting buttons (PidLidVerbStream) metadata and summary
  irm?: MailIRM // Effective Information Rights Management license and watermark metadata
  sensitivityLabel?: MailSensitivity // Enterprise sensitivity label and watermark metadata
  external?: boolean
  becAlert?: string
  becReason?: string
  becTarget?: string
  becAction?: string
  creator?: string
  messageClass?: string
  canEdit?: boolean
  canDelete?: boolean
  canReply?: boolean
  etag?: string
  changeKey?: string
}

export interface MailAuth {
  dkim?: string
  dkimDomain?: string
  spf?: string
  dmarc?: string
  bimi?: string
}

interface MailBlockedTracker {
  domain?: string
  reason: string
}

export interface MailPrivacyInfo {
  enabled: boolean
  proxyActive: boolean
  autoLoadProxied: boolean
  proxiedImages: number
  blockedTrackers: number
  blockedDomains?: string[]
  trackers?: MailBlockedTracker[]
  strippedParams: number
  cleanedLinks: number
}

export type StructuredCardType = "flight" | "lodging" | "parcel" | "event" | "invoice"

interface StructuredCardField {
  key: string
  value: string
}

export interface StructuredCardAction {
  kind: string
  label?: string
  url: string
  domain: string
}

export interface StructuredCardCalendar {
  summary: string
  start: string
  end?: string
  location?: string
  description?: string
  allDay?: boolean
}

export interface StructuredCard {
  type: StructuredCardType
  source: string
  title: string
  subtitle?: string
  status?: string
  code?: string
  codeKey?: string
  fields?: StructuredCardField[]
  actions?: StructuredCardAction[]
  calendar?: StructuredCardCalendar
}

export interface MailStructuredCards {
  cards: StructuredCard[]
  authVerified: boolean
  allowExternalActions: boolean
}

export interface VotingOption {
  id: number
  label: string
  sendBehavior: number
  useUSHeaders?: boolean
}

interface VotingPreset {
  key: string
  options: string[]
}

export interface VotingPolicy {
  enabled: boolean
  allowCustomOptions: boolean
  allowExternalTNEF: boolean
  allowResponseComment: boolean
  maxOptions: number
  maxOptionLength: number
  maxCommentLength: number
  presets: VotingPreset[]
}

interface VotingOptionCount {
  id: number
  label: string
  count: number
  percent: number
}

interface VotingResponseItem {
  voterEmail: string
  optionId: number
  optionLabel: string
  comment?: string
  source?: string
  respondedAt: number
}

export interface VotingSummary {
  totalRecipients: number
  respondedCount: number
  pendingCount: number
  counts: VotingOptionCount[]
  responses: VotingResponseItem[]
  pending: string[]
}

export interface MailVotingInfo {
  options?: VotingOption[]
  sendBehavior?: 'auto' | 'prompt'
  response?: string
  responseSource?: string
  myVote?: VotingResponseItem
  canVote?: boolean
  isOrganizer?: boolean
  allowComment?: boolean
  maxCommentLength?: number
  summary?: VotingSummary
}

interface MailVoteResult {
  ok: boolean
  optionId: number
  optionLabel: string
  comment?: string
  respondedAt: number
}

export type PollVoteValue = "yes" | "if_needed" | "no"

export interface MeetingPollSlot {
  id: number
  poll_id: string
  start_at: number
  end_at: number
  hold_event_id: number
}

interface MeetingPollParticipant {
  id: number
  poll_id: string
  email: string
  name: string
  required: boolean
  voter_token?: string
  invited_at: number
}

export interface MeetingPollVote {
  id: number
  poll_id: string
  slot_id: number
  participant_id: number
  vote: PollVoteValue
  updated_at: number
}

export interface MeetingPoll {
  id: string
  token: string
  organizer_email: string
  title: string
  description: string
  location: string
  duration_minutes: number
  timezone: string
  status: "open" | "finalized" | "canceled"
  hold_slots: boolean
  auto_schedule: boolean
  allow_open_voting: boolean
  winning_slot_id: number
  final_event_id: number
  expires_at: number
  created_at: number
  updated_at: number
  slots: MeetingPollSlot[]
  participants: MeetingPollParticipant[]
  votes: MeetingPollVote[]
}

export interface MeetingPollListResponse {
  polls: MeetingPoll[]
  enabled: boolean
  allowExternalVoters: boolean
  allowOpenVoting: boolean
  allowCalendarHolds: boolean
  allowAutoSchedule: boolean
}

interface CreateMeetingPollInput {
  title: string
  description?: string
  location?: string
  durationMinutes: number
  timezone: string
  holdSlots: boolean
  autoSchedule: boolean
  allowOpenVoting: boolean
  sendEmails: boolean
  slots: { start: string; end: string }[]
  participants: { email: string; name?: string; required: boolean }[]
}

interface PublicPollSlotView {
  id: number
  startAt: number
  endAt: number
  yesCount: number
  ifNeededCount: number
  noCount: number
  myVote?: PollVoteValue
}

export interface PublicPollView {
  id: string
  title: string
  description: string
  location: string
  durationMinutes: number
  timezone: string
  status: string
  allowOpenVoting: boolean
  winningSlotId: number
  expiresAt: number
  organizerEmail: string
  voterEmail?: string
  voterName?: string
  needsIdentity: boolean
  slots: PublicPollSlotView[]
}

export interface MailUnsubscribeInfo {
  key: string
  listId?: string
  listName?: string
  senderEmail?: string
  method?: 'one_click' | 'mailto' | 'http_link' | string
  oneClickAvailable: boolean
  dkimVerified: boolean
  dkimDomain?: string
  hasMailto: boolean
  webUrl?: string
  status: 'active' | 'unsubscribed' | 'manual_required' | 'failed' | string
  unsubscribedAt?: number
  unsubscribedMethod?: string
  lastError?: string
}

export interface SubscriptionItem {
  key: string
  listId?: string
  listName?: string
  senderEmail: string
  senderName?: string
  messageCount: number
  unreadCount: number
  firstSeen: string
  lastSeen: string
  frequencyPerWeek: number
  recentSubjects: string[]
  latestMessageId: string
  method?: 'one_click' | 'mailto' | 'http_link' | string
  oneClickAvailable: boolean
  dkimVerified: boolean
  dkimDomain?: string
  hasMailto: boolean
  webUrl?: string
  status: 'active' | 'unsubscribed' | 'manual_required' | 'failed' | string
  unsubscribedAt?: number
  unsubscribedMethod?: string
  lastError?: string
  blocked: boolean
}

interface SubscriptionsResponse {
  enabled: boolean
  requireDkim: boolean
  items: SubscriptionItem[]
  summary: {
    totalSenders: number
    totalMessages: number
    oneClickReady: number
    unsubscribed: number
  }
}

interface UnsubscribeRequest {
  key?: string
  messageId?: string
  archiveExisting?: boolean
  deleteExisting?: boolean
  blockSender?: boolean
  includeArchive?: boolean
  includeSpam?: boolean
}

interface UnsubscribeResult {
  ok: boolean
  key: string
  status: string
  method: string
  webUrl?: string
  archivedCount: number
  deletedCount: number
  senderBlocked: boolean
  unsubscribedAt?: number
  fallbackMailto?: boolean
  fallbackWebUrl?: string
  error?: string
}

interface SubscriptionBulkResult {
  ok: boolean
  action: string
  affectedMessages: number
  affectedSenders: number
  blockedSenders: number
}

export type MaskedEmailState = 'pending' | 'enabled' | 'disabled' | 'deleted'

export interface MaskedEmailItem {
  id: string
  user_id: number
  username: string
  domain_id: number
  email: string
  state: MaskedEmailState
  for_domain: string
  description: string
  url: string
  created_by: string
  message_count: number
  last_message_at: number
  created_at: number
  updated_at: number
  deleted_at: number
}

interface MaskedEmailsResponse {
  enabled: boolean
  maxPerUser: number
  used: number
  defaultFormat: 'words' | 'alnum'
  allowCustomPrefix: boolean
  domains: string[]
  items: MaskedEmailItem[]
}

export interface AliasItem {
  id: number
  alias: string
  expiresAt: number
}

export interface AliasRequestItem {
  id: number
  alias: string
  reason: string
  status: string
  durationDays: number
  decisionNote: string
  errorText: string
  createdAt: number
  expiresAt: number
  decidedAt: number
}

interface AliasRequestsResponse {
  enabled: boolean
  allowTemporary: boolean
  maxPendingPerUser: number
  maxTemporaryDays: number
  domains: string[]
  aliases: AliasItem[]
  requests: AliasRequestItem[]
}

interface AliasRequestCreateInput {
  alias: string
  reason: string
  durationDays: number
}

interface MaskedEmailCreateInput {
  domain?: string
  prefix?: string
  format?: 'words' | 'alnum'
  state?: 'pending' | 'enabled'
  for_domain?: string
  description?: string
  url?: string
}

interface MaskedEmailUpdateInput {
  state?: MaskedEmailState
  for_domain?: string
  description?: string
  url?: string
}

export interface CentralSignaturePreview {
  matched: boolean
  direction: 'internal' | 'external'
  template_id?: number
  template_name?: string
  suppress_personal?: boolean
  signature_html?: string
  signature_text?: string
  combined_html?: string
  combined_text?: string
  has_photo?: boolean
}

export interface MailMergeSettings {
  enabled: boolean
  max_recipients_per_job: number
  max_jobs_per_day: number
  send_delay_ms: number
  allow_external: boolean
}

export interface MailMergeSource {
  type: 'contact_group' | 'mlist'
  id: string
  label: string
  members: number
}

interface MailMergePreviewRow {
  email: string
  renderedSubject: string
  renderedBody: string
  missingVars?: string[]
}

export interface MailMergePreviewResponse {
  headers: string[]
  emailCol: string
  totalValid: number
  errors?: Array<{ row: number; reason: string }>
  samples: MailMergePreviewRow[]
}

interface MailMergeRecipient {
  id: number
  row_index: number
  recipient_email: string
  status: string
  rendered_subject?: string
  error_msg?: string
  sent_at?: number
}

export interface MailMergeJob {
  id: string
  from_addr: string
  source_type: string
  source_label: string
  subject_template: string
  is_html: boolean
  save_sent_copy: boolean
  status: string
  total_count: number
  sent_count: number
  failed_count: number
  skipped_count: number
  last_error?: string
  created_at: number
  completed_at: number
  recipients?: MailMergeRecipient[]
}

export interface MailMergePayload {
  sourceType: 'csv' | 'contact_group' | 'mlist'
  sourceId?: string
  csv?: string
  from?: string
  subjectTemplate: string
  bodyTemplate: string
  isHtml: boolean
  saveSentCopy: boolean
}

/** RecoverableItem is one message in a folder's Recoverable Items dumpster. */
export interface RecoverableItem {
  id: string
  subject: string
  from: string
  date: string
  deletedOn: string
  size: number
}

/** PublicFolder is one organization public folder the caller may read or manage. */
export interface PublicFolder {
  id: number
  parent_id?: number | null
  name: string
  email?: string
  total: number
  unread: number
  rights?: number
  can_post: boolean
  can_create_subfolder?: boolean
  can_manage_acl?: boolean
  can_edit_any?: boolean
  can_delete_any?: boolean
  can_edit_owned?: boolean
  can_delete_owned?: boolean
}

export interface PublicACLEntry {
  member_id: number
  grantee: string
  rights: number
  is_default: boolean
}

interface PublicFolderACLResponse {
  fid: number
  is_owner: boolean
  acl: PublicACLEntry[]
}

interface PublicPostPayload {
  subject: string
  body: string
  is_html?: boolean
  body_type?: 'html' | 'text'
  attachments?: MailAttachment[]
  reply_to_uid?: number
  expectedEtag?: string
  expectedChangeKey?: string
}

interface MovePublicMessagePayload {
  target_type: 'public' | 'mailbox'
  target_folder_id?: number
  target_mailbox_folder?: string
  copy: boolean
}

export interface MailAttachment {
  filename: string
  contentType: string
  content: string // base64-encoded file bytes
}

// RecallResult summarizes a recall attempt: how many recipient copies were
// pulled, the total recipients tried, and the per-recipient outcome
// ("recalled" | "read" | "unavailable").
interface RecallResult {
  id: string
  recalled: number
  total: number
  results: { recipient: string; status: 'recalled' | 'read' | 'unavailable' }[]
}

// AttachmentInfo describes a received message's attachment (metadata only).
// The bytes are fetched on demand by index.
export interface AttachmentInfo {
  filename: string
  contentType: string
  size: number
  index: number
}

interface SendMailRequest {
  to: string[]
  cc?: string[]
  bcc?: string[]
  subject: string
  body: string
  from?: string // Sender identity for send-as or send-on-behalf
  attachments?: MailAttachment[]
  requestReadReceipt?: boolean // ask the recipient's client for a read receipt
  requestDeliveryReceipt?: boolean // ask the transport for a delivery report
  signMessage?: boolean // Sign the outgoing message (S/MIME or OpenPGP)
  encryptMessage?: boolean // Encrypt the outgoing message (S/MIME or OpenPGP)
  cryptoProtocol?: 'smime' | 'openpgp' // Signing/encryption protocol selector (default smime)
  attachPublicKey?: boolean // Attach caller public OpenPGP key (.asc) in server mode
  importance?: string // "low" | "normal" | "high"
  sensitivity?: string // "personal" | "private" | "confidential"
  // sendAt, when a future absolute RFC3339 instant, defers delivery: the server
  // releases the message at that time instead of sending now.
  sendAt?: string
  // is_html, when true, indicates the body is an HTML document to be sent
  // with Content-Type: text/html. When false or absent, body is sent as text/plain.
  is_html?: boolean
  // draftId names the draft the message was composed from; the server removes
  // it once the message is sent or scheduled.
  draftId?: string
  dlpOverride?: boolean
  dlpOverrideReason?: string
  votingOptions?: string[]
  votingSendBehavior?: 'auto' | 'prompt'
  irmTemplateId?: string
  sensitivityLabelId?: string
  attachmentLabels?: string[]
  sourceMessageId?: string
  responseAction?: 'reply' | 'reply_all' | 'forward'
}

export interface MailIRM {
  protected: boolean
  templateId: string
  templateName: string
  templateDescription?: string
  editAllowed: boolean
  replyAllowed: boolean
  replyAllAllowed: boolean
  forwardAllowed: boolean
  modifyRecipientsAllowed: boolean
  extractAllowed: boolean
  printAllowed: boolean
  exportAllowed: boolean
  programmaticAccessAllowed: boolean
  isOwner: boolean
  contentOwner: string
  contentExpiryDate?: string
  expired: boolean
  watermarkEnabled: boolean
  watermarkText?: string
  watermarkOpacity: number
}

export interface MailSensitivity {
  labelId: string
  name: string
  description?: string
  level: number
  color: string
  externalPolicy: string
  autoEncryptMode: string
  watermarkEnabled: boolean
  watermarkText?: string
  watermarkOpacity: number
}

export interface SensitivityLabelItem {
  labelId: string
  name: string
  description?: string
  level: number
  color: string
  mapiSensitivity: number
  irmTemplateId?: string
  autoEncryptMode: string
  watermarkEnabled: boolean
  externalPolicy: string
  isBuiltin?: boolean
}

interface SensitivityLabelsResponse {
  enabled: boolean
  requireLabel: boolean
  defaultLabelId?: string
  autoEncryptEnabled: boolean
  labels: SensitivityLabelItem[]
}

export interface SensitivityClassifyResult {
  enabled: boolean
  action: "" | "apply" | "recommend"
  appliedLabel?: MailSensitivity
  recommendedLabel?: MailSensitivity
  ruleName?: string
  policyTip?: string
  matches: Array<{ type: string; source: string; masked_preview: string; count: number }>
}

export interface IRMTemplateItem {
  templateId: string
  name: string
  description?: string
  editAllowed: boolean
  replyAllowed: boolean
  replyAllAllowed: boolean
  forwardAllowed: boolean
  modifyRecipientsAllowed: boolean
  extractAllowed: boolean
  printAllowed: boolean
  exportAllowed: boolean
  programmaticAccessAllowed: boolean
  contentExpiryDays: number
  watermarkEnabled: boolean
  isBuiltin?: boolean
}

interface IRMTemplatesResponse {
  enabled: boolean
  watermarkEnabled: boolean
  templates: IRMTemplateItem[]
}

interface DLPCheckMatch {
  type: string
  source: string
  masked_preview: string
  count: number
}

interface DLPCheckFinding {
  rule_id: number
  rule_name: string
  action: 'block' | 'warn' | 'moderate' | 'audit'
  policy_tip?: string
  allow_override: boolean
  matches: DLPCheckMatch[]
  total_matches: number
}

export interface DLPCheckResult {
  decision: '' | 'block' | 'warn' | 'moderate' | 'audit'
  allow_override: boolean
  findings: DLPCheckFinding[]
}

// ScheduledMailItem is one pending/failed "send later" message in the Scheduled view.
export interface ScheduledMailItem {
  id: string
  to: string[]
  subject: string
  sendAt: string // absolute RFC3339 (UTC)
  status: string // pending | sending | failed
  error?: string
}

export interface CalendarEvent {
  uid: string
  calendarId?: string // which calendar the event belongs to ("calendar" = default)
  summary: string
  description?: string
  location?: string
  start: string // RFC3339, or YYYY-MM-DD when allDay
  end?: string
  allDay?: boolean
  organizer?: string
  attendees?: string[]
  optionalAttendees?: string[] // OPT-PARTICIPANT attendees (required/optional distinction)
  recurrence?: string // raw RRULE value, e.g. "FREQ=WEEKLY"
  timezone?: string // IANA zone anchoring civil start/end (recurrence DST safety)
  exDates?: string[] // RFC3339 or YYYY-MM-DD excluded recurring occurrences
  reminderMinutes?: number // reminder lead time in minutes (VALARM); absent/0 = none
  busyStatus?: number // PidLidBusyStatus: 0=free, 1=tentative, 2=busy, 3=oof, 4=working elsewhere
  sensitivity?: number // PR_SENSITIVITY: 0=normal, 2=private, 3=confidential
  sensitivityLabelId?: string // Enterprise sensitivity label UUID
  categories?: string[] // PidNameKeywords, the shared category list
  tracking?: { email: string; response: number }[] // per-attendee PidLidResponseStatus: 0=none, 2=tentative, 3=accepted, 4=declined
  // Set on the rows a windowed listing expands a series into: the instance's
  // generated instant (its RECURRENCE-ID) and the series' own first span.
  occurrence?: string
  seriesStart?: string
  seriesEnd?: string
  // Read-only: the organizer cancelled the meeting, or this instance of it. It
  // stays in the calendar, occupying no time, until the user removes it.
  canceled?: boolean
  readOnly?: boolean
  subscriptionId?: number
  color?: string
  etag?: string
  changeKey?: string
  expectedEtag?: string
  expectedChangeKey?: string
}

interface SeriesConflictItem {
  start: string
  end: string
}

export interface SeriesTargetConflict {
  target: string
  status: string
  totalChecked: number
  acceptedCount: number
  conflictCount: number
  conflictPercent: number
  conflicts: SeriesConflictItem[]
}

interface SeriesConflictsResponse {
  horizonDays: number
  results: SeriesTargetConflict[]
}

interface TimezonePreviewParticipantResult {
  email?: string
  timezone: string
  localStart: string
  localEnd: string
  offset: string
  tzAbbr: string
  shiftMinutes?: number
}

interface TimezonePreviewOccurrence {
  startUtc: string
  endUtc: string
  hasDstShift: boolean
  participants: TimezonePreviewParticipantResult[]
}

export interface TimezonePreviewResponse {
  baseTimezone: string
  dstShifts: number
  occurrences: TimezonePreviewOccurrence[]
}

type CalendarEventInput = Omit<CalendarEvent, "uid"> & { uid?: string }

// Reminder is one due reminder the server computed (appointment or task); the
// popup lists these and snoozes/dismisses them by id.
export interface Reminder {
  id: string
  subject: string
  type: "appointment" | "task" | "mail" // which view to open
  dueTime: string // RFC3339, when the reminder fired
  start?: string // the appointment/task start
}

export interface Calendar {
  id: string
  name: string
  description?: string
  color?: string
  isDefault?: boolean
}

type CalendarInput = Pick<Calendar, "name" | "description" | "color">

export interface Room {
  email: string
  name: string
  capacity?: number
  displayType?: number
  slug?: string
  kioskEnabled?: boolean
  locationLabel?: string
  floor?: string
  building?: string
  amenities?: string[]
  linkedEquipment?: string[]
}

export interface RoomDisplayMeeting {
  eventId?: number
  icalUid: string
  start: string
  end: string
  subject: string
  organizerName?: string
  organizerEmail?: string
  isPrivate?: boolean
  isRecurring?: boolean
  checkedIn?: boolean
  status?: string
}

export interface RoomDisplayState {
  roomEmail: string
  roomName: string
  slug: string
  capacity: number
  locationLabel?: string
  floor?: string
  building?: string
  amenities: string[]
  linkedEquipment: string[]
  timezone: string
  serverTime: string
  status: 'free' | 'checkin_open' | 'busy'
  pinRequired: boolean
  checkinRequired: boolean
  checkinOpenMinutes: number
  autoReleaseMinutes: number
  allowServiceRequests: boolean
  canCheckIn: boolean
  canEndEarly: boolean
  releaseDeadline?: string
  bookNowDurations: number[]
  current?: RoomDisplayMeeting
  next?: RoomDisplayMeeting
  upcoming: RoomDisplayMeeting[]
}

export interface CateringCatalogItem {
  id: number
  domain_id: number
  name: string
  category: string
  unit: string
  description: string
  default_notify_email: string
  active: boolean
  sort_order: number
}

interface RoomServiceRequest {
  id: number
  room_email: string
  event_uid: string
  ical_uid: string
  occurrence_start: number
  occurrence_end: number
  requester_email: string
  request_type: 'catering' | 'equipment'
  catering_item_id: number
  item_name: string
  equipment_email: string
  quantity: number
  notes: string
  status: string
  created_at: number
}

interface BusyInterval {
  start: string // RFC3339 UTC
  end: string // RFC3339 UTC
  status?: number
  busyType?: 'free' | 'tentative' | 'busy' | 'oof' | string
  subject?: string
  location?: string
}

export interface WorkingHoursInfo {
  timezone: string
  startMinute: number
  endMinute: number
  workDays: number[]
}

export interface UserFreeBusy {
  user: string
  status?: 'ok' | 'denied' | 'not_found' | 'error' | string
  federated?: boolean
  busy: BusyInterval[]
  workingHours?: WorkingHoursInfo
}

export interface TimeSuggestion {
  start: string
  end: string
  score: number
  allFree: boolean
  withinWorkHours: boolean
  availableCount: number
  totalCount: number
  conflicts: string[]
  outsideWorkHours: string[]
}

export type CalendarImportMode = 'skip' | 'update' | 'duplicate'

interface CalendarImportItem {
  uid: string
  summary: string
  start?: string
  end?: string
  action: string
  reason?: string
}

export interface CalendarImportResult {
  dryRun: boolean
  total: number
  created: number
  updated: number
  skipped: number
  items: CalendarImportItem[]
}

export interface CalendarSubscription {
  id: number
  name: string
  url: string
  color: string
  enabled: boolean
  refreshIntervalSec: number
  lastSyncAt: number
  nextSyncAt: number
  lastStatus: string
  lastError: string
  eventCount: number
}

export interface HolidayPack {
  code: string
  name: string
  nativeName: string
  timezone: string
  color: string
  defaultColor: string
  source: 'builtin' | 'custom'
  subscribed: boolean
  isDefault: boolean
  hasOverride: boolean
  eventCount: number
  caldavPath: string
  icsUrl: string
}

export interface CalendarPublicLink {
  id: number
  calendarId: string
  label: string
  token: string
  webUrl: string
  icsUrl: string
  detailLevel: 'availability' | 'limited' | 'full'
  enabled: boolean
  expiresAt: number
  lastAccessedAt: number
  accessCount: number
  createdAt: number
}

interface PublicCalendarEvent {
  uid?: string
  subject?: string
  location?: string
  description?: string
  start: string
  end: string
  allDay: boolean
  busyStatus: string
  isPrivate?: boolean
  isRecurring?: boolean
}

export interface PublicCalendarResponse {
  label: string
  calendarName: string
  timezone: string
  detailLevel: 'availability' | 'limited' | 'full'
  icsUrl: string
  events: PublicCalendarEvent[]
}

export interface Task {
  uid: string
  summary: string
  description?: string
  start?: string // YYYY-MM-DD (task start date)
  due?: string // RFC3339 or YYYY-MM-DD
  status?: number // 0 not started, 1 in progress, 2 complete, 3 waiting, 4 deferred
  percent?: number // 0..100
  priority?: number // 0=low, 1=normal, 2=high (PR_IMPORTANCE)
  reminder?: boolean // PidLidReminderSet
  categories?: string[]
  recurrence?: string // RRULE (FREQ=DAILY/WEEKLY/MONTHLY/YEARLY;INTERVAL=N;COUNT=K)
  owner?: string // PidLidTaskOwner (current keeper), "" when unassigned
  assigner?: string // PidLidTaskAssigner (last assigner)
  acceptState?: number // PidLidTaskAcceptanceState: 0 not assigned/1 unknown/2 accepted/3 rejected
  completed: boolean
  etag?: string
  changeKey?: string
  expectedEtag?: string
  expectedChangeKey?: string
}

export type TaskInput = Omit<Task, "uid"> & { uid?: string }

export interface Note {
  id: string
  title: string
  body: string
  color?: number // PidLidNoteColor: 0 blue, 1 green, 2 pink, 3 yellow, 4 white
  created?: string
  updated?: string
  // linkedMessageId is the Message-ID of the mail this note annotates, so the note
  // stays with the mail when it is filed elsewhere. Absent on a free-standing note.
  linkedMessageId?: string
}

type NoteInput = { title: string; body: string; color?: number; linkedMessageId?: string }

// CalendarSettings is the DB-backed calendar display + defaults (per-user).
export interface CalendarSettings {
  firstDayOfWeek: number
  resolution: number
  workDayStart: number
  workDayEnd: number
  showNonWorkingHours: boolean
  workDays: number[] // 0=Sun..6=Sat
  defaultDuration: number // minutes
  defaultReminder: number // minutes (0 = none)
}

// MailListColumns is the per-user message-list column visibility (reference
// MailGridColumnModel). Sender/subject/date always show, so only the optional
// columns are toggleable.
export interface MailListColumns {
  preview: boolean // subject-line snippet ("- preview text")
  attachment: boolean // paperclip icon when the message has attachments
  importance: boolean // high/low importance marker
  categories: boolean // category/label badges
  size: boolean // message size column
  flag: boolean // follow-up flag marker
}

// AppearanceSettings is the DB-backed display settings (theme, language,
// date/time format, name order, unread/widget-panel toggles).
export interface AppearanceSettings {
  theme: string // "light" | "dark" | "system"
  language: string // "en" | "tr" | "system"
  dateFormat: string // "iso" | "dmy" | "mdy"
  timeFormat: string // "12" | "24"
  nameDisplay: string // "firstlast" | "lastfirst"
  showUnreadCounter: boolean
  unreadBorder: boolean
  hideWidgetPanel: boolean
  startupFolder: string
  autoCc: string
  shortcutMode: string // "off" | "basic" | "extended" keyboard-shortcut level
  shortcutProfile?: string // "hermex" | "gmail" | "outlook" | "vim" keybinding profile
  iconSet: string // "breeze" | "classic" icon style
  showItemData: boolean // developer tool: show the raw item-data button on a message
  filePreview: boolean // inline attachment preview (PDF + images) on a message
  pdfZoom: string // "auto" | "page-actual" | "page-width" inline-PDF zoom
  inboxNavMode?: string // "pagination" | "infinite" message-list navigation
  inboxPageSize?: number // rows per page/block (10..200)
  smartDarkMail?: boolean // smart dark-mode HTML email color adaptation (default true)
  mailListColumns?: MailListColumns // per-user message-list column visibility
  // previewMaxBytes is the operator's inline-preview cap, served with these
  // settings but owned by the server: it is read-only here and a PUT never
  // persists it. A larger attachment previews only when the reader asks.
  previewMaxBytes?: number
}

export interface Delegation {
  id: string
  owner: string
  grantee: string
  mailbox: string
  rights: string
  canSendAs: boolean
  canSendOnBehalf: boolean
  receiveCopiesOfMeetingMessages?: boolean
  viewPrivateItems?: boolean
  autoMap?: boolean
  createdAt: string
  expiresAt?: number
  reason?: string
}

interface DelegationInput {
  grantee: string
  rights: string[]
  canSendAs?: boolean
  canSendOnBehalf?: boolean
  receiveCopiesOfMeetingMessages?: boolean
  viewPrivateItems?: boolean
  autoMap?: boolean
  expiresAt?: number
  reason?: string
}

export interface ForwardSettings {
  available: boolean
  forwardType: number
  destination: string
  expiresAt: number
  note: string
  allowSelfForward: boolean
  allowExternalForward: boolean
  requireExpiryExternal: boolean
  maxForwardDays: number
}

interface ForwardSettingsInput {
  forwardType: number
  destination: string
  expiresAt: number
  note: string
}

export interface DelegateSettingsUpdate {
  deliverMeetingRequests?: string
  grantee?: string
  receiveCopiesOfMeetingMessages?: boolean
  viewPrivateItems?: boolean
  autoMap?: boolean
}

export interface SentCopySettings {
  forSendAs: boolean
  forSendOnBehalf: boolean
  // exclusive makes this mailbox's copy the only one: the sender keeps none.
  exclusive: boolean
}

// ACL entry for folder sharing. Rights is the raw MS-OXCPERM PidTagMemberRights
// (Frights) bitfield the server stores, carried verbatim so a stored grant
// round-trips back to its named profile without a lossy letters conversion.
export interface ACLEntry {
  Grantee: string
  Rights: number
}

// MS-OXCPERM Frights bits ([MS-OXCPERM] 2.2.7), matching internal/mapi/permission.go.
const FRIGHTS = {
  ReadAny: 0x0001,
  Create: 0x0002,
  EditOwned: 0x0008,
  DeleteOwned: 0x0010,
  EditAny: 0x0020,
  DeleteAny: 0x0040,
  CreateSubfolder: 0x0080,
  Owner: 0x0100,
  Contact: 0x0200,
  Visible: 0x0400,
  FreeBusySimple: 0x0800,
  FreeBusyDetailed: 0x1000,
} as const

// The individual rights the permission grid exposes as checkboxes, in the order
// Outlook shows them. Free/busy and contact bits are folded into the named
// profiles rather than toggled here.
export const FOLDER_RIGHTS = [
  { key: "ReadAny", bit: FRIGHTS.ReadAny },
  { key: "Create", bit: FRIGHTS.Create },
  { key: "EditOwned", bit: FRIGHTS.EditOwned },
  { key: "EditAny", bit: FRIGHTS.EditAny },
  { key: "DeleteOwned", bit: FRIGHTS.DeleteOwned },
  { key: "DeleteAny", bit: FRIGHTS.DeleteAny },
  { key: "CreateSubfolder", bit: FRIGHTS.CreateSubfolder },
  { key: "Owner", bit: FRIGHTS.Owner },
  { key: "Visible", bit: FRIGHTS.Visible },
] as const

// The canonical Outlook permission profiles ([MS-OXCPERM] role table), each a
// fixed union of Frights bits identical to the mapi.Rights* presets. A stored
// grant matching none of these reads as "custom".
const R = FRIGHTS
export const FOLDER_PROFILES = [
  { value: "owner", rights: R.ReadAny | R.Create | R.EditOwned | R.DeleteOwned | R.EditAny | R.DeleteAny | R.CreateSubfolder | R.Owner | R.Visible },
  { value: "publishingEditor", rights: R.ReadAny | R.Visible | R.Create | R.DeleteOwned | R.EditOwned | R.EditAny | R.DeleteAny | R.CreateSubfolder },
  { value: "editor", rights: R.ReadAny | R.Visible | R.Create | R.DeleteOwned | R.EditOwned | R.EditAny | R.DeleteAny },
  { value: "publishingAuthor", rights: R.ReadAny | R.Visible | R.Create | R.DeleteOwned | R.EditOwned | R.CreateSubfolder },
  { value: "author", rights: R.ReadAny | R.Visible | R.Create | R.DeleteOwned | R.EditOwned },
  { value: "noneditingAuthor", rights: R.ReadAny | R.Visible | R.Create | R.DeleteOwned },
  { value: "reviewer", rights: R.ReadAny | R.Visible },
  { value: "contributor", rights: R.Visible | R.Create },
  { value: "none", rights: 0 },
] as const

export type FolderProfile = typeof FOLDER_PROFILES[number]["value"] | "custom"

// rightsToProfile names the profile whose bitmask exactly matches, else "custom".
export function rightsToProfile(rights: number): FolderProfile {
  const found = FOLDER_PROFILES.find(p => p.rights === rights)
  return found?.value ?? "custom"
}

// profileToRights resolves a named profile to its Frights bitmask ("custom"
// keeps the caller's current bits, so it returns undefined here).
export function profileToRights(profile: FolderProfile): number | undefined {
  return FOLDER_PROFILES.find(p => p.value === profile)?.rights
}

export interface SMIMECertInfo {
  subject: string
  issuer: string
  notBefore: string
  notAfter: string
  serialNumber: string
  fingerprint: string
  hasPrivateKey?: boolean
  mode?: string // "browser" | "server"
  hasVault?: boolean
}

interface SMIMELifecycleCert {
  id: number
  username: string
  profile_id: number
  status: string
  subject?: string
  issuer?: string
  serial_number?: string
  fingerprint_sha256?: string
  not_before: number
  not_after: number
  last_error?: string
  last_attempt_at: number
  renewed_at: number
}

export interface SMIMELifecycleStatus {
  enabled: boolean
  hasProfile: boolean
  hasCert?: boolean
  profile?: {
    id: number
    name: string
    protocol: string
    autoEnroll: boolean
    autoRenew: boolean
    renewBeforeDays: number
    keyAlgorithm: string
    keyUsageMode: string
  }
  cert?: SMIMELifecycleCert
}

interface OpenPGPKeyMeta {
  fingerprint: string
  keyId: string
  algorithm: string
  bits: number
  userIds: string[]
  emails: string[]
  createdAt: string
  expiresAt?: string
  revoked: boolean
  primaryKeyType?: string
}

export interface OpenPGPKeyInfo extends OpenPGPKeyMeta {
  mode: 'browser' | 'server'
  hasVault: boolean
  hasRevocation: boolean
  publicKey: string
  wkdUrl?: string
  autocryptEnabled?: boolean
  preferEncrypt?: 'nopreference' | 'mutual'
}

export interface AutocryptPeer {
  addr: string
  preferEncrypt: 'nopreference' | 'mutual'
  autocryptTimestamp?: number
  lastSeen?: number
  gossipTimestamp?: number
  hasDirectKey: boolean
  hasGossipKey: boolean
  fingerprint?: string
}

interface AutocryptRecommendResponse {
  recommendation: 'disable' | 'discourage' | 'available' | 'encrypt'
  preferEncrypt: 'nopreference' | 'mutual'
  recipients: Array<{
    addr: string
    preferEncrypt: string
    hasDirectKey: boolean
    hasGossipKey: boolean
    hasFallbackKey: boolean
  }>
}

export interface OpenPGPKeyringEntry {
  address: string
  publicKey: string
  info: OpenPGPKeyMeta
}

export interface DirectoryEntry {
  email: string
  name: string
  office?: string
  department?: string
  title?: string
  company?: string
  photo?: string // avatar endpoint URL when the user has a profile photo
}

export interface HABMember {
  email: string
  display_name: string
  title?: string
  department?: string
  office?: string
  seniority_index: number
}

export interface HABTreeNode {
  id: number
  name: string
  email?: string
  description?: string
  seniority_index: number
  auto_department?: string
  members: HABMember[]
  children: HABTreeNode[]
}

export interface OrgChartNode {
  email: string
  display_name: string
  title?: string
  department?: string
  manager_email?: string
  seniority_index: number
  reports: OrgChartNode[]
}

export interface HABDirectory {
  departments: HABTreeNode[]
  org_chart: OrgChartNode[]
}

// UserProfile is the caller's own editable directory profile.
interface UserProfile {
  email?: string
  email2?: string
  email3?: string
  display_name?: string
  phonetic_display_name?: string
  title?: string
  department?: string
  office?: string
  phone?: string
  timezone?: string
  locale?: string
  onboarded?: boolean
  // Read-only storage usage and graduated quota thresholds (absolute bytes,
  // 0 = disabled/unlimited). Surfaced by GET /profile for the storage gauge;
  // never writable through updateProfile.
  quota_used?: number
  quota_limit?: number
  quota_warn?: number
  quota_prohibit_send?: number
  quota_prohibit_receive?: number
  quota_percent?: number
  quota_thresholds?: number[]
  quota_warning_tier?: number
}

export interface SignatureEntry {
  name: string
  body: string
  is_html: boolean
  ord: number
}

export interface TemplateAttachment {
  id: number
  canned_id: number
  filename: string
  content_type: string
  size_bytes: number
  sha256?: string
}

export interface TemplateEntry {
  id?: number
  name: string
  category?: string
  shortcut?: string
  subject: string
  body: string
  is_html: boolean
  scope?: 'personal' | 'team' | 'domain'
  owner_email?: string
  editable?: boolean
  default_to?: string[]
  default_cc?: string[]
  default_bcc?: string[]
  workspace_ids?: string[]
  attachments?: TemplateAttachment[]
  originalName?: string
}

export interface SnoozedMailItem {
  id: string
  from: string
  fromName: string
  subject: string
  preview: string
  date: string
  snoozeUntil: string
  origFolder: string
  read: boolean
  starred: boolean
  hasAttachments: boolean
  size: number
  labels?: string[]
}

export interface Category {
  name: string
  color: string
  color_index?: number
  keyboard_shortcut?: number
  guid?: string
}

export type QuickStepActionType =
  | 'move'
  | 'copy'
  | 'mark_read'
  | 'mark_unread'
  | 'flag'
  | 'clear_flag'
  | 'categorize'
  | 'delete'
  | 'archive'
  | 'reply'
  | 'forward'

export interface QuickStepAction {
  type: QuickStepActionType
  folder_entry_id_hex?: string
  folder_slug?: string
  categories?: string[]
  flag_status?: number
  recipients?: string[]
  subject?: string
  body?: string
}

export interface QuickStep {
  id: number
  name: string
  tooltip?: string
  icon?: string
  ordinal: number
  shortcut?: number
  version?: string
  actions: QuickStepAction[]
}

interface QuickStepRunResult {
  processed: number
  moved_to?: string
  draft_id?: string
}

/** RecipientRule is one personal allow/block rule the MTA applies at delivery. */
export interface RecipientRule {
  pattern: string
  action: 'allow' | 'block'
}

/** MeetingResponse is an attendee's answer to a meeting request. */
export type MeetingResponse = 'accept' | 'tentative' | 'decline'

/**
 * MeetingInvite is what the reader shows about a message carrying a calendar
 * part. kind is absent for a calendar part that is not a meeting message, such
 * as an event shared as an attachment.
 */
export interface MeetingInvite {
  isInvite: boolean
  kind?: 'request' | 'response' | 'counter' | 'cancellation'
  uid?: string
  summary?: string
  start?: string
  end?: string
  location?: string
  organizer?: string
  /** The answer the mailbox gave to a request, or the answer a response carries. */
  response?: MeetingResponse
  responseRequested?: boolean
  /** The mailbox organizes the meeting a request is for: nothing to answer. */
  isOrganizer?: boolean
  proposedStart?: string
  proposedEnd?: string
  /** A cancellation whose meeting is still on the calendar, marked canceled. */
  removable?: boolean
}

/**
 * RsvpOptions are the choices that go with an answer: whether the organizer is
 * sent it, the note that goes with it, and a new time it proposes.
 */
export interface RsvpOptions {
  send: boolean
  comment?: string
  proposeStart?: string
  proposeEnd?: string
}

interface AuthLoginRequest {
  email: string
  password: string
}

interface AuthLoginResponse {
  expiresIn?: number
}

// Filter mirrors the backend /api/v1/filters contract
// (internal/api/filters.go EmailFilter): camelCase JSON keys.
export interface Filter {
  id: string
  name: string
  enabled: boolean
  matchAll: boolean
  conditions: FilterCondition[]
  // exceptions narrow the rule: it does NOT fire if any exception matches.
  exceptions?: FilterCondition[]
  actions: FilterAction[]
  priority: number
}

// FilterField mirrors semcore.RuleConditionKind.
type FilterField =
  | 'from'
  | 'to'
  | 'cc'
  | 'subject'
  | 'body'
  | 'header'
  | 'size'
  | 'flag'
  | 'address'
  | 'importance'
  | 'sensitivity'
  | 'oof'

// FilterOperator mirrors semcore.RuleMatchType.
type FilterOperator = 'contains' | 'equals' | 'startsWith' | 'endsWith' | 'matches'

export interface FilterCondition {
  field: FilterField
  operator: FilterOperator
  value: string
  headerName?: string
}

// FilterActionType mirrors semcore.RuleActionKind.String(). The full vocabulary
// is represented so rules created in Outlook/admin round-trip without loss.
type FilterActionType =
  | 'moveToFolder'
  | 'copyToFolder'
  | 'delete'
  | 'markRead'
  | 'markImportant'
  | 'forward'
  | 'forwardAsAttachment'
  | 'redirect'
  | 'reject'
  | 'addHeader'
  | 'deleteHeader'
  | 'flag'
  | 'categorize'
  | 'stop'
  | 'vacation'

export interface FilterAction {
  type: FilterActionType
  target?: string
  forwardTo?: string
  message?: string
  headerName?: string
  headerValue?: string
  flagName?: string
  clearFlag?: boolean
}

// FilterInput is the create/update payload the backend accepts.
export interface FilterInput {
  name: string
  enabled?: boolean
  matchAll: boolean
  conditions: FilterCondition[]
  exceptions?: FilterCondition[]
  actions: FilterAction[]
}

// RwzImportResult is the JSON returned by POST /api/v1/filters/import: how many
// rules were created and what could not be represented (Outlook .rwz import).
interface RwzImportResult {
  imported: number
  skippedRules: number
  skippedElements: number
  notes?: string[]
}

export interface SieveScriptSummary {
  name: string
  isActive: boolean
  sizeBytes: number
  updatedAt: number
}

interface SieveScriptDetail extends SieveScriptSummary {
  script: string
}

export interface SieveScriptsResponse {
  scripts: SieveScriptSummary[]
  active: string
  ruleMode: string
  maxScripts: number
  maxScriptBytes: number
  capabilities: string[]
  minVacationSeconds?: number
  maxVacationSeconds?: number
  defaultImapsieveScript?: string
}

export interface CalendarAttachment {
  managedId: string
  filename: string
  mimeType: string
  size: number
  recurrenceId?: string
}

interface SieveValidationResult {
  valid: boolean
  error?: string
}

export interface RuleConversionWarning {
  code: string
  severity: 'info' | 'warning' | 'unsupported'
  line?: number
  ruleName?: string
  construct?: string
  message: string
}

interface ConvertedRuleSummary {
  name: string
  enabled: boolean
  stopProcessing?: boolean
  conditionCount: number
  actionCount: number
}

interface RulesToSieveRequest {
  scriptName?: string
  dryRun?: boolean
  activate?: boolean
  includeDisabled?: boolean
  strict?: boolean
}

export interface RulesToSieveResponse {
  script: string
  requires?: string[] | null
  scriptName: string
  ruleCount: number
  skippedCount: number
  applied: boolean
  activated: boolean
  warnings?: RuleConversionWarning[] | null
}

interface SieveToRulesRequest {
  script?: string
  scriptName?: string
  mode?: 'replace' | 'append'
  dryRun?: boolean
  strict?: boolean
  createMissingFolders?: boolean
  syncWebmailFilters?: boolean
  ruleNamePrefix?: string
}

export interface SieveToRulesResponse {
  sourceScript?: string
  mode: string
  rules?: ConvertedRuleSummary[] | null
  ruleCount: number
  applied: boolean
  webmailSynced: boolean
  warnings?: RuleConversionWarning[] | null
}

interface RuleConversionOutcome<T> {
  data: T
  strictBlocked: boolean
}

export interface RuleTestMatch {
  messageId: number
  subject: string
  from: string
  date: string
  actions: string[]
  targetFolder?: string
  wouldDiscard?: boolean
  runtimeError?: string
}

export interface RuleTestResponse {
  folder: string
  evaluated: number
  matched: number
  skipped: number
  matches: RuleTestMatch[]
}

interface FilterTestRequest {
  filter: FilterInput
  folder?: string
  limit?: number
}

interface SieveTestRequest {
  script: string
  folder?: string
  limit?: number
}

// MeetingSettings mirrors /api/v1/settings/meeting: whether answering a request
// files it away, and whether a delivered cancellation marks the meeting cancelled.
export interface MeetingSettings {
  removeRequestOnResponse: boolean
  processCancellations: boolean
}

export interface SendMailResponse {
  ok: boolean
  scheduled?: boolean
  undoPending?: boolean
  undoId?: string
  undoSeconds?: number
  undoUntil?: string
}

export type UndoSendDelay = 0 | 5 | 10 | 20 | 30

export interface UndoSendSettings {
  delaySeconds: UndoSendDelay
}

interface UndoSendResult {
  ok: boolean
  draftId?: string
}

interface PendingUndoSendItem {
  id: string
  kind: string
  recipients: string[]
  deliverAfter: string
  remainingSeconds: number
}

// ReadReceiptSettings mirrors /api/v1/settings/read-receipts: how webmail answers a
// message that asks for a read receipt, and whether a read on an ActiveSync device
// sends none.
export type ReadReceiptResponse = 'ask' | 'always' | 'never'
export interface ReadReceiptSettings {
  response: ReadReceiptResponse
  suppressActiveSync: boolean
}

// VacationAutoReply mirrors the backend /api/v1/vacation contract
// (internal/api/vacation.go VacationConfig): snake_case JSON keys, with
// `message` as the reply body and RFC3339 date strings.
export interface VacationAutoReply {
  enabled: boolean
  subject: string
  message: string
  html_message?: string
  /** Reply sent to senders outside the organization; falls back to `message`. */
  external_message?: string
  /** Who receives the auto-reply: "internal" | "external" | "all" (default "all"). */
  audience?: string
  start_date?: string
  end_date?: string
  /**
   * Read-only: the operator's fallback wording, used when `subject` is empty.
   * The server replaces whatever the client sends, so it is shown and never set.
   */
  subject_prefix?: string
  send_interval?: number
  exclude_addresses?: string[]
  ignore_lists?: boolean
  ignore_bulk?: boolean
}

export interface ClientSession {
  id: string
  device_type: string
  client_ip: string
  created_at: string
  last_active: string
  user_agent: string
}

export interface LoginHistoryEvent {
  id: number
  user_id?: number
  email: string
  protocol: string
  auth_method: string
  outcome: string
  client_ip: string
  ip_prefix?: string
  location_label: string
  country_code: string
  user_agent: string
  device_label: string
  device_fp?: string
  is_new_device: boolean
  is_suspicious: boolean
  alert_reason: string
  alert_dismissed: boolean
  alert_notified_at?: number
  created_at: number
}

export interface SecurityAccessCounts {
  webmail_sessions: number
  admin_sessions: number
  oauth_grants: number
  app_passwords: number
  user_mcp_tokens: number
}

export interface SecurityCenterResponse {
  email_alerts: boolean
  policy_alert_email: boolean
  policy_enabled: boolean
  current_session_id: string
  counts: SecurityAccessCounts
  alerts: LoginHistoryEvent[]
  login_history: LoginHistoryEvent[]
}

interface PushSubscription {
  endpoint: string
  keys: {
    p256dh: string
    auth: string
  }
}

interface SearchResponse {
  emails: Mail[]
  /** How many results came back, which is not how many exist when truncated. */
  total: number
  query: string
  /**
   * The server stopped the scan before it reached the FTS5 result limit or hit a
   * canceled context; when true, the caller can refine the search query.
   */
  truncated?: boolean
}

/**
 * UserFolder is one of the user's own folders. id is the slug every folder call
 * and route addresses it by; name is only for display, since two folders under
 * different parents may share one. parent is the slug of the folder it sits in,
 * or "" at the top.
 */
export interface UserFolder {
  id: string
  name: string
  parent: string
  policyTag?: string
  retentionDays?: number
  archiveTag?: string
  archiveDays?: number
  readOnly?: boolean
  kind?: string
}

export interface ArchiveStatus {
  enabled: boolean
  guid?: string
  displayName: string
  quotaKB: number
  quotaBytes: number
  usedBytes: number
  messageCount: number
  folderCounts?: Record<string, number>
  folderUnread?: Record<string, number>
}

export interface RetentionTag {
  id: number
  guid: string
  name: string
  description?: string
  tagType: string
  categoryName?: string
  retentionDays: number
  action: string
  isVisible: boolean
}

export interface FolderRetention {
  policyTag?: string
  retentionDays?: number
  archiveTag?: string
  archiveDays?: number
  readOnly?: boolean
  kind?: string
}

export interface RetentionPolicyResponse {
  policyName: string
  source: string
  hold: boolean
  holdComment: string
  tags: RetentionTag[]
  folderRetention: Record<string, FolderRetention>
}

interface RetentionSetPayload {
  policyTag?: string | null
  archiveTag?: string | null
  clear?: boolean
}

/**
 * folderLabel names a folder for a list where two folders may share a name: the
 * name alone when it is unique, else the name after its parent's label, so each
 * entry reads differently.
 */
export function folderLabel(folder: UserFolder, all: UserFolder[]): string {
  const twins = all.filter((f) => f.name === folder.name).length
  if (twins < 2) return folder.name
  const parent = all.find((f) => f.id === folder.parent)
  if (parent) return `${folderLabel(parent, all)} / ${folder.name}`
  // A built-in parent (inbox, archive, ...) is named by its slug.
  return folder.parent ? `${folder.parent} / ${folder.name}` : folder.name
}

/**
 * A persistent saved search (MAPI-style search folder). The criteria fields are
 * optional; an empty field imposes no constraint. base_folders names the
 * mailboxes to search, or all mailboxes when omitted.
 */
export interface SearchFolder {
  id: string
  name: string
  from?: string
  subject?: string
  body?: string
  date_from?: string
  date_to?: string
  has_attachment?: boolean
  base_folders?: string[]
  /**
   * Set when another client defined the search's criteria in a shape these
   * fields cannot express; an update then only renames it.
   */
  custom?: boolean
}

/** SearchFolderInput is the create/update payload (no server-assigned id). */
type SearchFolderInput = Omit<SearchFolder, 'id'>

interface ThreadsResponse {
  threads: Thread[]
}

export interface Thread {
  key: string
  subject: string
  messages: Mail[]
  participants: string[]
  lastDate: string
  unread: number
}

// Shared mailbox and sender identity types
export interface SharedMailbox {
  owner: string
  mailbox: string
  displayName?: string
  rights?: string
  // The From grant the caller holds on the mailbox, as the send gate decides it.
  sendGrant?: "send-as" | "on-behalf" | "none"
}

export interface SenderIdentity {
  email: string
  displayName?: string
  type: 'personal' | 'send-as' | 'send-on-behalf'
  mailboxOwner?: string // for shared mailbox identities
  canSend: boolean
}

export interface DiagnosticEntry {
  id: string
  severity: 'error' | 'warning' | 'info'
  category: 'policy' | 'sync' | 'delivery' | 'auth' | 'access'
  message: string
  mailbox?: string
  timestamp: string
  retryable: boolean
  nextStep?: string
}

// Contact type for address book
export interface Contact {
  id: string
  name: string
  prefix?: string // PrDisplayNamePrefix (Dr./Mr./...)
  firstName?: string // PrGivenName
  middleName?: string // PrMiddleName
  lastName?: string // PrSurname
  suffix?: string // PrGeneration (Jr./Sr./...)
  email: string
  phone?: string
  company?: string
  jobTitle?: string
  department?: string
  mobilePhone?: string
  homePhone?: string
  businessFax?: string
  birthday?: string // YYYY-MM-DD
  anniversary?: string // YYYY-MM-DD (PrWeddingAnniversary)
  billing?: string // PidLidBilling (PSETID_Common named prop)
  nickname?: string // PrNickname (vCard NICKNAME)
  fileAs?: string // PidLidFileAs (PSETID_Address named prop)
  profession?: string // PrProfession (vCard ROLE)
  spouse?: string // PrSpouseName
  categories?: string[] // PidNameKeywords, the shared category list
  homeStreet?: string
  homeCity?: string
  homeState?: string
  homePostal?: string
  homeCountry?: string
  workStreet?: string
  workCity?: string
  workState?: string
  workPostal?: string
  workCountry?: string
  otherStreet?: string
  otherCity?: string
  otherState?: string
  otherPostal?: string
  otherCountry?: string
  imAddress?: string
  webPage?: string
  assistant?: string
  manager?: string
  office?: string
  labels?: string[]
  display_as?: string
  is_group?: boolean
  members?: string[]
  etag?: string
  changeKey?: string
  expectedEtag?: string
  expectedChangeKey?: string
}

export interface ConflictFieldDiff {
  field: string
  yours: string
  server: string
}

export interface ConflictPayload<T = unknown> {
  error: string
  currentEtag: string
  currentChangeKey: string
  currentItem?: T
  lastEditor?: string
  lastModified?: number
  conflicts: ConflictFieldDiff[]
}

export class ConflictError<T = unknown> extends Error {
  readonly status = 409
  readonly payload: ConflictPayload<T>

  constructor(payload: ConflictPayload<T>) {
    super(payload.error || 'conflict')
    this.name = 'ConflictError'
    this.payload = payload
  }
}

export function isConflictError<T = unknown>(err: unknown): err is ConflictError<T> {
  return err instanceof ConflictError
}

export type RevisionItemKind = 'contact' | 'event' | 'task' | 'public_post'

export interface ItemRevisionMeta {
  revisionId: number
  messageId: number
  folderId: number
  itemKind: string
  revisionNum: number
  changeNumber: number
  etag: string
  actor: string
  source: string
  summary: string
  createdAt: number
}

interface RevisionFieldDiff {
  field: string
  old: string
  new: string
}

export interface ItemRevision extends ItemRevisionMeta {
  fields: Record<string, string>
  diffs?: RevisionFieldDiff[]
}

interface ItemRevisionsResponse {
  revisions: ItemRevisionMeta[]
  etag?: string
  changeKey?: string
}

export interface RestoreRevisionResponse {
  status: string
  etag?: string
  changeKey?: string
  item?: unknown
}

function ifMatchHeader(expectedEtag?: string): Record<string, string> | undefined {
  return expectedEtag ? { 'If-Match': expectedEtag } : undefined
}

function revisionBasePath(kind: RevisionItemKind, id: string, folderId?: number, owner?: string): string {
  const enc = encodeURIComponent(id)
  if (kind === 'contact') return withOwnerQuery(`/contacts/${enc}/revisions`, owner)
  if (kind === 'event') return withOwnerQuery(`/calendar/events/${enc}/revisions`, owner)
  if (kind === 'task') return withOwnerQuery(`/tasks/${enc}/revisions`, owner)
  return `/public-folders/${folderId ?? 0}/messages/${enc}/revisions`
}

export type ContactDuplicatePolicy = 'skip' | 'update' | 'create'

interface ContactImportError {
  index: number
  name?: string
  error: string
}

export interface ContactImportSummary {
  format: 'vcf' | 'csv'
  policy: ContactDuplicatePolicy
  dry_run: boolean
  total: number
  created: number
  updated: number
  skipped: number
  failed: number
  errors?: ContactImportError[]
}

// ============================================================================
// API Client
// ============================================================================

interface RequestOptions extends RequestInit {
  headers?: Record<string, string>
}

interface ApiResponse<T = unknown> {
  data?: T
  [key: string]: unknown
}

class API {
  private token: string | null
  // mailboxOwner, when set, makes every mail call target a shared mailbox the
  // user has access to (the owner's address). MailboxContext sets it on switch
  // and clears it when returning to the personal mailbox, so page components
  // need no per-call wiring, they automatically follow the active mailbox.
  mailboxOwner: string | undefined

  constructor() {
    // Token is now stored in HttpOnly cookie by the server
    // No need to read from localStorage (more secure against XSS)
    this.token = null
    this.mailboxOwner = undefined
  }

  setToken(token: string | null): void {
    this.token = token
  }

  // setMailboxOwner switches the active mailbox for subsequent mail calls.
  // Pass undefined (or the user's own address) to return to the personal mailbox.
  setMailboxOwner(owner: string | undefined): void {
    this.mailboxOwner = owner
  }

  // withOwner adds the active shared mailbox to a mail URL a component builds
  // itself (a download link, an image source), so it reaches the same mailbox the
  // wrappers do.
  withOwner(url: string): string {
    return url + ownerQuery(this.mailboxOwner, url.includes('?') ? '&' : '?')
  }

  private shouldRedirectOn401(endpoint: string): boolean {
    const isPasswordPrompt =
      endpoint.startsWith('/account/webauthn') || endpoint === '/account/2fa/recovery-codes'
    return !endpoint.startsWith('/auth/') && !isPasswordPrompt
  }

  private redirectToLogin(): void {
    if (window.location.pathname === '/login') return
    const path = typeof window.location.pathname === 'string' ? window.location.pathname : ''
    const search = typeof window.location.search === 'string' ? window.location.search : ''
    const next = `${path}${search}`
    const safe =
      next.startsWith('/') &&
      !next.startsWith('//') &&
      !next.includes('\\') &&
      next !== '/' &&
      next !== '/inbox'
        ? next
        : ''
    window.location.href = safe ? `/login?next=${encodeURIComponent(safe)}` : '/login'
  }

  private async throwIfConflictResponse(response: Response): Promise<void> {
    const ct = response.headers.get('content-type') || ''
    if (!ct.includes('application/json')) return
    const body = await response.json() as Partial<ConflictPayload>
    if (!body || (!body.currentEtag && !Array.isArray(body.conflicts))) return
    throw new ConflictError({
      error: body.error || 'conflict',
      currentEtag: body.currentEtag || '',
      currentChangeKey: body.currentChangeKey || '',
      currentItem: body.currentItem,
      lastEditor: body.lastEditor,
      lastModified: body.lastModified,
      conflicts: Array.isArray(body.conflicts) ? body.conflicts : [],
    })
  }

  private async parseResponseBody<T>(response: Response): Promise<T> {
    const contentType = response.headers.get('content-type')
    if (contentType && contentType.includes('application/json')) {
      return await response.json() as T
    }
    return await response.text() as unknown as T
  }

  async request<T = unknown>(endpoint: string, options: RequestOptions = {}): Promise<T> {
    const url = API_URL + endpoint

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...options.headers
    }

    // Token is sent automatically via HttpOnly cookie
    // No need to set Authorization header for web clients
    // For API clients that still use Bearer token, we keep the header support
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`
    }

    try {
      const response = await fetch(url, {
        ...options,
        headers,
        credentials: 'include' // Send HttpOnly cookies with requests
      })

      if (!response.ok) {
        // A 401 on an auth endpoint (login/refresh/logout) is a real result the
        // caller must handle (e.g. show "invalid credentials"); only a 401 on a
        // normal API call means the session expired, so bounce to /login then.
        if (response.status === 401 && this.shouldRedirectOn401(endpoint)) {
          this.redirectToLogin()
          return null as T
        }
        if (response.status === 409) {
          await this.throwIfConflictResponse(response)
        }
        throw new Error(`HTTP ${response.status}`)
      }

      return await this.parseResponseBody<T>(response)
    } catch (error) {
      console.error('API error:', error)
      throw error
    }
  }

  // Auth
  async login(credentials: AuthLoginRequest): Promise<AuthLoginResponse> {
    return this.post<AuthLoginResponse>('/auth/login', credentials)
  }

  // logout invalidates the session cookie on the server and returns an optional external IdP logout URL.
  async logout(): Promise<LogoutResponse> {
    return this.post<LogoutResponse>('/auth/logout')
  }

  async ssoProviders(email?: string): Promise<SSOProvidersResponse> {
    const qs = email ? `?${queryString({ email })}` : ''
    return this.get<SSOProvidersResponse>(`/auth/sso/providers${qs}`)
  }

  // me returns the caller's session status for rehydration. /auth/me is a soft
  // check that answers 200 either way: authenticated=false when no valid session
  // exists (so the login screen never logs a 401), otherwise the identity.
  async me(): Promise<MeResponse> {
    return this.get<MeResponse>('/auth/me')
  }

  // verifySecondFactor completes a login that stopped at the code prompt. It
  // takes either a code from the authenticator or one of the recovery codes.
  async verifySecondFactor(code: string): Promise<void> {
    await this.post('/auth/2fa/verify', { code })
  }

  async webauthnLoginBegin(): Promise<{ challengeId: string; publicKey: ServerRequestOptions }> {
    return this.post<{ challengeId: string; publicKey: ServerRequestOptions }>('/auth/webauthn/login/begin', {})
  }

  async webauthnLoginFinish(challengeId: string, credential: ClientAssertionPayload): Promise<{ expiresIn?: number }> {
    return this.post<{ expiresIn?: number }>('/auth/webauthn/login/finish', { challengeId, credential })
  }

  async webauthn2FABegin(): Promise<{ challengeId: string; publicKey: ServerRequestOptions }> {
    return this.post<{ challengeId: string; publicKey: ServerRequestOptions }>('/auth/webauthn/2fa/begin', {})
  }

  async webauthn2FAFinish(challengeId: string, credential: ClientAssertionPayload): Promise<{ expiresIn?: number }> {
    return this.post<{ expiresIn?: number }>('/auth/webauthn/2fa/finish', { challengeId, credential })
  }

  async listWebAuthn(): Promise<{
    credentials: WebAuthnCredentialInfo[]
    totpEnabled?: boolean
    recoveryRemaining: number
  }> {
    return this.get<{
      credentials: WebAuthnCredentialInfo[]
      totpEnabled?: boolean
      recoveryRemaining: number
    }>('/account/webauthn')
  }

  async beginWebAuthnRegister(password: string): Promise<{ challengeId: string; publicKey: ServerCreationOptions }> {
    return this.post<{ challengeId: string; publicKey: ServerCreationOptions }>('/account/webauthn/register/begin', { password })
  }

  async finishWebAuthnRegister(
    challengeId: string,
    name: string,
    credential: ClientRegistrationPayload,
  ): Promise<{ credential: WebAuthnCredentialInfo; recoveryCodes?: string[] }> {
    return this.post<{ credential: WebAuthnCredentialInfo; recoveryCodes?: string[] }>(
      '/account/webauthn/register/finish',
      { challengeId, name, credential },
    )
  }

  async renameWebAuthn(id: number, name: string): Promise<void> {
    await this.patch(`/account/webauthn/${id}`, { name })
  }

  async deleteWebAuthn(id: number, password: string): Promise<void> {
    await this.request(`/account/webauthn/${id}`, {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    })
  }

  async regenerateRecoveryCodes(password: string): Promise<{ recoveryCodes: string[] }> {
    return this.post<{ recoveryCodes: string[] }>('/account/2fa/recovery-codes', { password })
  }

  // secondFactorStatus reports the caller's own enrollment.
  async secondFactorStatus(): Promise<SecondFactorStatus> {
    return this.get<SecondFactorStatus>('/account/2fa')
  }

  // beginSecondFactor mints a fresh secret and the otpauth URI the authenticator
  // app scans. Nothing is gated until activateSecondFactor confirms it.
  async beginSecondFactor(): Promise<{ secret: string; uri: string }> {
    return this.post<{ secret: string; uri: string }>('/account/2fa/begin', {})
  }

  // activateSecondFactor turns the pending enrollment on and returns the recovery
  // codes, which the server never shows again.
  async activateSecondFactor(code: string): Promise<{ recoveryCodes: string[] }> {
    return this.post<{ recoveryCodes: string[] }>('/account/2fa/activate', { code })
  }

  // disableSecondFactor removes the enrollment. The password is asked for again
  // because turning the factor off is what a stolen session would do first.
  async disableSecondFactor(password: string): Promise<void> {
    await this.post('/account/2fa/disable', { password })
  }

  // listAppPasswords returns the account's per-client credentials. The secrets
  // are never in the listing; each exists only in the response that minted it.
  async listAppPasswords(): Promise<{ appPasswords: AppPasswordEntry[] }> {
    return this.get<{ appPasswords: AppPasswordEntry[] }>('/account/app-passwords')
  }

  // createAppPassword mints a credential for one mail program and returns the
  // secret, which is shown once.
  async createAppPassword(name: string, password: string): Promise<{ secret: string }> {
    return this.post<{ secret: string }>('/account/app-passwords', { name, password })
  }

  // deleteAppPassword revokes one credential without touching the others.
  async deleteAppPassword(id: number): Promise<void> {
    await this.delete(`/account/app-passwords/${id}`)
  }

  async getOAuthConsent(rawQuery: string): Promise<OAuthConsentInfo> {
    return this.get<OAuthConsentInfo>(`/oauth/consent?query=${encodeURIComponent(rawQuery)}`)
  }

  async submitOAuthConsent(query: string, decision: 'approve' | 'deny'): Promise<{ redirect_url: string }> {
    return this.post<{ redirect_url: string }>('/oauth/consent', { query, decision })
  }

  async listOAuthGrants(): Promise<{ grants: OAuthGrantEntry[] }> {
    return this.get<{ grants: OAuthGrantEntry[] }>('/account/oauth-grants')
  }

  async revokeOAuthGrant(id: number): Promise<{ revoked: boolean }> {
    return this.delete<{ revoked: boolean }>(`/account/oauth-grants/${id}`)
  }

  async getUserMCPSettings(): Promise<UserMCPSettings> {
    return this.get<UserMCPSettings>('/account/mcp/settings')
  }

  async listUserMCPTokens(): Promise<{ tokens: UserMCPTokenInfo[] }> {
    return this.get<{ tokens: UserMCPTokenInfo[] }>('/account/mcp/tokens')
  }

  async createUserMCPToken(payload: { name: string; scopes: string[]; ttl_days: number }): Promise<{ token: string; info: UserMCPTokenInfo }> {
    return this.post<{ token: string; info: UserMCPTokenInfo }>('/account/mcp/tokens', payload)
  }

  async revokeUserMCPToken(id: number): Promise<{ revoked: boolean }> {
    return this.delete<{ revoked: boolean }>(`/account/mcp/tokens/${id}`)
  }

  async listUserMCPAudit(limit = 20): Promise<{ events: UserMCPAuditEvent[] }> {
    return this.get<{ events: UserMCPAuditEvent[] }>(`/account/mcp/audit?limit=${limit}`)
  }

  // changePassword updates the authenticated user's own password. A refusal is
  // thrown as passwordChangeFailure reads it, so a too-short password carries the
  // server's minimum.
  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' }
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/account/password`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ currentPassword, newPassword }),
    })
    if (res.ok) return
    const body: unknown = await res.json().catch(() => null)
    throw passwordChangeFailure(res.status, body)
  }

  // avatarUrl returns the endpoint that serves a user's profile photo. Auth
  // rides the same-origin session cookie, so it can be used directly as an
  // <img> src. cacheBust forces a reload after the photo changes.
  avatarUrl(email: string, cacheBust?: number): string {
    const base = `${API_URL}/avatar?email=${encodeURIComponent(email)}`
    return cacheBust ? `${base}&v=${cacheBust}` : base
  }

  // updateAvatar uploads the authenticated user's own profile photo as a data URL.
  async updateAvatar(dataURL: string): Promise<void> {
    await this.put('/profile/avatar', { avatar: dataURL })
  }

  // removeAvatar deletes the authenticated user's own profile photo.
  async removeAvatar(): Promise<void> {
    await this.delete('/profile/avatar')
  }

  // getProfile returns the authenticated user's own directory profile fields.
  async getProfile(): Promise<UserProfile> {
    return this.get<UserProfile>('/profile')
  }

  async getStorageOverview(): Promise<StorageOverview> {
    return this.get<StorageOverview>('/storage/overview')
  }

  async getStatusBanner(): Promise<PublicStatusBanner> {
    return this.get<PublicStatusBanner>('/status/banner')
  }

  async getDeviceSetup(): Promise<DeviceSetupInfo> {
    return this.get<DeviceSetupInfo>('/device-setup')
  }

  mobileConfigDownloadUrl(params: MobileConfigDownloadParams): string {
    const qs = queryString({
      mode: params.mode,
      components: params.components && params.components.length > 0 ? params.components.join(',') : undefined,
      auth: params.auth,
      platform: params.platform,
    })
    return `${API_URL}/device-setup/mobileconfig${qs ? `?${qs}` : ''}`
  }

  async getStorageLargestMessages(params?: { folder?: string; minBytes?: number; limit?: number }): Promise<{ items: StorageLargestMessage[] }> {
    const q = new URLSearchParams()
    if (params?.folder) q.set('folder', params.folder)
    if (params?.minBytes && params.minBytes > 0) q.set('min_bytes', String(params.minBytes))
    if (params?.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return this.get<{ items: StorageLargestMessage[] }>(`/storage/largest-messages${qs ? `?${qs}` : ''}`)
  }

  async getStorageLargestAttachments(params?: { folder?: string; minBytes?: number; limit?: number }): Promise<{ items: StorageLargestAttachment[] }> {
    const q = new URLSearchParams()
    if (params?.folder) q.set('folder', params.folder)
    if (params?.minBytes && params.minBytes > 0) q.set('min_bytes', String(params.minBytes))
    if (params?.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return this.get<{ items: StorageLargestAttachment[] }>(`/storage/largest-attachments${qs ? `?${qs}` : ''}`)
  }

  async getStorageOldestConversations(params?: { folder?: string; olderThanDays?: number; sort?: 'oldest' | 'size'; limit?: number }): Promise<{ items: StorageOldestConversation[] }> {
    const q = new URLSearchParams()
    if (params?.folder) q.set('folder', params.folder)
    if (params?.olderThanDays !== undefined) q.set('older_than_days', String(params.olderThanDays))
    if (params?.sort) q.set('sort', params.sort)
    if (params?.limit) q.set('limit', String(params.limit))
    const qs = q.toString()
    return this.get<{ items: StorageOldestConversation[] }>(`/storage/oldest-conversations${qs ? `?${qs}` : ''}`)
  }

  async runStorageCleanup(payload: {
    action: 'archive' | 'trash' | 'delete_permanent' | 'strip_attachments' | 'empty_trash' | 'empty_junk' | 'empty_trash_and_junk'
    ids?: string[]
    attachments?: { id: string; attachNum: number }[]
    fallbackLocalArchive?: boolean
  }): Promise<StorageCleanupResult> {
    return this.post<StorageCleanupResult>('/storage/cleanup', payload)
  }

  // updateProfile updates the authenticated user's own directory profile fields.
  async updateProfile(profile: UserProfile): Promise<UserProfile> {
    return this.put<UserProfile>('/profile', profile)
  }

  // setUserPrefs stores the named interface preferences and returns all of them.
  async setUserPrefs(prefs: Partial<UserPrefs>): Promise<UserPrefs> {
    return this.put<UserPrefs>('/account/prefs', prefs)
  }

  // Self-service delegation (the authenticated user is always the owner)
  async getDelegations(): Promise<{ delegations?: Delegation[]; deliverMeetingRequests?: string }> {
    return this.get<{ delegations?: Delegation[]; deliverMeetingRequests?: string }>('/delegations')
  }

  async createDelegation(input: DelegationInput): Promise<Delegation> {
    return this.post<Delegation>('/delegations', input)
  }

  async updateDelegateSettings(input: DelegateSettingsUpdate): Promise<{ deliverMeetingRequests?: string }> {
    return this.put<{ deliverMeetingRequests?: string }>('/delegations/settings', input)
  }

  async deleteDelegation(id: string): Promise<void> {
    await this.delete(`/delegations/${encodeURIComponent(id)}`)
  }

  async getForwardSettings(): Promise<ForwardSettings> {
    return this.get<ForwardSettings>('/settings/forward')
  }

  async setForwardSettings(input: ForwardSettingsInput): Promise<ForwardSettings> {
    return this.put<ForwardSettings>('/settings/forward', input)
  }

  // Sent-copy settings: whether mail another account sends as, or on behalf of,
  // this mailbox also lands in this mailbox's Sent Items. The sender keeps their
  // own copy either way.
  async getSentCopy(): Promise<SentCopySettings> {
    return this.get<SentCopySettings>('/account/sent-copy')
  }

  async setSentCopy(settings: SentCopySettings): Promise<SentCopySettings> {
    return this.put<SentCopySettings>('/account/sent-copy', settings)
  }

  // Per-user UI preferences (settings toggles)
  async getPreferences(): Promise<{ preferences?: Record<string, boolean> }> {
    return this.get<{ preferences?: Record<string, boolean> }>('/preferences')
  }

  async setPreferences(prefs: Record<string, boolean>): Promise<void> {
    await this.put('/preferences', prefs)
  }

  // Per-user outgoing-mail signature
  async getSignature(): Promise<{ signature?: string }> {
    return this.get<{ signature?: string }>('/signature')
  }

  async setSignature(signature: string): Promise<void> {
    await this.put('/signature', { signature })
  }

  // Multi-signature management
  async getSignatures(): Promise<{ signatures?: SignatureEntry[] }> {
    return this.get<{ signatures?: SignatureEntry[] }>('/signatures')
  }

  async saveSignature(entry: SignatureEntry): Promise<{ signature?: SignatureEntry }> {
    return this.post<{ signature?: SignatureEntry }>('/signatures', entry)
  }

  async deleteSignature(name: string): Promise<void> {
    await this.delete('/signatures?name=' + encodeURIComponent(name))
  }

  // Message templates / canned responses
  async getTemplates(): Promise<{ templates?: TemplateEntry[]; teamTemplates?: TemplateEntry[]; sharedTemplates?: TemplateEntry[] }> {
    return this.get<{ templates?: TemplateEntry[]; teamTemplates?: TemplateEntry[]; sharedTemplates?: TemplateEntry[] }>('/templates')
  }

  async saveTemplate(entry: TemplateEntry): Promise<{ template?: TemplateEntry }> {
    return this.post<{ template?: TemplateEntry }>('/templates', entry)
  }

  async deleteTemplate(nameOrId: string | number): Promise<void> {
    if (typeof nameOrId === 'number') {
      await this.delete(`/templates?id=${encodeURIComponent(String(nameOrId))}`)
      return
    }
    await this.delete('/templates?name=' + encodeURIComponent(nameOrId))
  }

  templateAttachmentUrl(templateId: number, attId: number): string {
    return `${API_URL}/templates/${templateId}/attachments/${attId}`
  }

  async uploadTemplateAttachment(templateId: number, file: File): Promise<TemplateAttachment> {
    const form = new FormData()
    form.append('file', file)
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/templates/${templateId}/attachments`, {
      method: 'POST',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) {
      const msg = await res.text().catch(() => '')
      throw new Error(msg || `HTTP ${res.status}`)
    }
    return res.json() as Promise<TemplateAttachment>
  }

  async deleteTemplateAttachment(templateId: number, attId: number): Promise<void> {
    await this.delete(`/templates/${templateId}/attachments/${attId}`)
  }

  // Snooze management
  async listSnoozed(): Promise<{ snoozed?: SnoozedMailItem[] }> {
    return this.get<{ snoozed?: SnoozedMailItem[] }>('/snoozed')
  }

  async snoozeMail(id: string, until: string, owner?: string): Promise<{ ok: boolean; id: string; snoozeUntil: string; origFolder: string }> {
    const query = owner ? `?owner=${encodeURIComponent(owner)}` : ''
    return this.post<{ ok: boolean; id: string; snoozeUntil: string; origFolder: string }>(`/mail/snooze${query}`, { id, until })
  }

  async unsnoozeMail(id: string, owner?: string): Promise<{ ok: boolean; id: string; folder: string }> {
    const query = owner ? `?owner=${encodeURIComponent(owner)}` : ''
    return this.post<{ ok: boolean; id: string; folder: string }>(`/mail/unsnooze${query}`, { id })
  }

  // Active client sessions
  async getSessions(): Promise<{ sessions?: ClientSession[] }> {
    return this.get<{ sessions?: ClientSession[] }>('/sessions')
  }

  async revokeSession(id: string): Promise<void> {
    await this.delete(`/sessions/${encodeURIComponent(id)}`)
  }

  // Self-service Security Center & cross-protocol login history
  async getSecurityCenter(): Promise<SecurityCenterResponse> {
    return this.get<SecurityCenterResponse>('/account/security')
  }

  async getLoginHistory(opts?: { protocol?: string; outcome?: string; alertsOnly?: boolean; limit?: number }): Promise<{ events: LoginHistoryEvent[] }> {
    const qs = queryString({
      protocol: opts?.protocol,
      outcome: opts?.outcome,
      alerts_only: opts?.alertsOnly ? '1' : undefined,
      limit: opts?.limit,
    })
    return this.get<{ events: LoginHistoryEvent[] }>(`/account/login-history${qs ? '?' + qs : ''}`)
  }

  async updateSecurityPrefs(emailAlerts: boolean): Promise<{ email_alerts: boolean }> {
    return this.put<{ email_alerts: boolean }>('/account/security/prefs', { email_alerts: emailAlerts })
  }

  async dismissSecurityAlerts(id = 0): Promise<{ dismissed: number }> {
    return this.post<{ dismissed: number }>('/account/security/alerts/dismiss', { id })
  }

  async revokeAllAccess(keepCurrent: boolean): Promise<{ ok: boolean; keep_current: boolean; revoked: SecurityAccessCounts }> {
    return this.post<{ ok: boolean; keep_current: boolean; revoked: SecurityAccessCounts }>('/account/security/revoke-all', { keep_current: keepCurrent })
  }

  // Mail. An optional `owner` targets a shared mailbox the caller has access to,
  // so the same endpoints serve both the personal and shared mailbox views.
  async getMail(
    folder: string,
    owner?: string,
    opts?: { page?: number; pageSize?: number; sort?: string; dir?: string; filter?: string }
  ): Promise<{ emails?: Mail[]; total?: number; unread?: number }> {
    const qs = queryString({
      owner: owner ?? this.mailboxOwner,
      page: opts?.page,
      pageSize: opts?.pageSize,
      sort: opts?.sort,
      dir: opts?.dir,
      filter: opts?.filter,
    })
    return this.get<{ emails?: Mail[]; total?: number; unread?: number }>(`/mail/${folder}${qs ? '?' + qs : ''}`)
  }

  // getMessage fetches a single message by id (resolved across all folders).
  async getMessage(id: string, owner?: string): Promise<Mail> {
    return this.get<Mail>(`/mail/message?id=${encodeURIComponent(id)}${ownerQuery(owner ?? this.mailboxOwner, '&')}`)
  }

  // downloadAttachment fetches one attachment of a received message by index and
  // triggers a browser save. Auth rides the HttpOnly cookie (and Bearer if set).
  async downloadAttachment(id: string, index: number, filename: string): Promise<void> {
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(
      this.withOwner(`${API_URL}/mail/attachment?id=${encodeURIComponent(id)}&index=${index}`),
      { headers, credentials: 'include' }
    )
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename || 'attachment'
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  async previewAttachment(id: string, index: number): Promise<DocumentPreviewResult> {
    return this.get<DocumentPreviewResult>(
      this.withOwner(`/mail/attachment/preview?id=${encodeURIComponent(id)}&index=${index}`),
    )
  }

  async getIRMTemplates(): Promise<IRMTemplatesResponse> {
    return this.get<IRMTemplatesResponse>('/irm/templates')
  }

  async getSensitivityLabels(): Promise<SensitivityLabelsResponse> {
    return this.get<SensitivityLabelsResponse>('/sensitivity-labels')
  }

  async classifySensitivity(mail: SendMailRequest): Promise<SensitivityClassifyResult> {
    return this.post<SensitivityClassifyResult>('/sensitivity-labels/classify', mail)
  }

  async getConversationAttachments(id: string): Promise<ConversationAttachmentsResponse> {
    return this.get<ConversationAttachmentsResponse>(
      this.withOwner(`/mail/conversation-attachments?id=${encodeURIComponent(id)}`),
    )
  }

  async downloadConversationAttachmentsZip(items: Array<{ messageId: string; index: number }>): Promise<void> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' }
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(this.withOwner(`${API_URL}/mail/conversation-attachments/zip`), {
      method: 'POST',
      headers,
      body: JSON.stringify({ items }),
      credentials: 'include',
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'conversation-attachments.zip'
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  // setMailLabels replaces the category labels on a message.
  async setMailLabels(id: string, labels: string[]): Promise<{ id: string; labels: string[] }> {
    return this.post<{ id: string; labels: string[] }>(this.withOwner('/mail/labels'), { id, labels })
  }

  // getInvite reports whether a message is a meeting invite and returns its details.
  async getInvite(id: string): Promise<MeetingInvite> {
    return this.get<MeetingInvite>(this.withOwner(`/mail/invite?id=${encodeURIComponent(id)}`))
  }

  // rsvp answers a meeting invite; accept/tentative put it on the calendar and
  // decline takes it off. The options say whether the organizer is sent the
  // answer, with a note and a new time it proposes.
  async rsvp(id: string, response: MeetingResponse, opts: RsvpOptions): Promise<{ status: string }> {
    return this.post<{ status: string }>(this.withOwner('/mail/rsvp'), { id, response, ...opts })
  }

  // removeFromCalendar takes off the calendar the meeting a cancellation calls off.
  async removeFromCalendar(id: string): Promise<{ status: string }> {
    return this.post<{ status: string }>(this.withOwner('/mail/remove-from-calendar'), { id })
  }

  // getCategories returns the user's master category list (name + color).
  async getCategories(): Promise<{ categories?: Category[] }> {
    return this.get<{ categories?: Category[] }>('/categories')
  }

  // setCategories replaces the user's master category list.
  async setCategories(categories: Category[]): Promise<{ categories?: Category[] }> {
    return this.put<{ categories?: Category[] }>('/categories', { categories })
  }

  // Quick Steps (Outlook IPM.Microsoft.CustomAction FAI messages).
  async listQuickSteps(): Promise<{ quick_steps?: QuickStep[] }> {
    return this.get<{ quick_steps?: QuickStep[] }>('/quick-steps')
  }

  async createQuickStep(step: Omit<QuickStep, 'id'>): Promise<QuickStep> {
    return this.post<QuickStep>('/quick-steps', step)
  }

  async updateQuickStep(id: number, step: Omit<QuickStep, 'id'>): Promise<QuickStep> {
    return this.put<QuickStep>(`/quick-steps/${id}`, step)
  }

  async deleteQuickStep(id: number): Promise<void> {
    await this.delete(`/quick-steps/${id}`)
  }

  async runQuickStep(id: number, messageIds: string[]): Promise<QuickStepRunResult> {
    return this.post<QuickStepRunResult>(`/quick-steps/${id}/run`, { message_ids: messageIds })
  }

  // getSafeSenders returns the remote-content allowlist (addresses/domains whose
  // messages load remote images automatically).
  async getSafeSenders(): Promise<{ safeSenders?: string[] }> {
    return this.get<{ safeSenders?: string[] }>('/safe-senders')
  }

  // setSafeSenders replaces the safe-sender allowlist (the server normalizes it).
  async setSafeSenders(safeSenders: string[]): Promise<{ safeSenders?: string[] }> {
    return this.put<{ safeSenders?: string[] }>('/safe-senders', { safeSenders })
  }

  // getRecipientRules returns the user's personal allow/block rules; the MTA reads
  // them at delivery (allow rescues to the inbox, block always files to Junk).
  async getRecipientRules(): Promise<{ rules?: RecipientRule[] }> {
    return this.get<{ rules?: RecipientRule[] }>('/recipient-rules')
  }

  // setRecipientRule upserts one allow/block rule for a pattern.
  async setRecipientRule(pattern: string, action: 'allow' | 'block'): Promise<{ ok?: boolean }> {
    return this.post<{ ok?: boolean }>('/recipient-rules', { pattern, action })
  }

  // deleteRecipientRule removes a rule by pattern.
  async deleteRecipientRule(pattern: string): Promise<void> {
    await this.delete('/recipient-rules?pattern=' + encodeURIComponent(pattern))
  }

  // getMailboxes returns the user's own folders, each with the id slug every
  // other folder call addresses it by.
  async getMailboxes(mailbox?: 'archive'): Promise<{ mailboxes?: string[]; folders?: UserFolder[]; folderRetention?: Record<string, FolderRetention> }> {
    const qs = mailbox ? `?mailbox=${mailbox}` : ''
    return this.get<{ mailboxes?: string[]; folders?: UserFolder[]; folderRetention?: Record<string, FolderRetention> }>(`/mailboxes${qs}`)
  }

  // Online Archive & MRM Retention API methods.
  async getArchiveStatus(): Promise<ArchiveStatus> {
    return this.get<ArchiveStatus>('/archive/status')
  }

  async getArchiveMailboxes(): Promise<{ mailboxes?: string[]; folders?: UserFolder[]; folderRetention?: Record<string, FolderRetention> }> {
    return this.getMailboxes('archive')
  }

  async getArchiveFolder(
    folder: string,
    opts?: { page?: number; pageSize?: number; sort?: string; dir?: string; filter?: string }
  ): Promise<{ emails?: Mail[]; total?: number; unread?: number }> {
    const qs = queryString({
      mailbox: 'archive',
      page: opts?.page,
      pageSize: opts?.pageSize,
      sort: opts?.sort,
      dir: opts?.dir,
      filter: opts?.filter,
    })
    return this.get<{ emails?: Mail[]; total?: number; unread?: number }>(`/mail/${encodeURIComponent(folder)}${qs ? '?' + qs : ''}`)
  }

  async getArchiveMessage(id: string): Promise<Mail> {
    return this.get<Mail>(`/mail/message?id=${encodeURIComponent(id)}&mailbox=archive`)
  }

  async searchArchive(q: string): Promise<{ emails?: Mail[]; total?: number; truncated?: boolean }> {
    return this.get<{ emails?: Mail[]; total?: number; truncated?: boolean }>(`/search?mailbox=archive&q=${encodeURIComponent(q)}`)
  }

  async createArchiveFolder(name: string): Promise<{ name: string; id: string }> {
    return this.post<{ name: string; id: string }>('/folders?mailbox=archive', { name })
  }

  async moveToArchive(ids: string[], toFolder?: string): Promise<{ ok: boolean; moved: number }> {
    return this.post<{ ok: boolean; moved: number }>('/mail/move-to-archive', { ids, toFolder })
  }

  async restoreFromArchive(ids: string[], toFolder?: string): Promise<{ ok: boolean; moved: number }> {
    return this.post<{ ok: boolean; moved: number }>('/mail/restore-from-archive', { ids, toFolder })
  }

  async getRetentionTags(mailbox?: 'archive'): Promise<RetentionPolicyResponse> {
    const qs = mailbox ? `?mailbox=${mailbox}` : ''
    return this.get<RetentionPolicyResponse>(`/retention/tags${qs}`)
  }

  async setFolderRetention(folder: string, payload: RetentionSetPayload, mailbox?: 'archive'): Promise<{ ok: boolean } & FolderRetention> {
    const qs = mailbox ? `?mailbox=${mailbox}` : ''
    return this.put<{ ok: boolean } & FolderRetention>(`/folders/${encodeURIComponent(folder)}/retention${qs}`, payload)
  }

  async setMessageRetention(id: string, payload: RetentionSetPayload, mailbox?: 'archive'): Promise<{ ok: boolean; id: string; policyTag?: string; retentionDays?: number; retentionDate?: string; archiveTag?: string; archiveDate?: string }> {
    const qs = mailbox ? `?mailbox=${mailbox}` : ''
    return this.put(`/mail/retention${qs}`, { id, ...payload })
  }

  // getGroups lists the distribution lists the caller owns (the managedBy owner).
  async getGroups(): Promise<{ address: string; ldapMastered?: boolean; computed?: boolean; listType?: number; dynamic?: boolean }[]> {
    return this.get<{ address: string; ldapMastered?: boolean; computed?: boolean; listType?: number; dynamic?: boolean }[]>('/groups')
  }

  // getGroupMembers returns the members of a group the caller owns.
  async getGroupMembers(address: string): Promise<{ address: string; members?: string[] }> {
    return this.get<{ address: string; members?: string[] }>('/groups/members?address=' + encodeURIComponent(address))
  }

  // setGroupMembers replaces an owned group's members.
  async setGroupMembers(address: string, members: string[]): Promise<{ ok?: boolean }> {
    return this.put<{ ok?: boolean }>('/groups/members', { address, members })
  }

  // getPublicFolders returns the organization public folders in the caller's
  // domain that the caller may read, plus the owner key to pass to getMail.
  // Empty when the feature is disabled.
  async getPublicFolders(): Promise<{ owner?: string; folders?: PublicFolder[] }> {
    return this.get<{ owner?: string; folders?: PublicFolder[] }>('/public-folders')
  }

  // getPublicFolderMessages lists one public folder's messages by folder id.
  async getPublicFolderMessages(fid: number): Promise<{ emails?: Mail[]; total?: number }> {
    return this.get<{ emails?: Mail[]; total?: number }>(`/public-folders/${fid}/messages`)
  }

  // getPublicMessage reads one public-folder message and records per-user read state.
  async getPublicMessage(fid: number, uid: string): Promise<Mail> {
    return this.get<Mail>(`/public-message?fid=${fid}&uid=${encodeURIComponent(uid)}`)
  }

  publicAttachmentUrl(fid: number, uid: string, index: number, disposition?: 'inline' | 'attachment'): string {
    const q = disposition ? `?disposition=${encodeURIComponent(disposition)}` : ''
    return `${API_URL}/public-folders/${fid}/messages/${encodeURIComponent(uid)}/attachment/${index}${q}`
  }

  async createPublicFolder(parentId: number, name: string): Promise<{ id: number; parent_id: number; name: string }> {
    return this.post<{ id: number; parent_id: number; name: string }>('/public-folders', { parent_id: parentId, name })
  }

  async renamePublicFolder(fid: number, name: string): Promise<{ id: number; name: string }> {
    return this.patch<{ id: number; name: string }>(`/public-folders/${fid}`, { name })
  }

  async deletePublicFolder(fid: number): Promise<{ deleted: boolean }> {
    return this.delete<{ deleted: boolean }>(`/public-folders/${fid}`)
  }

  async createPublicPost(fid: number, payload: PublicPostPayload): Promise<{ id: number; uid: number; message_class: string }> {
    return this.post<{ id: number; uid: number; message_class: string }>(`/public-folders/${fid}/posts`, payload)
  }

  async updatePublicPost(fid: number, uid: string, payload: PublicPostPayload, expectedEtag?: string): Promise<{ id: number; uid: number; etag?: string; changeKey?: string }> {
    return this.put<{ id: number; uid: number; etag?: string; changeKey?: string }>(
      `/public-folders/${fid}/messages/${encodeURIComponent(uid)}`,
      expectedEtag ? { ...payload, expectedEtag } : payload,
      ifMatchHeader(expectedEtag),
    )
  }

  async deletePublicMessage(fid: number, uid: string, expectedEtag?: string): Promise<{ deleted: boolean }> {
    return this.delete<{ deleted: boolean }>(`/public-folders/${fid}/messages/${encodeURIComponent(uid)}`, ifMatchHeader(expectedEtag))
  }

  async movePublicMessage(fid: number, uid: string, payload: MovePublicMessagePayload): Promise<{ id: number | string; uid?: number; copied: boolean }> {
    return this.post<{ id: number | string; uid?: number; copied: boolean }>(`/public-folders/${fid}/messages/${encodeURIComponent(uid)}/move`, payload)
  }

  async copyFromMailboxToPublic(fid: number, messageId: string, copy: boolean): Promise<{ id: number; uid: number; copied: boolean }> {
    return this.post<{ id: number; uid: number; copied: boolean }>(`/public-folders/${fid}/messages/from-mailbox`, { message_id: messageId, copy })
  }

  async getPublicFolderACL(fid: number): Promise<PublicFolderACLResponse> {
    return this.get<PublicFolderACLResponse>(`/public-folders/${fid}/acl`)
  }

  async setPublicFolderACL(fid: number, grantee: string, rights: number, recursive: boolean): Promise<{ success: boolean }> {
    return this.post<{ success: boolean }>(`/public-folders/${fid}/acl`, { grantee, rights, recursive })
  }

  async deletePublicFolderACL(fid: number, grantee: string): Promise<{ success: boolean }> {
    return this.delete<{ success: boolean }>(`/public-folders/${fid}/acl/${encodeURIComponent(grantee)}`)
  }

  // searchDirectory resolves names/addresses from the organization directory
  // (GAL) for recipient autocomplete. Optional offset/limit for paginated browsing.
  async searchDirectory(query: string, offset?: number, limit?: number): Promise<{
    entries?: DirectoryEntry[]
    total?: number
    offset?: number
    limit?: number
  }> {
    const params = new URLSearchParams()
    if (query) params.set("q", query)
    if (offset !== undefined) params.set("offset", String(offset))
    if (limit !== undefined) params.set("limit", String(limit))
    const qs = params.toString()
    return this.get<{ entries?: DirectoryEntry[]; total?: number; offset?: number; limit?: number }>(
      `/directory${qs ? "?" + qs : ""}`
    )
  }

  // getHABTree fetches the caller's ABP-filtered department hierarchy and Org Chart.
  async getHABTree(): Promise<HABDirectory> {
    return this.get<HABDirectory>('/directory/hab')
  }

  // Custom folder management (built-in folders cannot be renamed/deleted).
  async createFolder(name: string): Promise<{ name: string; id: string }> {
    return this.post<{ name: string; id: string }>('/folders', { name })
  }

  // renameFolder renames the folder whose slug is id.
  async renameFolder(id: string, name: string): Promise<{ name: string; id: string }> {
    return this.put<{ name: string; id: string }>(`/folders/${encodeURIComponent(id)}`, { name })
  }

  // deleteFolder deletes the folder whose slug is id.
  async deleteFolder(id: string): Promise<void> {
    await this.delete(`/folders/${encodeURIComponent(id)}`)
  }

  // emptyFolder removes every message from a folder: permanently from Trash/Spam,
  // otherwise the messages move to Trash. id is a built-in slug (trash/spam) or a
  // user folder's id slug.
  async emptyFolder(id: string): Promise<{ emptied?: number }> {
    return this.post<{ emptied?: number }>(`/folders/${encodeURIComponent(id)}/empty`, {})
  }

  // Favourite (pinned) folders by slug, persisted in webmail settings.
  async getFavorites(): Promise<{ favorites?: string[] }> {
    return this.get<{ favorites?: string[] }>('/favorites')
  }

  async toggleFavorite(id: string): Promise<{ favorites?: string[] }> {
    return this.post<{ favorites?: string[] }>('/favorites/toggle', { id })
  }

  // Saved searches (persistent MAPI-style search folders).
  async listSearchFolders(): Promise<{ search_folders?: SearchFolder[] }> {
    return this.get<{ search_folders?: SearchFolder[] }>('/search-folders')
  }

  async createSearchFolder(input: SearchFolderInput): Promise<SearchFolder> {
    return this.post<SearchFolder>('/search-folders', input)
  }

  async updateSearchFolder(id: string, input: SearchFolderInput): Promise<SearchFolder> {
    return this.put<SearchFolder>(`/search-folders/${encodeURIComponent(id)}`, input)
  }

  async deleteSearchFolder(id: string): Promise<void> {
    await this.delete(`/search-folders/${encodeURIComponent(id)}`)
  }

  async getSearchFolderResults(id: string): Promise<{ emails?: Mail[]; total?: number }> {
    return this.get<{ emails?: Mail[]; total?: number }>(`/search-folders/${encodeURIComponent(id)}/results`)
  }

  async sendMail(mail: SendMailRequest): Promise<SendMailResponse> {
    return this.post<SendMailResponse>('/mail/send', mail)
  }

  async undoSend(id: string): Promise<UndoSendResult> {
    return this.post<UndoSendResult>('/mail/undo-send', { id })
  }

  async listPendingUndoSends(): Promise<PendingUndoSendItem[]> {
    const res = await this.get<{ pending?: PendingUndoSendItem[] }>('/mail/undo-send/pending')
    return res.pending ?? []
  }

  async sendNowUndo(id: string): Promise<{ ok: boolean }> {
    return this.post<{ ok: boolean }>('/mail/undo-send/send-now', { id })
  }

  async checkDLP(mail: SendMailRequest): Promise<DLPCheckResult> {
    return this.post<DLPCheckResult>('/mail/dlp-check', mail)
  }

  async getMailTips(sendingAs: string, recipients: string[]): Promise<MailTipsResponse> {
    return this.post<MailTipsResponse>('/mail/mailtips', {
      sending_as: sendingAs,
      recipients,
    })
  }

  // listScheduled returns the caller's pending/failed "send later" messages.
  async listScheduled(): Promise<ScheduledMailItem[]> {
    const res = await this.get<{ scheduled: ScheduledMailItem[] }>('/scheduled')
    return res.scheduled ?? []
  }

  // cancelScheduled cancels one scheduled message by id (removing it from the
  // Scheduled folder and the send queue).
  async cancelScheduled(id: string): Promise<void> {
    await this.post('/scheduled/cancel', { id })
  }

  async getRecurringMailSettings(): Promise<RecurringMailSettings> {
    return this.get<RecurringMailSettings>('/recurring-mail/settings')
  }

  async previewRecurringMail(payload: RecurringMailInput): Promise<RecurringMailPreview> {
    return this.post<RecurringMailPreview>('/recurring-mail/preview', payload)
  }

  async listRecurringMailRules(): Promise<RecurringMailRule[]> {
    const res = await this.get<{ rules?: RecurringMailRule[] }>('/recurring-mail/rules')
    return res.rules ?? []
  }

  async createRecurringMailRule(payload: RecurringMailInput): Promise<RecurringMailRule> {
    return this.post<RecurringMailRule>('/recurring-mail/rules', payload)
  }

  async updateRecurringMailRule(id: string, payload: RecurringMailInput): Promise<RecurringMailRule> {
    return this.put<RecurringMailRule>(`/recurring-mail/rules/${encodeURIComponent(id)}`, payload)
  }

  async deleteRecurringMailRule(id: string): Promise<void> {
    await this.delete(`/recurring-mail/rules/${encodeURIComponent(id)}`)
  }

  async pauseRecurringMailRule(id: string): Promise<RecurringMailRule> {
    return this.post<RecurringMailRule>(`/recurring-mail/rules/${encodeURIComponent(id)}/pause`, {})
  }

  async resumeRecurringMailRule(id: string): Promise<RecurringMailRule> {
    return this.post<RecurringMailRule>(`/recurring-mail/rules/${encodeURIComponent(id)}/resume`, {})
  }

  async runRecurringMailRuleNow(id: string): Promise<RecurringMailRun> {
    return this.post<RecurringMailRun>(`/recurring-mail/rules/${encodeURIComponent(id)}/run-now`, {})
  }

  async listRecurringMailRuns(params: { ruleId?: string; status?: string } = {}): Promise<RecurringMailRun[]> {
    const q = new URLSearchParams()
    if (params.ruleId) q.set('ruleId', params.ruleId)
    if (params.status) q.set('status', params.status)
    const suffix = q.toString() ? `?${q.toString()}` : ''
    const res = await this.get<{ runs?: RecurringMailRun[] }>(`/recurring-mail/runs${suffix}`)
    return res.runs ?? []
  }

  async approveRecurringMailRun(id: number): Promise<void> {
    await this.post(`/recurring-mail/runs/${id}/approve`, {})
  }

  async skipRecurringMailRun(id: number): Promise<void> {
    await this.post(`/recurring-mail/runs/${id}/skip`, {})
  }

  // saveDraft stores a draft in the Drafts folder, replacing the existing draft
  // when an id is supplied. Returns the (possibly new) draft id.
  async saveDraft(draft: {
    id?: string
    to: string[]
    cc?: string[]
    bcc?: string[]
    subject: string
    body: string
    from?: string
    is_html?: boolean
    attachments?: MailAttachment[]
    sensitivityLabelId?: string
    attachmentLabels?: string[]
  }): Promise<{ id: string; autoLabel?: SensitivityClassifyResult }> {
    return this.post<{ id: string }>('/mail/draft', draft)
  }

  async deleteMail(id: string, owner?: string): Promise<void> {
    await this.delete(`/mail/delete?id=${encodeURIComponent(id)}${ownerQuery(owner ?? this.mailboxOwner, '&')}`)
  }

  // recallMail attempts to unsend a message the caller authored: each local
  // recipient whose copy is still unread has it removed; read copies and
  // external recipients are reported back as not recalled.
  async recallMail(id: string): Promise<RecallResult> {
    return this.post<RecallResult>(this.withOwner(`/mail/recall?id=${encodeURIComponent(id)}`), {})
  }

  // recoverMail restores a soft-deleted message from the Recoverable Items
  // dumpster back to the folder it was deleted from; the response carries the
  // destination folder it was restored to.
  async recoverMail(id: string, owner?: string): Promise<{ folder: string }> {
    return this.post<{ folder: string }>(
      `/mail/recover?id=${encodeURIComponent(id)}${ownerQuery(owner ?? this.mailboxOwner, '&')}`,
      {},
    )
  }

  // setFlag sets or clears an IMAP flag (\\Seen for read, \\Flagged for star)
  // on a message so the state persists server-side. owner targets a shared
  // mailbox (it rides the query string, which the handler reads for access).
  async setFlag(id: string, flag: '\\Seen' | '\\Flagged', value: boolean, owner?: string): Promise<void> {
    await this.post(`/mail/flag${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { id, flag, value })
  }

  // setFollowup sets a message's follow-up flag: a coloured flag with an optional
  // due date ('flag'), marking it complete ('complete'), or clearing it ('clear').
  // The richer follow-up the old webmail exposed beyond the plain \Flagged star.
  async setFollowup(
    id: string,
    action: 'flag' | 'complete' | 'clear',
    color?: number,
    due?: string,
    owner?: string,
  ): Promise<void> {
    await this.post(`/mail/followup${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { id, action, color, due })
  }

  // moveMail moves a message to another folder (e.g. "inbox" to restore from
  // Trash, or "archive" to archive).
  async moveMail(id: string, to: string, owner?: string): Promise<void> {
    await this.post(`/mail/move${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { id, to })
  }

  // copyMail copies a message into another folder, leaving the original in place.
  // The target may be a built-in slug or a custom folder's display name.
  async copyMail(id: string, to: string, owner?: string): Promise<void> {
    await this.post(`/mail/copy${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { id, to })
  }

  // listRecoverable returns a folder's Recoverable Items dumpster: messages
  // soft-deleted from it that are still recoverable.
  async listRecoverable(folder: string, owner?: string): Promise<{ folder: string; items: RecoverableItem[] }> {
    return this.get<{ folder: string; items: RecoverableItem[] }>(
      `/mail/recoverable?folder=${encodeURIComponent(folder)}${ownerQuery(owner ?? this.mailboxOwner, '&')}`,
    )
  }

  // recoverFromDumpster restores a soft-deleted message back into its folder.
  async recoverFromDumpster(folder: string, id: string, owner?: string): Promise<void> {
    await this.post(`/mail/recoverable/recover${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { folder, id })
  }

  // purgeFromDumpster permanently removes a soft-deleted message from the dumpster.
  async purgeFromDumpster(folder: string, id: string, owner?: string): Promise<void> {
    await this.post(`/mail/recoverable/purge${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { folder, id })
  }

  // exportSelected downloads the given messages as one messages.zip of .eml files
  // via a same-origin anchor (the session cookie authenticates; the server names
  // and streams the file). ids are "<folder>:<uid>" message ids; the server caps
  // the count, so the caller should warn when the selection exceeds the cap.
  exportSelected(ids: string[], owner?: string): void {
    if (ids.length === 0) return
    const params = ids.map((id) => `id=${encodeURIComponent(id)}`).join('&')
    const a = document.createElement('a')
    a.href = `${API_URL}/mail/export-zip?${params}${ownerQuery(owner ?? this.mailboxOwner, '&')}`
    a.download = 'messages.zip'
    document.body.appendChild(a)
    a.click()
    a.remove()
  }

  // markAllRead marks every unread message in a folder as read in one call.
  async markAllRead(folder: string, owner?: string): Promise<{ marked?: number }> {
    return this.post<{ marked?: number }>(`/mail/mark-all-read${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { folder })
  }

  // importEml stores a base64-encoded .eml or .msg into a folder of the caller's own
  // mailbox (default Inbox).
  async importEml(file: string, folder = 'inbox', format?: 'eml' | 'msg'): Promise<{ uid?: number; folder?: string; format?: string }> {
    const body: { file: string; folder: string; format?: 'eml' | 'msg' } = { file, folder }
    if (format) body.format = format
    return this.post<{ uid?: number; folder?: string; format?: string }>('/mail/import', body)
  }

  /** Returns the same-origin download URL for full mailbox MBOX or PST export. */
  exportArchiveURL(format: 'mbox' | 'pst', folder?: string): string {
    const q = queryString({ format, folder })
    return `${API_URL}/mail/export-archive?${q}`
  }

  /** Uploads an MBOX or PST archive file into the caller's own mailbox. */
  async importArchive(
    file: File,
    format: 'mbox' | 'pst',
    dryRun = false,
    skipDedup = false,
  ): Promise<{ format: 'mbox' | 'pst'; dry_run: boolean; copied: number; skipped: number; failed: number }> {
    const form = new FormData()
    form.append('file', file)
    form.append('format', format)
    if (dryRun) form.append('dry_run', '1')
    if (skipDedup) form.append('skip_dedup', '1')
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/mail/import-archive`, {
      method: 'POST',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) {
      const data = await res.json().catch(() => ({}))
      throw new Error(data.error || `HTTP ${res.status}`)
    }
    return res.json() as Promise<{ format: 'mbox' | 'pst'; dry_run: boolean; copied: number; skipped: number; failed: number }>
  }

  // Filters
  async getFilters(): Promise<{ filters?: Filter[] }> {
    return this.get<{ filters?: Filter[] }>('/filters')
  }

  async createFilter(filter: FilterInput): Promise<Filter> {
    return this.post<Filter>('/filters', filter)
  }

  async updateFilter(id: string, filter: Partial<FilterInput>): Promise<Filter> {
    return this.put<Filter>(`/filters/${id}`, filter)
  }

  async deleteFilter(id: string): Promise<void> {
    await this.delete(`/filters/${id}`)
  }

  // reorderFilters sets the filter priority order (first id = highest priority).
  async reorderFilters(filterIds: string[]): Promise<void> {
    await this.post('/filters/reorder', { filterIds })
  }

  // runFilters applies the saved filters to the mail already in a folder (the "run
  // now" sweep), returning how many messages were examined and acted on. An omitted
  // folder is the inbox and an omitted filter is every enabled filter.
  async runFilters(opts: { folder?: string; filter?: string } = {}): Promise<{
    affected: number
    evaluated: number
  }> {
    return this.post<{ affected: number; evaluated: number }>('/filters/run', opts)
  }

  // exportRules downloads the user's filters as an Outlook .rwz file and triggers
  // a browser save. Returns the X-Rwz-Skipped summary header (or null) so the
  // caller can warn about rules/elements that could not be represented.
  async exportRules(): Promise<string | null> {
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/filters/export`, { headers, credentials: 'include' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const skipped = res.headers.get('X-Rwz-Skipped')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'rules.rwz'
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
    return skipped
  }

  // importRules uploads an Outlook .rwz file and creates filters from it. The
  // file is sent base64-encoded in a JSON body (matching the avatar upload
  // contract) so it passes the API CSRF guard, which requires application/json.
  async importRules(file: File): Promise<RwzImportResult> {
    const dataUrl = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result))
      reader.onerror = () => reject(new Error('failed to read file'))
      reader.readAsDataURL(file)
    })
    const headers: Record<string, string> = { 'Content-Type': 'application/json' }
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/filters/import`, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({ data: dataUrl }),
    })
    if (!res.ok) {
      let msg = `HTTP ${res.status}`
      try {
        const body = await res.json()
        if (body?.error) msg = body.error
      } catch {
        // non-JSON error body; keep the status message
      }
      throw new Error(msg)
    }
    return res.json()
  }

  // Sieve scripts (RFC 5228 / ManageSieve parity)
  async getSieveScripts(): Promise<SieveScriptsResponse> {
    return this.get<SieveScriptsResponse>('/sieve/scripts')
  }

  async getSieveScript(name: string): Promise<SieveScriptDetail> {
    return this.get<SieveScriptDetail>(`/sieve/scripts/${encodeURIComponent(name)}`)
  }

  async saveSieveScript(name: string, script: string, activate = false): Promise<SieveScriptDetail> {
    return this.put<SieveScriptDetail>(`/sieve/scripts/${encodeURIComponent(name)}`, { script, activate })
  }

  async deleteSieveScript(name: string): Promise<void> {
    await this.delete(`/sieve/scripts/${encodeURIComponent(name)}`)
  }

  async activateSieveScript(name: string): Promise<void> {
    await this.post(`/sieve/scripts/${encodeURIComponent(name)}/activate`, {})
  }

  async deactivateSieveScripts(): Promise<void> {
    await this.post('/sieve/deactivate', {})
  }

  async validateSieveScript(script: string): Promise<SieveValidationResult> {
    return this.post<SieveValidationResult>('/sieve/validate', { script })
  }

  async getSieveGlobalScripts(): Promise<{ scripts: string[] }> {
    return this.get<{ scripts: string[] }>('/sieve/global-scripts')
  }

  private async postRuleConversion<T>(endpoint: string, body: unknown): Promise<RuleConversionOutcome<T>> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' }
    if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`
    }
    const response = await fetch(API_URL + endpoint, {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify(body),
    })
    if (response.status === 422) {
      const data = await response.json() as T
      return { data, strictBlocked: true }
    }
    if (!response.ok) {
      let msg = `HTTP ${response.status}`
      try {
        const errBody = await response.json() as { error?: string }
        if (errBody && errBody.error) {
          msg = errBody.error
        }
      } catch {
        // Ignore non-JSON error bodies and keep HTTP status fallback.
      }
      throw new Error(msg)
    }
    const data = await response.json() as T
    return { data, strictBlocked: false }
  }

  async convertFiltersToSieve(req: RulesToSieveRequest): Promise<RuleConversionOutcome<RulesToSieveResponse>> {
    return this.postRuleConversion<RulesToSieveResponse>('/filters/to-sieve', req)
  }

  async convertSieveToFilters(req: SieveToRulesRequest): Promise<RuleConversionOutcome<SieveToRulesResponse>> {
    return this.postRuleConversion<SieveToRulesResponse>('/sieve/to-filters', req)
  }

  async testFilter(req: FilterTestRequest): Promise<RuleTestResponse> {
    return this.post<RuleTestResponse>('/filters/test', req)
  }

  async testSieveScript(req: SieveTestRequest): Promise<RuleTestResponse> {
    return this.post<RuleTestResponse>('/sieve/test', req)
  }

  // Vacation/Auto-reply
  async getVacation(): Promise<VacationAutoReply> {
    return this.get<VacationAutoReply>('/vacation')
  }

  async setVacation(vacation: VacationAutoReply): Promise<void> {
    await this.put('/vacation', vacation)
  }

  async deleteVacation(): Promise<void> {
    await this.delete('/vacation')
  }

  // Meeting handling settings the user owns (the operator keeps automatic acceptance).
  async getMeetingSettings(): Promise<MeetingSettings> {
    return this.get<MeetingSettings>('/settings/meeting')
  }

  async setMeetingSettings(settings: MeetingSettings): Promise<MeetingSettings> {
    return this.put<MeetingSettings>('/settings/meeting', settings)
  }

  // Read-receipt settings; a PUT carries the whole object.
  async getReadReceiptSettings(): Promise<ReadReceiptSettings> {
    return this.get<ReadReceiptSettings>('/settings/read-receipts')
  }

  async setReadReceiptSettings(settings: ReadReceiptSettings): Promise<ReadReceiptSettings> {
    return this.put<ReadReceiptSettings>('/settings/read-receipts', settings)
  }

  async getUndoSendSettings(): Promise<UndoSendSettings> {
    return this.get<UndoSendSettings>('/settings/undo-send')
  }

  async setUndoSendSettings(settings: UndoSendSettings): Promise<UndoSendSettings> {
    return this.put<UndoSendSettings>('/settings/undo-send', settings)
  }

  // answerReadReceipt sends the read receipt an opened message asks for, or
  // declines it so no later read sends it.
  async answerReadReceipt(id: string, send: boolean): Promise<void> {
    await this.post('/mail/read-receipt', { id, send })
  }

  // Search
  async search(query: string, owner?: string): Promise<SearchResponse> {
    return this.get<SearchResponse>(
      `/search?q=${encodeURIComponent(query)}${ownerQuery(owner ?? this.mailboxOwner, '&')}`,
    )
  }

  // Threads. The inbox is grouped into conversations server-side; an optional
  // owner targets a shared mailbox the caller has access to.
  async getThreads(owner?: string): Promise<ThreadsResponse> {
    return this.get<ThreadsResponse>(`/threads${ownerQuery(owner ?? this.mailboxOwner, '?')}`)
  }

  async getThread(id: string): Promise<{ thread?: Thread }> {
    return this.get<{ thread?: Thread }>(`/threads/${id}`)
  }

  private buildSubscriptionQuery(params?: {
    q?: string
    status?: string
    sort?: string
    includeArchive?: boolean
    includeSpam?: boolean
  }): string {
    if (!params) return ''
    const qs = new URLSearchParams()
    if (params.q) qs.set('q', params.q)
    if (params.status) qs.set('status', params.status)
    if (params.sort) qs.set('sort', params.sort)
    if (params.includeArchive) qs.set('includeArchive', '1')
    if (params.includeSpam) qs.set('includeSpam', '1')
    const raw = qs.toString()
    return raw ? `?${raw}` : ''
  }

  // Newsletter & RFC 8058 Subscriptions
  async getSubscriptions(params?: {
    q?: string
    status?: string
    sort?: string
    includeArchive?: boolean
    includeSpam?: boolean
  }): Promise<SubscriptionsResponse> {
    return this.get<SubscriptionsResponse>(`/subscriptions${this.buildSubscriptionQuery(params)}`)
  }

  async unsubscribeSender(req: UnsubscribeRequest): Promise<UnsubscribeResult> {
    return this.post<UnsubscribeResult>('/subscriptions/unsubscribe', req)
  }

  async bulkSubscriptionAction(req: {
    keys: string[]
    action: 'archive' | 'delete' | 'block' | 'mark_active'
    includeArchive?: boolean
    includeSpam?: boolean
  }): Promise<SubscriptionBulkResult> {
    return this.post<SubscriptionBulkResult>('/subscriptions/bulk-action', req)
  }

  async runSenderMacro(req: SenderMacroRequest): Promise<SenderMacroResponse> {
    return this.post<SenderMacroResponse>('/mail/sender-macro', req)
  }

  // RSS / Atom Feed Folders
  async getRSSSettings(): Promise<RSSSettings> {
    return this.get<RSSSettings>('/rss/settings')
  }

  async listRSSFeeds(): Promise<RSSFeedListResponse> {
    return this.get<RSSFeedListResponse>('/rss/feeds')
  }

  async createRSSFeed(req: { url: string; name?: string; refreshIntervalSec?: number }): Promise<RSSFeed> {
    return this.post<RSSFeed>('/rss/feeds', req)
  }

  async updateRSSFeed(id: number, req: { name: string; refreshIntervalSec: number }): Promise<RSSFeed> {
    return this.put<RSSFeed>(`/rss/feeds/${id}`, req)
  }

  async deleteRSSFeed(id: number): Promise<{ ok: boolean }> {
    return this.delete<{ ok: boolean }>(`/rss/feeds/${id}`)
  }

  async refreshRSSFeed(id: number): Promise<RSSRefreshResponse> {
    return this.post<RSSRefreshResponse>(`/rss/feeds/${id}/refresh`, {})
  }

  async refreshAllRSSFeeds(): Promise<RSSRefreshAllResponse> {
    return this.post<RSSRefreshAllResponse>('/rss/refresh-all', {})
  }

  // Team OOO Overlay Board & Leave Approvals
  async getTeamOOOSettings(): Promise<TeamOOOSettings> {
    return this.get<TeamOOOSettings>('/team-ooo/settings')
  }

  async getTeamOOOSources(): Promise<TeamOOOSources> {
    return this.get<TeamOOOSources>('/team-ooo/sources')
  }

  async getTeamOOOBoard(params: {
    sourceType: 'department' | 'group' | 'workspace'
    sourceId: string
    start?: string
    end?: string
  }): Promise<TeamOOOBoard> {
    const qs = new URLSearchParams()
    qs.set('sourceType', params.sourceType)
    qs.set('sourceId', params.sourceId)
    if (params.start) qs.set('start', params.start)
    if (params.end) qs.set('end', params.end)
    return this.get<TeamOOOBoard>(`/team-ooo/board?${qs.toString()}`)
  }

  async listLeaveRequests(scope: 'mine' | 'approvals' = 'mine', status?: string): Promise<{ requests: LeaveRequestItem[] }> {
    const qs = new URLSearchParams({ scope })
    if (status) qs.set('status', status)
    return this.get<{ requests: LeaveRequestItem[] }>(`/team-ooo/requests?${qs.toString()}`)
  }

  async createLeaveRequest(req: {
    leaveType: 'vacation' | 'sick' | 'personal' | 'remote' | 'holiday'
    startDate: string
    endDate: string
    reason?: string
  }): Promise<LeaveRequestItem> {
    return this.post<LeaveRequestItem>('/team-ooo/requests', req)
  }

  async decideLeaveRequest(id: number, decision: 'approved' | 'rejected', note?: string): Promise<LeaveRequestItem> {
    return this.post<LeaveRequestItem>(`/team-ooo/requests/${id}/decide`, { decision, note })
  }

  async cancelLeaveRequest(id: number): Promise<LeaveRequestItem> {
    return this.post<LeaveRequestItem>(`/team-ooo/requests/${id}/cancel`, {})
  }

  // Follow-up Mini Kanban board
  async getKanbanSettings(owner?: string): Promise<KanbanSettings> {
    return this.get<KanbanSettings>(`/kanban/settings${ownerQuery(owner ?? this.mailboxOwner, '?')}`)
  }

  async getKanbanBoard(owner?: string): Promise<KanbanBoard> {
    return this.get<KanbanBoard>(`/kanban/board${ownerQuery(owner ?? this.mailboxOwner, '?')}`)
  }

  async moveKanbanCard(id: string, column: KanbanColumn | 'none', owner?: string): Promise<KanbanMoveResponse> {
    return this.post<KanbanMoveResponse>(`/kanban/move${ownerQuery(owner ?? this.mailboxOwner, '?')}`, { id, column })
  }

  // Disposable Masked Emails
  async getMaskedEmails(params?: {
    q?: string
    state?: string
    includeDeleted?: boolean
  }): Promise<MaskedEmailsResponse> {
    const qs = new URLSearchParams()
    if (params?.q) qs.set('q', params.q)
    if (params?.state) qs.set('state', params.state)
    if (params?.includeDeleted) qs.set('includeDeleted', '1')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return this.get<MaskedEmailsResponse>(`/masked-emails${suffix}`)
  }

  async createMaskedEmail(req: MaskedEmailCreateInput): Promise<MaskedEmailItem> {
    return this.post<MaskedEmailItem>('/masked-emails', req)
  }

  async updateMaskedEmail(id: string, req: MaskedEmailUpdateInput): Promise<MaskedEmailItem> {
    return this.put<MaskedEmailItem>(`/masked-emails/${encodeURIComponent(id)}`, req)
  }

  async deleteMaskedEmail(id: string): Promise<MaskedEmailItem> {
    return this.delete<MaskedEmailItem>(`/masked-emails/${encodeURIComponent(id)}`)
  }

  // Self-service Alias Requests
  async getAliasRequests(): Promise<AliasRequestsResponse> {
    return this.get<AliasRequestsResponse>('/alias-requests')
  }

  async createAliasRequest(req: AliasRequestCreateInput): Promise<AliasRequestItem> {
    return this.post<AliasRequestItem>('/alias-requests', req)
  }

  async cancelAliasRequest(id: number): Promise<AliasRequestItem> {
    return this.delete<AliasRequestItem>(`/alias-requests/${encodeURIComponent(String(id))}`)
  }

  // Central signatures preview & Mail Merge
  async getCentralSignaturePreview(direction: 'internal' | 'external', from?: string): Promise<CentralSignaturePreview> {
    const qs = new URLSearchParams({ direction })
    if (from) qs.set('from', from)
    return this.get<CentralSignaturePreview>(`/signatures/central-preview?${qs.toString()}`)
  }

  async getMailMergeSettings(): Promise<MailMergeSettings> {
    return this.get<MailMergeSettings>('/mail-merge/settings')
  }

  async getMailMergeSources(): Promise<{ sources: MailMergeSource[] }> {
    return this.get<{ sources: MailMergeSource[] }>('/mail-merge/sources')
  }

  async previewMailMerge(req: MailMergePayload): Promise<MailMergePreviewResponse> {
    return this.post<MailMergePreviewResponse>('/mail-merge/preview', req)
  }

  async createMailMergeJob(req: MailMergePayload): Promise<MailMergeJob> {
    return this.post<MailMergeJob>('/mail-merge/jobs', req)
  }

  async listMailMergeJobs(): Promise<{ jobs: MailMergeJob[] }> {
    return this.get<{ jobs: MailMergeJob[] }>('/mail-merge/jobs')
  }

  async getMailMergeJob(id: string): Promise<MailMergeJob> {
    return this.get<MailMergeJob>(`/mail-merge/jobs/${encodeURIComponent(id)}`)
  }

  async cancelMailMergeJob(id: string): Promise<MailMergeJob> {
    return this.post<MailMergeJob>(`/mail-merge/jobs/${encodeURIComponent(id)}/cancel`, {})
  }

  // Push notifications
  async getVapidPublicKey(): Promise<{ key?: string }> {
    return this.get<{ key?: string }>('/push/vapid-public-key')
  }

  async subscribePush(subscription: PushSubscription): Promise<void> {
    await this.post('/push/subscribe', subscription)
  }

  async unsubscribePush(endpoint: string): Promise<void> {
    await this.delete(`/push/unsubscribe?endpoint=${encodeURIComponent(endpoint)}`)
  }

  async getPushSubscriptions(): Promise<{ subscriptions?: PushSubscription[] }> {
    return this.get<{ subscriptions?: PushSubscription[] }>('/push/subscriptions')
  }

  async getMobilePushStatus(): Promise<MobilePushStatus> {
    return this.get<MobilePushStatus>('/mobile-push/status')
  }

  async listMobilePushDevices(): Promise<{ devices: MobilePushDevice[] }> {
    return this.get<{ devices: MobilePushDevice[] }>('/mobile-push/devices')
  }

  async registerMobilePushDevice(payload: RegisterMobilePushPayload): Promise<{ device: MobilePushDevice }> {
    return this.post<{ device: MobilePushDevice }>('/mobile-push/devices', payload)
  }

  async deleteMobilePushDevice(id: number): Promise<void> {
    await this.delete(`/mobile-push/devices/${id}`)
  }

  async testMobilePushDevice(id: number): Promise<{ ok: boolean; outcome: string; http_status: number; error?: string }> {
    return this.post<{ ok: boolean; outcome: string; http_status: number; error?: string }>(`/mobile-push/devices/${id}/test`, {})
  }

  // Shared mailboxes
  async getSharedMailboxes(): Promise<{ shared_mailboxes?: SharedMailbox[] }> {
    return this.get<{ shared_mailboxes?: SharedMailbox[] }>('/mailboxes/shared')
  }

  async getSharedAsOwner(): Promise<{ shared_as_owner?: string[] }> {
    return this.get<{ shared_as_owner?: string[] }>('/mailboxes/shared-as-owner')
  }

  // Folder ACL (RFC 4314), owner/mailbox are canonical names (INBOX, custom-folder, etc.)
  async getACL(owner: string, mailbox: string): Promise<{ owner: string; mailbox: string; acl: ACLEntry[] }> {
    return this.get(`/mailboxes/${encodeURIComponent(owner)}/${encodeURIComponent(mailbox)}/acl`)
  }

  async setACL(owner: string, mailbox: string, grantee: string, rights: number, recursive = false): Promise<{ success: boolean }> {
    return this.post(`/mailboxes/${encodeURIComponent(owner)}/${encodeURIComponent(mailbox)}/acl`, { grantee, rights, recursive })
  }

  async deleteACL(owner: string, mailbox: string, grantee: string): Promise<{ success: boolean }> {
    return this.delete(`/mailboxes/${encodeURIComponent(owner)}/${encodeURIComponent(mailbox)}/acl/${encodeURIComponent(grantee)}`)
  }

  // Sender identities for compose
  // getIdentities returns the caller's own send-as addresses (primary + aliases),
  // each authorized by the send gate without a delegation grant.
  async getIdentities(): Promise<string[]> {
    const res = await this.get<{ identities?: string[] }>('/identities')
    return res.identities || []
  }

  async getSenderIdentities(personalEmail: string): Promise<SenderIdentity[]> {
    const [sharedResult, ownAddrs] = await Promise.all([
      this.getSharedMailboxes(),
      this.getIdentities().catch(() => [] as string[]),
    ])

    const identities: SenderIdentity[] = []
    const seen = new Set<string>()

    // Add personal identity (user's own mailbox)
    identities.push({
      email: personalEmail,
      displayName: personalEmail,
      type: 'personal',
      canSend: true
    })
    seen.add(personalEmail.toLowerCase())

    // Add the caller's own aliases as send-as identities (General send-as). The
    // backend authorizes these directly, so they need no delegation grant.
    for (const addr of ownAddrs) {
      const key = addr.toLowerCase()
      if (seen.has(key)) continue
      seen.add(key)
      identities.push({
        email: addr,
        displayName: addr,
        type: 'send-as',
        canSend: true,
      })
    }

    // Add identities from shared mailboxes
    if (sharedResult.shared_mailboxes) {
      for (const mb of sharedResult.shared_mailboxes) {
        const key = mb.owner.toLowerCase()
        if (seen.has(key)) continue
        seen.add(key)
        identities.push(sharedSenderIdentity(mb))
      }
    }

    return identities
  }

  // Diagnostics
  async getDiagnostics(): Promise<{ errors?: DiagnosticEntry[] }> {
    return this.get<{ errors?: DiagnosticEntry[] }>('/mail/diagnostics')
  }

  async getMailboxDiagnostics(mailbox: string): Promise<{ errors?: DiagnosticEntry[] }> {
    return this.get<{ errors?: DiagnosticEntry[] }>(`/mail/diagnostics?mailbox=${encodeURIComponent(mailbox)}`)
  }

  // Contacts (CardDAV-backed)
  async getContacts(owner?: string): Promise<{ contacts?: Contact[]; total?: number }> {
    return this.get<{ contacts?: Contact[]; total?: number }>(withOwnerQuery('/contacts', owner))
  }

  async createContact(contact: { name: string; email: string; phone?: string; company?: string; is_group?: boolean; members?: string[] }, owner?: string): Promise<{ contact?: Contact; status?: string }> {
    return this.post<{ contact?: Contact; status?: string }>(withOwnerQuery('/contacts', owner), contact)
  }

  async updateContact(
    id: string,
    contact: { name: string; email: string; phone?: string; company?: string; is_group?: boolean; members?: string[]; expectedEtag?: string; expectedChangeKey?: string },
    owner?: string,
    expectedEtag?: string,
  ): Promise<{ contact?: Contact; status?: string }> {
    const etag = expectedEtag || contact.expectedEtag
    const body = etag ? { ...contact, expectedEtag: etag } : contact
    return this.put<{ contact?: Contact; status?: string }>(withOwnerQuery(`/contacts/${id}`, owner), body, ifMatchHeader(etag))
  }

  async deleteContact(id: string, owner?: string, expectedEtag?: string): Promise<void> {
    await this.delete(withOwnerQuery(`/contacts/${id}`, owner), ifMatchHeader(expectedEtag))
  }

  // Contact photo: GET streams JPEG bytes (img src friendly, cookie-auth); PUT
  // uploads a multipart file; DELETE removes it. The raw fetch is deliberate:
  // the JSON request wrapper sets Content-Type: application/json, but a
  // multipart body must let the browser set its own boundary.
  contactPhotoUrl(id: string): string {
    return `${API_URL}/contacts/${encodeURIComponent(id)}/photo`
  }

  // contactVCardUrl is the per-contact vCard download (text/vcard). Backend sets
  // Content-Disposition attachment, so pointing an <a download> at it saves the .vcf.
  contactVCardUrl(id: string): string {
    return `${API_URL}/contacts/${encodeURIComponent(id)}/vcard`
  }

  exportContactsUrl(format: 'vcf' | 'csv', version?: '4.0' | '3.0'): string {
    const params: Record<string, string> = { format }
    if (format === 'vcf' && version) params.version = version
    return `${API_URL}/contacts/export?${queryString(params)}`
  }

  async exportContacts(format: 'vcf' | 'csv', version?: '4.0' | '3.0'): Promise<Blob> {
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(this.exportContactsUrl(format, version), {
      headers,
      credentials: 'include',
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return res.blob()
  }

  async importContacts(
    file: File,
    options: { duplicatePolicy?: ContactDuplicatePolicy; dryRun?: boolean; format?: 'vcf' | 'csv' } = {},
  ): Promise<ContactImportSummary> {
    const form = new FormData()
    form.append('file', file)
    if (options.format) form.append('format', options.format)
    if (options.duplicatePolicy) form.append('duplicate_policy', options.duplicatePolicy)
    if (options.dryRun) form.append('dry_run', '1')
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/contacts/import`, {
      method: 'POST',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) {
      const data = await res.json().catch(() => ({}))
      throw new Error(data.error || `HTTP ${res.status}`)
    }
    return res.json() as Promise<ContactImportSummary>
  }

  async uploadContactPhoto(id: string, file: File): Promise<void> {
    const form = new FormData()
    form.append('file', file)
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(this.contactPhotoUrl(id), {
      method: 'PUT',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
  }

  async deleteContactPhoto(id: string): Promise<void> {
    await this.delete(`/contacts/${id}/photo`)
  }

  async getContactDedupSettings(): Promise<ContactDedupSettings> {
    return this.get<ContactDedupSettings>('/contacts/dedup/settings')
  }

  async scanContactDuplicates(
    options: { cross_folder?: boolean; threshold?: number },
    owner?: string,
  ): Promise<{ total_contacts: number; clusters: ContactDuplicateCluster[] }> {
    return this.post(withOwnerQuery('/contacts/dedup/scan', owner), options)
  }

  async mergeContactDuplicates(
    payload: { primary_id: number; secondary_ids: number[]; overrides?: Record<string, string>; dry_run?: boolean },
    owner?: string,
  ): Promise<{ history_id?: number; primary_id: number; secondary_ids: number[] }> {
    return this.post(withOwnerQuery('/contacts/dedup/merge', owner), payload)
  }

  async batchMergeContactDuplicates(
    payload: { cross_folder?: boolean; threshold?: number; min_confidence?: number; cluster_ids?: string[] },
    owner?: string,
  ): Promise<{ cluster_count: number; merged_count: number }> {
    return this.post(withOwnerQuery('/contacts/dedup/batch-merge', owner), payload)
  }

  async getContactMergeHistory(owner?: string): Promise<{ history: ContactMergeHistoryItem[] }> {
    return this.get(withOwnerQuery('/contacts/dedup/history', owner))
  }

  async undoContactMerge(id: number, owner?: string): Promise<{ ok: boolean }> {
    return this.post(withOwnerQuery(`/contacts/dedup/undo/${id}`, owner), {})
  }

  async scanContactEnrichment(
    options: { allow_gal?: boolean; allow_mail?: boolean; max_messages?: number },
    owner?: string,
  ): Promise<{ total_contacts: number; scanned_mail: number; suggestions: ContactEnrichSuggestion[] }> {
    return this.post(withOwnerQuery('/contacts/enrich/scan', owner), options)
  }

  async applyContactEnrichment(
    items: { contact_id: number; changes: ContactEnrichSuggestion['changes'] }[],
    owner?: string,
  ): Promise<{ updated_contacts: number; updated_fields: number; skipped: number }> {
    return this.post(withOwnerQuery('/contacts/enrich/apply', owner), { items })
  }

  // Calendar (CalDAV-backed)
  async getCalendarEvents(range?: { start: string; end: string }, owner?: string): Promise<{ events?: CalendarEvent[] }> {
    // When a range is given, scope the export to that window (RFC3339); the
    // backend prunes out-of-range appointments before the costly iCal export.
    const qs = range
      ? `?start=${encodeURIComponent(range.start)}&end=${encodeURIComponent(range.end)}`
      : ''
    return this.get<{ events?: CalendarEvent[] }>(withOwnerQuery(`/calendar/events${qs}`, owner))
  }

  // getReminders lists the due reminders (appointments + tasks) the server has
  // computed from PidLidReminderSet/Time; the popup renders these directly.
  async getReminders(): Promise<{ reminders?: Reminder[] }> {
    return this.get<{ reminders?: Reminder[] }>('/reminders')
  }

  // dismissReminder clears a reminder server-side (PidLidReminderSet=false) so it
  // never fires again, persistent, unlike the old session-only dismissal.
  async dismissReminder(id: string): Promise<void> {
    await this.post(`/reminders/${encodeURIComponent(id)}/dismiss`, {})
  }

  // snoozeReminder postpones a reminder by minutes server-side (advances
  // PidLidReminderTime) so it re-fires after the snooze window across sessions.
  async snoozeReminder(id: string, minutes: number): Promise<void> {
    await this.post(`/reminders/${encodeURIComponent(id)}/snooze`, { minutes })
  }

  async createCalendarEvent(event: CalendarEventInput, owner?: string): Promise<CalendarEvent> {
    return this.post<CalendarEvent>(withOwnerQuery('/calendar/events', owner), event)
  }

  async updateCalendarEvent(uid: string, event: CalendarEventInput, owner?: string, expectedEtag?: string): Promise<CalendarEvent> {
    const etag = expectedEtag || event.expectedEtag
    const body = etag ? { ...event, expectedEtag: etag } : event
    return this.put<CalendarEvent>(withOwnerQuery(`/calendar/events/${encodeURIComponent(uid)}`, owner), body, ifMatchHeader(etag))
  }

  async deleteCalendarEvent(uid: string, owner?: string, expectedEtag?: string): Promise<void> {
    await this.delete(withOwnerQuery(`/calendar/events/${encodeURIComponent(uid)}`, owner), ifMatchHeader(expectedEtag))
  }

  async listCalendarAttachments(uid: string): Promise<CalendarAttachment[]> {
    const res = await this.get<{ attachments?: CalendarAttachment[] }>(
      `/calendar/events/${encodeURIComponent(uid)}/attachments`,
    )
    return res.attachments ?? []
  }

  async uploadCalendarAttachment(uid: string, file: File, recurrenceId?: string): Promise<CalendarAttachment> {
    const form = new FormData()
    form.append('file', file)
    if (recurrenceId) form.append('recurrenceId', recurrenceId)
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/calendar/events/${encodeURIComponent(uid)}/attachments`, {
      method: 'POST',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) {
      const data = await res.json().catch(() => ({}))
      throw new Error(data.error || `HTTP ${res.status}`)
    }
    return res.json() as Promise<CalendarAttachment>
  }

  calendarAttachmentDownloadUrl(uid: string, managedId: string): string {
    return `${API_URL}/calendar/events/${encodeURIComponent(uid)}/attachments/${encodeURIComponent(managedId)}`
  }

  async deleteCalendarAttachment(uid: string, managedId: string): Promise<void> {
    await this.delete(`/calendar/events/${encodeURIComponent(uid)}/attachments/${encodeURIComponent(managedId)}`)
  }

  // moveCalendarOccurrence moves one instance of a series, named by the instant a
  // listing reported as its occurrence; the other instances stay.
  async moveCalendarOccurrence(uid: string, occurrence: string, start: string, end: string, owner?: string): Promise<void> {
    await this.put(withOwnerQuery(`/calendar/events/${encodeURIComponent(uid)}/occurrence`, owner), { occurrence, start, end })
  }

  // deleteCalendarOccurrence removes one instance of a series.
  async deleteCalendarOccurrence(uid: string, occurrence: string, owner?: string): Promise<void> {
    await this.delete(withOwnerQuery(`/calendar/events/${encodeURIComponent(uid)}/occurrence?at=${encodeURIComponent(occurrence)}`, owner))
  }

  // Calendar management (multi-calendar)
  async getCalendars(owner?: string): Promise<{ calendars?: Calendar[] }> {
    return this.get<{ calendars?: Calendar[] }>(withOwnerQuery('/calendar/calendars', owner))
  }

  async createCalendar(cal: CalendarInput, owner?: string): Promise<Calendar> {
    return this.post<Calendar>(withOwnerQuery('/calendar/calendars', owner), cal)
  }

  async updateCalendar(id: string, cal: Partial<CalendarInput>, owner?: string): Promise<Calendar> {
    return this.patch<Calendar>(withOwnerQuery(`/calendar/calendars/${encodeURIComponent(id)}`, owner), cal)
  }

  async deleteCalendar(id: string, owner?: string): Promise<void> {
    await this.delete(withOwnerQuery(`/calendar/calendars/${encodeURIComponent(id)}`, owner))
  }

  // Calendar display settings (per-user, persisted in the shared webmail settings
  // blob, not client-side: the week-start day, time-grid resolution, and working-
  // hours window must survive a reload and apply cross-protocol). firstDayOfWeek
  // is 0=Sun..6=Sat (default 1); resolution is 5/10/15/30/60 min (default 30);
  // workDayStart/End are hours 0-23 (default 9-18); showNonWorkingHours defaults true.
  async getCalendarSettings(): Promise<CalendarSettings> {
    return this.get<CalendarSettings>('/calendar/settings')
  }

  async setCalendarSettings(s: CalendarSettings): Promise<CalendarSettings> {
    return this.put<CalendarSettings>('/calendar/settings', s)
  }

  // Appearance settings (theme/language/date+time format/name display/unread
  // toggles), DB-backed via PrWebmailSettings (no localStorage).
  async getAppearanceSettings(): Promise<AppearanceSettings> {
    return this.get<AppearanceSettings>('/settings/appearance')
  }

  async setAppearanceSettings(s: AppearanceSettings): Promise<AppearanceSettings> {
    return this.put<AppearanceSettings>('/settings/appearance', s)
  }

  // resetSettings drops every webmail-owned settings key (appearance, calendar,
  // preferences); the next GET repopulates from defaults.
  async resetSettings(): Promise<void> {
    await this.post<{ ok: boolean }>('/settings/reset', {})
  }

  // getRooms lists the organization's bookable rooms for the room picker.
  async getRooms(): Promise<{ rooms?: Room[] }> {
    return this.get<{ rooms?: Room[] }>('/rooms')
  }

  async createRoomKioskSession(slug: string, token: string): Promise<{ ok: boolean; slug: string; roomEmail: string; pinRequired: boolean }> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/session`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async getRoomKioskDisplay(slug: string): Promise<{ display: RoomDisplayState; cateringItems: CateringCatalogItem[] }> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/display`, {
      credentials: 'include',
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async bookRoomNow(slug: string, payload: { pin?: string; durationMinutes: number; subject?: string; organizerName?: string; organizerEmail?: string }): Promise<{ icalUid: string; start: string; end: string }> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/book-now`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async checkInRoomKiosk(slug: string, payload: { pin?: string; icalUid: string; occurrenceStart: string; occurrenceEnd?: string }): Promise<void> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/check-in`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
  }

  async endRoomMeetingEarly(slug: string, payload: { pin?: string; icalUid: string; occurrenceStart: string }): Promise<void> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/end-early`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
  }

  async createPublicRoomServiceRequest(slug: string, payload: {
    pin?: string
    icalUid?: string
    occurrenceStart?: string
    occurrenceEnd?: string
    requestType: 'catering' | 'equipment'
    cateringItemId?: number
    itemName?: string
    equipmentEmail?: string
    quantity: number
    notes?: string
  }): Promise<RoomServiceRequest> {
    const res = await fetch(`/api/v1/public/rooms/${encodeURIComponent(slug)}/service-requests`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async getCateringCatalog(): Promise<{ items: CateringCatalogItem[]; enabled: boolean }> {
    return this.get<{ items: CateringCatalogItem[]; enabled: boolean }>('/rooms/catering-catalog')
  }

  async listMyRoomServiceRequests(room?: string): Promise<{ requests: RoomServiceRequest[] }> {
    const qs = room ? `?room=${encodeURIComponent(room)}` : ''
    return this.get<{ requests: RoomServiceRequest[] }>(`/rooms/service-requests${qs}`)
  }

  async createRoomServiceRequest(payload: {
    roomEmail: string
    eventUid?: string
    icalUid?: string
    occurrenceStart?: string
    occurrenceEnd?: string
    requestType: 'catering' | 'equipment'
    cateringItemId?: number
    itemName?: string
    equipmentEmail?: string
    quantity: number
    notes?: string
  }): Promise<RoomServiceRequest> {
    return this.post<RoomServiceRequest>('/rooms/service-requests', payload)
  }

  async cancelRoomServiceRequest(id: number): Promise<RoomServiceRequest> {
    return this.post<RoomServiceRequest>(`/rooms/service-requests/${id}/cancel`, {})
  }

  async checkInRoomUser(payload: { roomEmail: string; icalUid: string; occurrenceStart: string }): Promise<void> {
    await this.post('/rooms/check-in', payload)
  }

  // getFreeBusy returns busy intervals and working hours for the given users.
  async getFreeBusy(
    users: string[],
    start: string,
    end: string
  ): Promise<{ freeBusy?: UserFreeBusy[] }> {
    const params = new URLSearchParams({ users: users.join(','), start, end })
    return this.get<{ freeBusy?: UserFreeBusy[] }>(`/calendar/freebusy?${params.toString()}`)
  }

  async findMeetingTime(params: {
    users: string[]
    start: string
    end: string
    duration: number
    step?: number
    limit?: number
  }): Promise<{ suggestions?: TimeSuggestion[] }> {
    const q = new URLSearchParams({
      users: params.users.join(','),
      start: params.start,
      end: params.end,
      duration: String(params.duration),
    })
    if (params.step) q.set('step', String(params.step))
    if (params.limit) q.set('limit', String(params.limit))
    return this.get<{ suggestions?: TimeSuggestion[] }>(`/calendar/find-time?${q.toString()}`)
  }

  async checkSeriesConflicts(params: {
    start: string
    end?: string
    allDay?: boolean
    recurrence: string
    timezone?: string
    exDates?: string[]
    targets: string[]
    horizonDays?: number
    excludeUid?: string
  }): Promise<SeriesConflictsResponse> {
    return this.post<SeriesConflictsResponse>('/calendar/series-conflicts', params)
  }

  async previewTimezoneDST(params: {
    start: string
    end?: string
    allDay?: boolean
    recurrence?: string
    timezone?: string
    exDates?: string[]
    participants: string[]
    horizonDays?: number
  }): Promise<TimezonePreviewResponse> {
    return this.post<TimezonePreviewResponse>('/calendar/timezone-preview', params)
  }

  exportCalendarICSUrl(calendarId: string): string {
    return `/api/v1/calendar/calendars/${encodeURIComponent(calendarId || 'calendar')}/ics`
  }

  async importCalendarICS(
    file: File,
    options: { calendarId: string; mode: CalendarImportMode; dryRun: boolean },
  ): Promise<CalendarImportResult> {
    const form = new FormData()
    form.append('file', file)
    form.append('calendarId', options.calendarId)
    form.append('mode', options.mode)
    form.append('dryRun', options.dryRun ? 'true' : 'false')
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(`${API_URL}/calendar/import`, {
      method: 'POST',
      headers,
      body: form,
      credentials: 'include',
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async listCalendarSubscriptions(): Promise<{
    subscriptions?: CalendarSubscription[]
    enabled?: boolean
    maxPerUser?: number
    minRefreshSec?: number
  }> {
    return this.get('/calendar/subscriptions')
  }

  async createCalendarSubscription(input: {
    name: string
    url: string
    color: string
    refreshIntervalSec?: number
  }): Promise<CalendarSubscription> {
    return this.post('/calendar/subscriptions', input)
  }

  async updateCalendarSubscription(
    id: number,
    input: { name?: string; color?: string; enabled?: boolean; refreshIntervalSec?: number },
  ): Promise<CalendarSubscription> {
    return this.put(`/calendar/subscriptions/${id}`, input)
  }

  async deleteCalendarSubscription(id: number): Promise<void> {
    await this.delete(`/calendar/subscriptions/${id}`)
  }

  async syncCalendarSubscription(id: number): Promise<CalendarSubscription> {
    return this.post(`/calendar/subscriptions/${id}/sync`, {})
  }

  async listHolidayPacks(): Promise<{ packs?: HolidayPack[] }> {
    return this.get('/calendar/holidays/packs')
  }

  async setHolidaySubscription(input: {
    code: string
    enabled: boolean
    color?: string
  }): Promise<HolidayPack> {
    return this.put('/calendar/holidays/subscriptions', input)
  }

  holidayPackICSUrl(code: string): string {
    return `/api/v1/calendar/holidays/packs/${encodeURIComponent(code)}/ics`
  }

  async listCalendarPublicLinks(): Promise<{
    links?: CalendarPublicLink[]
    enabled?: boolean
    maxDetailLevel?: 'availability' | 'limited' | 'full'
    maxLinks?: number
  }> {
    return this.get('/calendar/public-links')
  }

  async createCalendarPublicLink(input: {
    calendarId: string
    label: string
    detailLevel: 'availability' | 'limited' | 'full'
    expiresAt?: number
  }): Promise<CalendarPublicLink> {
    return this.post('/calendar/public-links', input)
  }

  async updateCalendarPublicLink(
    id: number,
    input: { label?: string; detailLevel?: 'availability' | 'limited' | 'full'; enabled?: boolean; expiresAt?: number },
  ): Promise<CalendarPublicLink> {
    return this.put(`/calendar/public-links/${id}`, input)
  }

  async rotateCalendarPublicLink(id: number): Promise<CalendarPublicLink> {
    return this.post(`/calendar/public-links/${id}/rotate`, {})
  }

  async deleteCalendarPublicLink(id: number): Promise<void> {
    await this.delete(`/calendar/public-links/${id}`)
  }

  async getPublicCalendar(token: string, range?: { start: string; end: string }): Promise<PublicCalendarResponse> {
    const qs = range ? `?${new URLSearchParams({ start: range.start, end: range.end }).toString()}` : ''
    const res = await fetch(`/api/v1/public/calendar/${encodeURIComponent(token)}${qs}`)
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  // Meeting Polls (FindTime)
  async listMeetingPolls(): Promise<MeetingPollListResponse> {
    return this.get<MeetingPollListResponse>('/meeting-polls')
  }

  async createMeetingPoll(input: CreateMeetingPollInput): Promise<MeetingPoll> {
    return this.post<MeetingPoll>('/meeting-polls', input)
  }

  async getMeetingPoll(id: string): Promise<MeetingPoll> {
    return this.get<MeetingPoll>(`/meeting-polls/${encodeURIComponent(id)}`)
  }

  async addMeetingPollSlot(id: string, start: string, end: string): Promise<MeetingPollSlot> {
    return this.post<MeetingPollSlot>(`/meeting-polls/${encodeURIComponent(id)}/slots`, { start, end })
  }

  async finalizeMeetingPoll(id: string, slotId: number): Promise<{ ok: boolean; status: string; eventId: number }> {
    return this.post<{ ok: boolean; status: string; eventId: number }>(`/meeting-polls/${encodeURIComponent(id)}/finalize`, { slotId })
  }

  async cancelMeetingPoll(id: string): Promise<void> {
    await this.post(`/meeting-polls/${encodeURIComponent(id)}/cancel`, {})
  }

  async deleteMeetingPoll(id: string): Promise<void> {
    await this.delete(`/meeting-polls/${encodeURIComponent(id)}`)
  }

  async getVotingPolicy(): Promise<VotingPolicy> {
    return this.get<VotingPolicy>('/voting/policy')
  }

  async submitMailVote(input: { messageId: string; optionId?: number; optionLabel?: string; comment?: string }): Promise<MailVoteResult> {
    return this.post<MailVoteResult>('/mail/vote', input)
  }

  async getVotingSummary(id: string): Promise<MailVotingInfo> {
    return this.get<MailVotingInfo>(`/mail/voting-summary?id=${encodeURIComponent(id)}`)
  }

  async getPublicPoll(token: string, voterToken?: string): Promise<PublicPollView> {
    const qs = voterToken ? `?p=${encodeURIComponent(voterToken)}` : ''
    const res = await fetch(`/api/v1/public/polls/${encodeURIComponent(token)}${qs}`)
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  async submitPublicPollVote(token: string, input: {
    voterToken?: string
    email?: string
    name?: string
    votes: Record<string, PollVoteValue>
  }): Promise<{ ok: boolean; autoScheduled: boolean }> {
    const res = await fetch(`/api/v1/public/polls/${encodeURIComponent(token)}/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    })
    if (!res.ok) {
      const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }))
      throw new Error(errBody.error || `HTTP ${res.status}`)
    }
    return res.json()
  }

  // Tasks (CalDAV VTODO-backed)
  async getTasks(owner?: string): Promise<{ tasks?: Task[] }> {
    return this.get<{ tasks?: Task[] }>(withOwnerQuery('/tasks', owner))
  }

  async createTask(task: TaskInput, owner?: string): Promise<Task> {
    return this.post<Task>(withOwnerQuery('/tasks', owner), task)
  }

  async updateTask(uid: string, task: TaskInput, owner?: string, expectedEtag?: string): Promise<Task> {
    const etag = expectedEtag || task.expectedEtag
    const body = etag ? { ...task, expectedEtag: etag } : task
    return this.put<Task>(withOwnerQuery(`/tasks/${encodeURIComponent(uid)}`, owner), body, ifMatchHeader(etag))
  }

  async deleteTask(uid: string, owner?: string, expectedEtag?: string): Promise<void> {
    await this.delete(withOwnerQuery(`/tasks/${encodeURIComponent(uid)}`, owner), ifMatchHeader(expectedEtag))
  }

  async listItemRevisions(
    kind: RevisionItemKind,
    id: string,
    opts?: { owner?: string; folderId?: number; limit?: number },
  ): Promise<ItemRevisionsResponse> {
    const base = revisionBasePath(kind, id, opts?.folderId, opts?.owner)
    const sep = base.includes('?') ? '&' : '?'
    const url = opts?.limit ? `${base}${sep}limit=${opts.limit}` : base
    return this.get<ItemRevisionsResponse>(url)
  }

  async getItemRevision(
    kind: RevisionItemKind,
    id: string,
    revId: number,
    opts?: { owner?: string; folderId?: number },
  ): Promise<ItemRevision> {
    const enc = encodeURIComponent(id)
    const base = kind === 'contact'
      ? withOwnerQuery(`/contacts/${enc}/revisions/${revId}`, opts?.owner)
      : kind === 'event'
        ? withOwnerQuery(`/calendar/events/${enc}/revisions/${revId}`, opts?.owner)
        : kind === 'task'
          ? withOwnerQuery(`/tasks/${enc}/revisions/${revId}`, opts?.owner)
          : `/public-folders/${opts?.folderId ?? 0}/messages/${enc}/revisions/${revId}`
    return this.get<ItemRevision>(base)
  }

  private revisionItemPath(
    kind: RevisionItemKind,
    id: string,
    revId: number,
    suffix: string,
    opts?: { owner?: string; folderId?: number },
  ): string {
    const enc = encodeURIComponent(id)
    if (kind === 'contact') return withOwnerQuery(`/contacts/${enc}/revisions/${revId}${suffix}`, opts?.owner)
    if (kind === 'event') return withOwnerQuery(`/calendar/events/${enc}/revisions/${revId}${suffix}`, opts?.owner)
    if (kind === 'task') return withOwnerQuery(`/tasks/${enc}/revisions/${revId}${suffix}`, opts?.owner)
    return `/public-folders/${opts?.folderId ?? 0}/messages/${enc}/revisions/${revId}${suffix}`
  }

  async restoreItemRevision(
    kind: RevisionItemKind,
    id: string,
    revId: number,
    opts?: { owner?: string; folderId?: number; expectedEtag?: string },
  ): Promise<RestoreRevisionResponse> {
    const base = this.revisionItemPath(kind, id, revId, '/restore', opts)
    const body = opts?.expectedEtag ? { expectedEtag: opts.expectedEtag } : {}
    return this.post<RestoreRevisionResponse>(base, body, ifMatchHeader(opts?.expectedEtag))
  }

  // Team workspace bundles
  async getWorkspaces(): Promise<{ workspaces?: TeamWorkspace[] }> {
    return this.get<{ workspaces?: TeamWorkspace[] }>('/workspaces')
  }

  async getWorkspace(id: string): Promise<{ workspace: TeamWorkspace }> {
    return this.get<{ workspace: TeamWorkspace }>(`/workspaces/${encodeURIComponent(id)}`)
  }

  async setWorkspaceMembers(id: string, members: TeamWorkspaceMember[]): Promise<{ workspace: TeamWorkspace; removed?: string[] }> {
    return this.put<{ workspace: TeamWorkspace; removed?: string[] }>(`/workspaces/${encodeURIComponent(id)}/members`, { members })
  }

  async updateWorkspaceSettings(id: string, settings: { name?: string; client_name?: string; description?: string; copy_to_members?: boolean }): Promise<{ workspace: TeamWorkspace }> {
    return this.put<{ workspace: TeamWorkspace }>(`/workspaces/${encodeURIComponent(id)}/settings`, settings)
  }

  // Notes (Outlook IPM.StickyNote, shared with EWS/IMAP/JMAP via the Notes folder)
  async getNotes(): Promise<{ notes?: Note[] }> {
    return this.get<{ notes?: Note[] }>('/notes')
  }

  // getMailNotes returns the notes annotating one mail. The mail is named by its
  // opaque id and its Message-ID is read server-side, so the browser never handles
  // it.
  async getMailNotes(mailId: string): Promise<{ notes?: Note[] }> {
    return this.get<{ notes?: Note[] }>(this.withOwner(`/mail/notes?id=${encodeURIComponent(mailId)}`))
  }

  // addMailNote annotates one mail. The mail is named by its opaque id and the
  // link is resolved server-side, so the browser never handles the Message-ID.
  async addMailNote(mailId: string, note: { title?: string; body: string; color?: number }): Promise<Note> {
    return this.post<Note>(this.withOwner('/mail/notes'), { id: mailId, ...note })
  }

  async createNote(note: NoteInput): Promise<Note> {
    return this.post<Note>('/notes', note)
  }

  async updateNote(id: string, note: NoteInput): Promise<Note> {
    return this.put<Note>(`/notes/${encodeURIComponent(id)}`, note)
  }

  async deleteNote(id: string): Promise<void> {
    await this.delete(`/notes/${encodeURIComponent(id)}`)
  }

  // S/MIME certificate management (backed by /api/v1/smime/certificate)
  async getSMIMECertificate(): Promise<{ hasKeys: false } | SMIMECertInfo> {
    return this.get<{ hasKeys: false } | SMIMECertInfo>('/smime/certificate')
  }

  /**
   * Browser mode: publishes the user's PUBLIC certificate (PEM) with the key
   * sealed in the browser under the user's password. The server cannot open it.
   */
  async uploadSMIMECertificate(cert: string, vault: VaultEnvelope): Promise<SMIMECertInfo> {
    return this.post<SMIMECertInfo>('/smime/certificate', { mode: 'browser', cert, vault })
  }

  /** Browser mode: returns the caller's sealed S/MIME key. */
  async getSMIMEVault(): Promise<VaultEnvelope> {
    return this.get<VaultEnvelope>('/smime/vault')
  }

  /** Server mode: uploads the .p12 (base64) and its password; the server stores the key at rest. */
  async uploadServerSMIME(p12: string, passphrase: string): Promise<SMIMECertInfo> {
    return this.post<SMIMECertInfo>('/smime/certificate', { mode: 'server', p12, passphrase })
  }

  /** Builds the outgoing MIME server-side and returns it unsent (base64) for client-side S/MIME. */
  async buildMail(mail: SendMailRequest): Promise<{ raw: string }> {
    return this.post<{ raw: string }>('/mail/build', mail)
  }

  /** Relays a client-built (signed/encrypted) raw message; recipients are supplied separately. */
  async sendRawMail(raw: string, to: string[], cc: string[], bcc: string[], draftId?: string): Promise<SendMailResponse> {
    return this.post<SendMailResponse>('/mail/send-raw', { raw, to, cc, bcc, draftId })
  }

  /** Fetches a recipient's published S/MIME public certificate (PEM) for encryption, or null. */
  async getRecipientCertificate(address: string): Promise<{ cert: string } | null> {
    return this.get<{ cert: string } | null>(`/smime/recipient?address=${encodeURIComponent(address)}`)
  }

  /**
   * Asks the server whether a signer certificate may be attributed to a sender.
   * A signature that checks out mathematically proves nothing about identity, and
   * the browser has no trust store to decide it with, so the certificate (public
   * data) goes to the server and the policy stays in one place.
   */
  async verifySMIMESigner(cert: string, from: string): Promise<{ trusted: boolean }> {
    return this.post<{ trusted: boolean }>('/smime/verify-signer', { cert, from })
  }

  /** Fetches a message's raw RFC822 bytes (used to decrypt S/MIME client-side). */
  async getMessageRaw(id: string): Promise<string> {
    return this.getMessageText('source', id)
  }

  /** Fetches a message's internet header block, up to the blank line. */
  async getMessageHeaders(id: string): Promise<string> {
    return this.getMessageText('headers', id)
  }

  /** Returns the URL the server serves a message's source or header block at. */
  messageTextURL(kind: 'source' | 'headers', id: string): string {
    return this.withOwner(`${API_URL}/mail/${kind}?id=${encodeURIComponent(id)}`)
  }

  private async getMessageText(kind: 'source' | 'headers', id: string): Promise<string> {
    const headers: Record<string, string> = {}
    if (this.token) headers['Authorization'] = `Bearer ${this.token}`
    const res = await fetch(this.messageTextURL(kind, id), { headers, credentials: 'include' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return res.text()
  }

  async deleteSMIMECertificate(): Promise<{ status: string }> {
    return this.delete<{ status: string }>('/smime/certificate')
  }

  async getSMIMELifecycle(): Promise<SMIMELifecycleStatus> {
    return this.get<SMIMELifecycleStatus>('/smime/lifecycle')
  }

  async renewSMIMELifecycle(force = false): Promise<{ cert: SMIMELifecycleCert }> {
    return this.post<{ cert: SMIMELifecycleCert }>('/smime/lifecycle/renew', { force })
  }

  // OpenPGP identity & personal keyring management (/api/v1/openpgp/*)
  async getOpenPGPKey(): Promise<{ hasKeys: false } | OpenPGPKeyInfo> {
    return this.get<{ hasKeys: false } | OpenPGPKeyInfo>('/openpgp/key')
  }

  async uploadBrowserOpenPGP(publicKey: string, vault: VaultEnvelope, revocation?: string): Promise<OpenPGPKeyInfo> {
    return this.post<OpenPGPKeyInfo>('/openpgp/key', { mode: 'browser', publicKey, vault, revocation })
  }

  async uploadServerOpenPGP(privateKey: string, passphrase: string, revocation?: string): Promise<OpenPGPKeyInfo> {
    return this.post<OpenPGPKeyInfo>('/openpgp/key', { mode: 'server', privateKey, passphrase, revocation })
  }

  async generateOpenPGPKey(params: { name?: string; algorithm: 'curve25519' | 'rsa4096'; expiryDays?: number }): Promise<{ key: OpenPGPKeyInfo; revocationCertificate: string }> {
    return this.post<{ key: OpenPGPKeyInfo; revocationCertificate: string }>('/openpgp/generate', params)
  }

  async getOpenPGPVault(): Promise<VaultEnvelope> {
    return this.get<VaultEnvelope>('/openpgp/vault')
  }

  async getOpenPGPRevocation(): Promise<{ revocation: string }> {
    return this.get<{ revocation: string }>('/openpgp/revocation')
  }

  async deleteOpenPGPKey(): Promise<{ status: string }> {
    return this.delete<{ status: string }>('/openpgp/key')
  }

  async getRecipientOpenPGP(address: string): Promise<{ publicKey: string; info: OpenPGPKeyMeta }> {
    return this.get<{ publicKey: string; info: OpenPGPKeyMeta }>(`/openpgp/recipient?address=${encodeURIComponent(address)}`)
  }

  async verifyOpenPGPSigner(fingerprint: string, from: string): Promise<{ trusted: boolean }> {
    return this.post<{ trusted: boolean }>('/openpgp/verify-signer', { fingerprint, from })
  }

  async listOpenPGPKeyring(): Promise<{ keys: OpenPGPKeyringEntry[] }> {
    return this.get<{ keys: OpenPGPKeyringEntry[] }>('/openpgp/keyring')
  }

  async putOpenPGPKeyring(address: string, publicKey: string): Promise<OpenPGPKeyringEntry> {
    return this.post<OpenPGPKeyringEntry>('/openpgp/keyring', { address, publicKey })
  }

  async deleteOpenPGPKeyring(address: string): Promise<{ status: string }> {
    return this.delete<{ status: string }>(`/openpgp/keyring?address=${encodeURIComponent(address)}`)
  }

  async updateAutocryptSettings(params: { autocryptEnabled?: boolean; preferEncrypt?: 'nopreference' | 'mutual' }): Promise<OpenPGPKeyInfo> {
    return this.put<OpenPGPKeyInfo>('/openpgp/autocrypt/settings', params)
  }

  async listAutocryptPeers(): Promise<{ peers: AutocryptPeer[] }> {
    return this.get<{ peers: AutocryptPeer[] }>('/openpgp/autocrypt/peers')
  }

  async deleteAutocryptPeer(address: string): Promise<{ status: string }> {
    return this.delete<{ status: string }>(`/openpgp/autocrypt/peers?address=${encodeURIComponent(address)}`)
  }

  async recommendAutocrypt(recipients: string[], explicitEncrypt = false, replyToEncrypted = false): Promise<AutocryptRecommendResponse> {
    return this.post<AutocryptRecommendResponse>('/openpgp/autocrypt/recommend', { recipients, explicitEncrypt, replyToEncrypted })
  }

  async ingestAutocryptGossip(params: { outerHeaders?: string; innerHeaders: string; to?: string[]; cc?: string[]; replyTo?: string[]; date?: string }): Promise<{ updated: number }> {
    return this.post<{ updated: number }>('/openpgp/autocrypt/gossip', params)
  }

  async getQuarantineSummary(): Promise<QuarantineSummary> {
    return this.get<QuarantineSummary>('/quarantine/summary')
  }

  async getSpamQuarantine(): Promise<{ items: PortalSpamItem[] }> {
    return this.get<{ items: PortalSpamItem[] }>('/quarantine/spam')
  }

  async releaseSpamQuarantine(ids: string[], allowSender = false): Promise<{ released: number; allowed_senders: string[] }> {
    return this.post<{ released: number; allowed_senders: string[] }>('/quarantine/spam/release', {
      ids,
      allow_sender: allowSender,
    })
  }

  async deleteSpamQuarantine(ids: string[]): Promise<{ deleted: number }> {
    return this.post<{ deleted: number }>('/quarantine/spam/delete', { ids })
  }

  async getAVQuarantine(): Promise<{ policy: string; items: PortalAVItem[] }> {
    return this.get<{ policy: string; items: PortalAVItem[] }>('/quarantine/av')
  }

  async requestAVQuarantineRelease(id: number, reason: string): Promise<{ ok: boolean; release_request_status: string }> {
    return this.post<{ ok: boolean; release_request_status: string }>(`/quarantine/av/${id}/request-release`, { reason })
  }

  async reportPhishing(id: string, comment = '', blockSender = false): Promise<MailReportResult> {
    return this.post<MailReportResult>('/mail/report-phishing', {
      id,
      comment,
      block_sender: blockSender,
    })
  }

  async reportSpam(id: string, blockSender = true): Promise<MailReportResult> {
    return this.post<MailReportResult>('/mail/report-spam', {
      id,
      block_sender: blockSender,
    })
  }

  async reportNotSpam(id: string, allowSender = false): Promise<MailReportResult> {
    return this.post<MailReportResult>('/mail/report-not-spam', {
      id,
      allow_sender: allowSender,
    })
  }

  // Generic methods
  get<T = ApiResponse>(endpoint: string): Promise<T> {
    return this.request<T>(endpoint, { method: 'GET' })
  }

  post<T = unknown>(endpoint: string, data?: unknown, headers?: Record<string, string>): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'POST',
      headers,
      body: data ? JSON.stringify(data) : undefined
    })
  }

  put<T = unknown>(endpoint: string, data?: unknown, headers?: Record<string, string>): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'PUT',
      headers,
      body: data ? JSON.stringify(data) : undefined
    })
  }

  patch<T = unknown>(endpoint: string, data?: unknown, headers?: Record<string, string>): Promise<T> {
    return this.request<T>(endpoint, {
      method: 'PATCH',
      headers,
      body: data ? JSON.stringify(data) : undefined
    })
  }

  delete<T = ApiResponse>(endpoint: string, headers?: Record<string, string>): Promise<T> {
    return this.request<T>(endpoint, { method: 'DELETE', headers })
  }
}

interface QuarantineSummary {
  spam_count: number
  av_count: number
  av_policy: 'admin_only' | 'request_release' | string
}

export interface PortalSpamItem {
  id: string
  uid: number
  from: string
  subject: string
  preview: string
  date: string
  size: number
  read: boolean
}

export interface PortalAVItem {
  id: number
  direction: string
  from: string
  recipients: string[]
  subject: string
  virus_name: string
  infected_file: string
  size_bytes: number
  created_at: number
  expires_at: number
  status: string
  release_request_status: string
  release_request_reason: string
  decision_reason: string
}

interface MailReportResult {
  ok: boolean
  report_id: number
  report_type: string
  arf_sent: boolean
  moved_to: string
  rule_updated: string
  simulation?: boolean
  simulation_campaign?: string
  simulation_title?: string
}

export interface DocumentPreviewOnlyOffice {
  serverUrl: string
  scriptUrl: string
  config: Record<string, unknown>
}

interface DocumentPreviewEMLHeader {
  name: string
  value: string
}

interface DocumentPreviewEMLAttachment {
  filename: string
  contentType: string
  size: number
}

interface DocumentPreviewEML {
  from?: string
  to?: string
  cc?: string
  date?: string
  subject?: string
  headers?: DocumentPreviewEMLHeader[]
  attachments?: DocumentPreviewEMLAttachment[]
}

interface DocumentPreviewICSEvent {
  uid: string
  summary: string
  location?: string
  start?: string
  end?: string
  allDay?: boolean
}

interface DocumentPreviewVCFContact {
  name: string
  emails?: string[]
  phones?: string[]
  org?: string
  title?: string
  isGroup?: boolean
}

export interface DocumentPreviewResult {
  kind: 'pdf' | 'docx' | 'xlsx' | 'pptx' | 'eml' | 'ics' | 'vcf' | 'code' | 'image' | 'unsupported' | string
  category: 'document' | 'image' | 'code' | 'mail_pim' | 'other' | string
  filename: string
  contentType: string
  size: number
  previewable: boolean
  reason?: string
  language?: string
  truncated?: boolean
  lineCount?: number
  slideCount?: number
  sheets?: string[]
  sandboxHtml?: string
  plainText?: string
  eml?: DocumentPreviewEML
  events?: DocumentPreviewICSEvent[]
  contacts?: DocumentPreviewVCFContact[]
  onlyoffice?: DocumentPreviewOnlyOffice
  irm?: MailIRM
  sensitivityLabel?: MailSensitivity
}

export interface GalleryAttachmentItem {
  messageId: string
  folder: string
  subject: string
  from: string
  fromEmail: string
  date: string
  index: number
  filename: string
  contentType: string
  size: number
  kind: string
  category: string
  previewable: boolean
}

interface GalleryPolicy {
  enabled: boolean
  maxFileBytes: number
  onlyoffice: boolean
}

interface ConversationAttachmentsResponse {
  subject: string
  total: number
  items: GalleryAttachmentItem[]
  policy: GalleryPolicy
}

export type RecurringScheduleKind = 'daily' | 'weekdays' | 'weekly' | 'monthly' | 'yearly' | 'cron'

interface RecurringMailSettings {
  enabled: boolean
  max_rules_per_user: number
  min_interval_minutes: number
  max_recipients_per_rule: number
  allow_external: boolean
  default_approval_timeout_minutes: number
  updated_at?: number
}

export interface RecurringMailInput {
  name: string
  from?: string
  to: string[]
  cc?: string[]
  bcc?: string[]
  subjectTemplate: string
  bodyTemplate: string
  isHtml: boolean
  saveSentCopy: boolean
  scheduleKind: RecurringScheduleKind
  cronExpr?: string
  hour?: number
  minute?: number
  weekday?: number
  monthDay?: number
  month?: number
  timezone: string
  startsAt?: number
  endsAt?: number
  maxOccurrences?: number
  requireApproval: boolean
  approvalLeadMinutes?: number
  approvalTimeoutMinutes?: number
}

export interface RecurringMailRule {
  id: string
  user_email: string
  from_addr: string
  name: string
  to: string[]
  cc?: string[]
  bcc?: string[]
  subject_template: string
  body_template: string
  is_html: boolean
  save_sent_copy: boolean
  schedule_kind: RecurringScheduleKind
  cron_expr: string
  timezone: string
  starts_at: number
  ends_at: number
  max_occurrences: number
  occurrence_count: number
  require_approval: boolean
  approval_lead_minutes: number
  approval_timeout_minutes: number
  status: 'active' | 'paused' | 'completed' | string
  next_run_at: number
  next_trigger_at: number
  last_run_at: number
  last_status?: string
  last_error?: string
  created_at: number
  updated_at: number
}

export interface RecurringMailRun {
  id: number
  rule_id: string
  user_email: string
  run_number: number
  scheduled_for: number
  status: 'awaiting_approval' | 'sent' | 'skipped' | 'expired' | 'failed' | string
  draft_uid?: number
  rendered_subject: string
  rendered_body?: string
  approval_expires_at?: number
  executed_at?: number
  error_msg?: string
  created_at: number
  updated_at: number
}

interface RecurringMailPreview {
  cronExpr: string
  timezone: string
  nextRuns: string[]
  renderedSubject: string
  renderedBody: string
}

export type TeamWorkspaceRole = 'owner' | 'member' | 'viewer'

export interface TeamWorkspaceMember {
  workspace_id?: string
  email: string
  role: TeamWorkspaceRole
  copy_inbox: boolean
  added_by?: string
  added_at?: number
  updated_at?: number
}

export interface TeamWorkspace {
  id: string
  domain_id?: number
  domain_name?: string
  address: string
  name: string
  slug?: string
  category: 'project' | 'client' | 'team'
  client_name?: string
  description?: string
  status: 'active' | 'archived'
  copy_to_members: boolean
  member_send_as: boolean
  auto_sent_copy: boolean
  created_by?: string
  created_at?: number
  updated_at?: number
  archived_at?: number
  members: TeamWorkspaceMember[]
  caller_role?: TeamWorkspaceRole
}

export interface ContactDedupSettings {
  enabled: boolean
  allow_gal_enrichment: boolean
  allow_mail_enrichment: boolean
  allow_cross_folder: boolean
  name_similarity_threshold: number
  max_mail_scan_messages: number
  undo_retention_days: number
}

interface ContactDedupView {
  id: number
  folder_id: number
  folder_name: string
  name: string
  email?: string
  phone?: string
  company?: string
}

export interface ContactDuplicateCluster {
  cluster_id: string
  confidence: number
  reasons: { reason: string; confidence: number; value?: string }[]
  suggested_primary_id: number
  contacts: ContactDedupView[]
  conflicts?: { field: string; values: string[]; default: string }[]
}

export interface ContactMergeHistoryItem {
  id: number
  primary_id: number
  primary_name: string
  merged_count: number
  undone: boolean
  created_at: number
  expires_at: number
}

export interface ContactEnrichSuggestion {
  contact_id: number
  folder_id: number
  name: string
  email: string
  changes: { field: string; value: string; source: string; photo_b64?: string }[]
}

interface StorageFolderBreakdown {
  folderId: number
  slug: string
  name: string
  messageCount: number
  totalBytes: number
}

export interface PublicStatusBannerItem {
  id: number
  kind: "incident" | "maintenance"
  title: string
  status: string
  impact: string
  components: string[]
  scheduled_start?: number
  scheduled_end?: number
  latest_message?: string
}

export interface PublicStatusBanner {
  enabled: boolean
  overall_status: string
  incidents: PublicStatusBannerItem[]
  maintenances: PublicStatusBannerItem[]
}

export interface StorageOverview {
  usedBytes: number
  storageLimitBytes: number
  sendLimitBytes: number
  receiveLimitBytes: number
  effectiveLimitBytes: number
  remainingBytes: number
  percent: number
  thresholds: number[]
  warningTier: number
  totalMessages: number
  attachmentCount: number
  attachmentBytes: number
  trashMessages: number
  trashBytes: number
  junkMessages: number
  junkBytes: number
  folders: StorageFolderBreakdown[] | null
  onlineArchiveEnabled: boolean
  onlineArchiveUsed: number
}

export interface StorageLargestMessage {
  id: string
  messageId: number
  folderId: number
  folder: string
  folderName: string
  uid: number
  subject: string
  from: string
  date: string
  sizeBytes: number
  attachmentCount: number
  attachmentBytes: number
  hasSmime: boolean
}

export interface StorageLargestAttachment {
  id: string
  messageId: number
  folderId: number
  folder: string
  folderName: string
  uid: number
  attachNum: number
  filename: string
  contentType: string
  sizeBytes: number
  subject: string
  from: string
  date: string
  strippable: boolean
  smimeProtected: boolean
}

interface StorageMessageRef {
  id: string
  folderId: number
  folder: string
  uid: number
  sizeBytes: number
  date: string
}

export interface StorageOldestConversation {
  key: string
  subject: string
  participants: string[]
  messageCount: number
  totalBytes: number
  oldestDate: string
  newestDate: string
  messages: StorageMessageRef[]
}

interface StorageCleanupResult {
  ok: boolean
  processed: number
  skipped: number
  errors?: string[]
  reclaimedBytes: number
  usedBytes: number
  effectiveLimitBytes: number
  percent: number
  warningTier: number
}

export interface MobilePushStatus {
  enabled: boolean
  payload_mode?: string
  max_devices_per_user?: number
  apns_enabled: boolean
  fcm_enabled: boolean
  unifiedpush_enabled: boolean
  unifiedpush_require_encryption?: boolean
}

export interface MobilePushDevice {
  id: number
  provider: 'apns' | 'fcm' | 'unifiedpush'
  protocol: string
  device_name: string
  token_preview: string
  status: string
  active: boolean
  has_encryption: boolean
  last_pushed_at: number
  last_error?: string
}

interface MailTipOOF {
  message: string
  start?: number
  end?: number
}

export interface MailTipItem {
  email_address: string
  routing_type: string
  pending_mail_tips?: string[]
  out_of_office?: MailTipOOF
  mailbox_full?: boolean
  custom_mail_tip?: string
  total_member_count?: number
  external_member_count?: number
  max_message_size?: number
  delivery_restricted?: boolean
  is_moderated?: boolean
  invalid_recipient?: boolean
  scope?: number
}

interface MailTipsResponse {
  items: MailTipItem[]
}

interface RegisterMobilePushPayload {
  provider: 'apns' | 'fcm' | 'unifiedpush'
  device_name?: string
  device_token: string
  payload_mode_override?: '' | 'wakeup'
}

export interface DeviceSetupProtocol {
  id: string
  host: string
  port: number
  security: string
  username: string
  path?: string
}

export interface DeviceSetupInfo {
  email: string
  display_name?: string
  domain: string
  hostname: string
  mobileconfig_enabled: boolean
  allow_unsigned: boolean
  signing_ready: boolean
  two_factor_enabled: boolean
  app_password_count: number
  oauth_available: boolean
  oauth_required: boolean
  protocols: DeviceSetupProtocol[]
  urls: Record<string, string>
}

interface MobileConfigDownloadParams {
  mode: 'suite' | 'eas'
  components?: string[]
  auth?: 'auto' | 'password' | 'oauth2'
  platform?: 'ios' | 'macos'
}

export type SenderMacroAction =
  | 'archive_all'
  | 'archive_block'
  | 'archive_unsubscribe'
  | 'archive_block_unsubscribe'
  | 'delete_block'

interface SenderMacroRequest {
  senderEmail: string
  messageId?: string
  action: SenderMacroAction
  dryRun?: boolean
}

export interface SenderMacroResponse {
  ok: boolean
  dryRun: boolean
  action: SenderMacroAction
  senderEmail: string
  matchedCount: number
  capped?: boolean
  archivedCount?: number
  deletedCount?: number
  senderBlocked?: boolean
  blockSupported?: boolean
  hasUnsubscribe: boolean
  unsubscribeStatus?: string
  unsubscribeMethod?: string
  unsubscribeWebUrl?: string
  affectedFolders: string[]
}

export interface RSSSettings {
  enabled: boolean
  minRefreshSec: number
  defaultRefreshSec: number
  maxFeedsPerUser: number
  maxItemsPerFeed: number
  maxFeedBytes: number
}

export interface RSSFeed {
  id: number
  folderId: string
  name: string
  url: string
  refreshIntervalSec: number
  lastSyncAt: number
  nextSyncAt: number
  lastStatus: string
  lastError?: string
  itemCount: number
  unreadCount: number
  added?: number
}

interface RSSFeedListResponse {
  feeds: RSSFeed[]
  settings: RSSSettings
}

interface RSSRefreshResponse {
  feed: RSSFeed
  added: number
}

interface RSSRefreshAllResponse {
  feeds: RSSFeed[]
  added: number
}

export interface TeamOOOSettings {
  enabled: boolean
  requireManagerApproval: boolean
  autoCreateCalendarEvent: boolean
  autoEnableOof: boolean
  showWorkingElsewhere: boolean
  maxWindowDays: number
  maxMembers: number
  maxLeaveDays: number
}

interface TeamOOOSourceItem {
  id: string
  label: string
  count?: number
}

export interface TeamOOOSources {
  departments: TeamOOOSourceItem[]
  groups: TeamOOOSourceItem[]
  workspaces: TeamOOOSourceItem[]
}

export interface TeamOOOEntry {
  id: string
  source: string
  leaveType?: string
  status: string
  startDate: string
  endDate: string
  title?: string
  detail?: string
  canDecide?: boolean
  requestId?: number
}

interface TeamOOOMemberRow {
  email: string
  displayName: string
  entries: TeamOOOEntry[]
}

export interface TeamOOOBoard {
  sourceType: string
  sourceId: string
  startDate: string
  endDate: string
  members: TeamOOOMemberRow[]
  truncated?: boolean
}

export type KanbanColumn = 'todo' | 'waiting' | 'done'

interface KanbanSettings {
  enabled: boolean
  syncFollowupFlag: boolean
  includeFlagged: boolean
  todoLabel: string
  waitingLabel: string
  doneLabel: string
  maxItems: number
}

export interface KanbanCard {
  id: string
  folder: string
  column: KanbanColumn
  subject: string
  from: string
  date: string
  read: boolean
  labels: string[]
  followupStatus: number
  followupColor?: number
  followupDue?: string
}

export interface KanbanBoard {
  settings: KanbanSettings
  columns: {
    todo: KanbanCard[]
    waiting: KanbanCard[]
    done: KanbanCard[]
  }
  truncated?: boolean
}

interface KanbanMoveResponse {
  ok: boolean
  id: string
  column: KanbanColumn | 'none'
  labels: string[]
  flagStatus: number
}

export interface LeaveRequestItem {
  id: number
  userEmail: string
  approverEmail: string
  leaveType: string
  startDate: string
  endDate: string
  reason: string
  status: string
  decisionNote?: string
  decidedBy?: string
  calendarEventId?: number
  createdAt: number
  decidedAt: number
}

function withOwnerQuery(path: string, owner?: string): string {
  const clean = (owner ?? '').trim()
  if (!clean) return path
  const sep = path.includes('?') ? '&' : '?'
  return `${path}${sep}owner=${encodeURIComponent(clean)}`
}

export default new API()
