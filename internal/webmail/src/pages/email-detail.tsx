import { useState, useEffect, useRef, type DragEvent, type MouseEvent, type ReactNode } from "react"
import { useParams, useNavigate } from "react-router-dom"
import {
  ArrowLeft,
  Trash2,
  Reply,
  ReplyAll,
  Forward,
  ExternalLink,
  Eye,
  Files,
  Mail,
  FolderInput,
  Flag,
  Tag,
  X,
  Plus,
  CalendarCheck,
  Check,
  HelpCircle,
  Paperclip,
  Download,
  FileDown,
  CalendarArrowDown,
  Printer,
  Code,
  FileText,
  Shield,
  ShieldAlert,
  ShieldCheck,
  KeyRound,
  BadgeCheck,
  Undo2,
  RotateCcw,
  Copy,
  Braces,
  StickyNote,
  CalendarClock,
  CalendarX,
  ChevronDown,
  HardDrive,
  MailMinus,
  Zap,
  UserX,
  type LucideIcon,
} from "lucide-react"
import { SnoozePopover } from "@/components/snooze-popover"
import { SENDER_MACRO_ACTIONS, SenderMacroDialog } from "@/components/sender-macro-dialog"
import { CannedResponsePicker, type SaveTemplateMeta } from "@/components/canned-response-picker"
import { matchShortcutTrigger, renderCannedResponse } from "@/utils/cannedResponses"
import type { QuickStep, SenderMacroAction, TemplateEntry } from "@/utils/api"
import { Button } from "@/components/ui/button"
import { useConfirm } from "@/components/confirm-dialog"
import { RawTextDialog, type RawTextKind } from "@/components/raw-text-dialog"
import { ReadReceiptBanner } from "@/components/read-receipt-banner"
import { DocumentPreviewModal, type PreviewableAttachmentRef } from "@/components/document-preview-modal"
import { AttachmentGalleryDrawer } from "@/components/attachment-gallery-drawer"
import { StructuredCards } from "@/components/structured-cards"
import { VotingBanner } from "@/components/voting-banner"
import { IrmProtectionBanner, IrmWatermarkOverlay, SensitivityBanner, SensitivityWatermarkOverlay } from "@/components/irm-watermark"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar"
import { Separator } from "@/components/ui/separator"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { toast } from "sonner"
import { showUndoSendToast } from "@/utils/undoSendToast"
import { escapeTextBody } from "@/utils/sanitize"
import { SmartEmailBody } from "@/components/smart-email-body"
import { forwardParams, replyAllParams, replyParams, type QuoteLabels } from "@/utils/replyParams"
import { MAX_DRAG_BYTES, blobToBase64, setAttachmentDrag } from "@/utils/attachmentDrag"
import { dragSet, emptySelection, selectOnClick } from "@/utils/attachmentSelection"
import {
  FOLLOWUP_TOAST_KEYS,
  RESPONSE_TOAST_KEYS,
  answerNoteKey,
  draftOptions,
  draftTitleKey,
  emailDetailOf,
  followupPatch,
  mailAuthLevel,
  proposeWindow,
  readerShortcut,
  recallable,
  recallOutcome,
  replySubject,
  senderInitials,
  toDatetimeLocal,
  fromDatetimeLocal,
  type BodyView,
  type EmailDetail,
  type FollowupAction,
  type MailAuthLevel,
  type ReaderAction,
} from "@/utils/emailDetail"
import { cn } from "@/lib/utils"
import api, { folderLabel } from "@/utils/api"
import type { KanbanColumn, MailAuth, MeetingInvite, MeetingResponse, RetentionPolicyResponse, RsvpOptions, AttachmentInfo, Mail as MailMessage, Note } from "@/utils/api"
import * as smimeStore from "@/utils/smime"
import { hasIdentity as hasBrowserSmime } from "@/utils/smimeIdentity"
import * as openpgpStore from "@/utils/openpgp"
import { hasBrowserOpenPGP } from "@/utils/openpgpIdentity"
import { formatAbsolute, withTz, formatWhen } from "@/utils/date"
import { getShortcutMode, getShortcutProfile } from "@/utils/shortcutMode"
import { splitAddress } from "@/utils/address"
import { useAuth } from "@/contexts/AuthContext"
import { useMailbox } from "@/contexts/MailboxContext"
import { useBusyGate } from "@/hooks/useBusyGate"
import { useI18n } from "@/hooks/useI18n"

type TFunc = (key: string, params?: Record<string, string>) => string

// pdfZoomFragment maps the appearance PDF-zoom mode onto the PDF Open Parameters
// fragment the embedded viewer understands: "page-width"/"page-actual" become
// FitH/actual-size #view, and "auto" leaves the viewer's own default zoom.
function pdfZoomFragment(mode: string): string {
  switch (mode) {
    case "page-width": return "view=FitH"
    case "page-actual": return "zoom=100"
    default: return "" // auto: no override
  }
}

// formatFileSize renders a byte count as a human-readable size.
function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

// FOLLOWUP_COLORS mirrors objectstore's six follow-up flag colours (purple..red,
// values 1..6), each with the i18n name key and the Tailwind fill for the flag.
const FOLLOWUP_COLORS = [
  { value: 1, key: "followUpColorPurple", fill: "fill-purple-500 text-purple-500" },
  { value: 2, key: "followUpColorOrange", fill: "fill-orange-500 text-orange-500" },
  { value: 3, key: "followUpColorGreen", fill: "fill-green-500 text-green-500" },
  { value: 4, key: "followUpColorYellow", fill: "fill-yellow-500 text-yellow-500" },
  { value: 5, key: "followUpColorBlue", fill: "fill-blue-500 text-blue-500" },
  { value: 6, key: "followUpColorRed", fill: "fill-red-500 text-red-500" },
] as const

// FOLDER_TARGETS are the fixed move and copy targets: the folder slug and the
// i18n key of its label.
const FOLDER_TARGETS = [
  { folder: "inbox", key: "nav.inbox" },
  { folder: "archive", key: "nav.archive" },
  { folder: "spam", key: "nav.spam" },
  { folder: "trash", key: "nav.trash" },
]

// Largest PDF that previews on its own when the message opens, used only until the
// appearance request answers with the operator's own cap. It matches the server's
// built-in default, so the two agree when no operator value has been saved.
const FALLBACK_PREVIEW_MAX_BYTES = 2 * 1024 * 1024

// signerTrusted asks the server whether a locally verified signature belongs to
// the sender. A valid signature only proves someone held the signing key;
// attributing it to the sender is the server's decision (it has the trust
// anchors and the sender's published certificate), so without that answer the
// signature stays unverified.
async function signerTrusted(verdict: NonNullable<ReturnType<typeof smimeStore.verifyMime>>, from: string): Promise<boolean> {
  if (!verdict.verified || !verdict.signerCert) return false
  try {
    return (await api.verifySMIMESigner(verdict.signerCert, from)).trusted
  } catch {
    return false
  }
}

// decryptedView decrypts a browser-mode S/MIME message and verifies its inner
// signature in the browser; posting the decrypted signed content to the server
// would leak the plaintext.
async function decryptedView(result: MailMessage, base: BodyView): Promise<BodyView> {
  const inner = smimeStore.decryptMime(await api.getMessageRaw(result.id))
  const extracted = smimeStore.extractMimeBody(inner)
  const content = extracted.html ? extracted.body : escapeTextBody(extracted.body)
  const verdict = smimeStore.verifyMime(inner)
  if (!verdict) return { ...base, content }
  return { content, smimeSigned: true, smimeSignedBy: verdict.signedBy, smimeVerified: await signerTrusted(verdict, result.from) }
}

async function openpgpSignerTrusted(verified: boolean, fingerprint: string, from: string): Promise<boolean> {
  if (!verified || !fingerprint) return false
  try {
    return (await api.verifyOpenPGPSigner(fingerprint, from)).trusted
  } catch {
    return false
  }
}

async function fetchSenderOpenPGPKeys(from: string): Promise<string[]> {
  if (!from) return []
  try {
    const res = await api.getRecipientOpenPGP(from)
    return res?.publicKey ? [res.publicKey] : []
  } catch {
    return []
  }
}

async function decryptedOpenPGPView(result: MailMessage): Promise<BodyView> {
  const [raw, candidateKeys] = await Promise.all([api.getMessageRaw(result.id), fetchSenderOpenPGPKeys(result.from)])
  const dec = await openpgpStore.decryptMimeOpenPGP(raw, candidateKeys)
  const content = dec.isHtml ? dec.plaintext : escapeTextBody(dec.plaintext)
  const trusted = dec.signed ? await openpgpSignerTrusted(dec.verified, dec.signerFingerprint, result.from) : false
  return {
    content,
    pgpSigned: dec.signed,
    pgpVerified: trusted,
    pgpSignedBy: dec.signed ? result.from : undefined,
    pgpKeyFingerprint: dec.signerFingerprint || undefined,
    pgpInline: dec.inline,
  }
}

// bodyView returns the body the reader renders. The body goes into an HTML
// sink, so a text/plain body is escaped first: the server reports which one it
// sent in bodyType. An S/MIME or OpenPGP encrypted message is decrypted
// client-side by a browser-mode reader (key unlocked in this page); a
// server-mode reader's message was already decrypted server-side.
async function bodyView(result: MailMessage, t: TFunc): Promise<BodyView> {
  const base: BodyView = {
    content: result.bodyType === "text" ? escapeTextBody(result.body) : result.body,
    smimeSigned: result.smimeSigned,
    smimeVerified: result.smimeVerified,
    smimeSignedBy: result.smimeSignedBy,
    pgpSigned: result.pgpSigned,
    pgpVerified: result.pgpVerified,
    pgpSignedBy: result.pgpSignedBy,
    pgpKeyFingerprint: result.pgpKeyFingerprint,
    pgpInline: result.pgpInline,
  }
  if (result.smimeEncrypted && (await hasBrowserSmime())) {
    if (!smimeStore.isUnlocked()) return { ...base, content: `<p>${t("emailDetail.smimeLockedBody")}</p>` }
    try {
      return await decryptedView(result, base)
    } catch {
      return { ...base, content: `<p>${t("emailDetail.smimeDecryptFailed")}</p>` }
    }
  }
  if (result.pgpEncrypted && (await hasBrowserOpenPGP())) {
    if (!openpgpStore.isOpenPGPUnlocked()) return { ...base, content: `<p>${t("emailDetail.openpgpLockedBody")}</p>` }
    try {
      return await decryptedOpenPGPView(result)
    } catch {
      return { ...base, content: `<p>${t("emailDetail.openpgpDecryptFailed")}</p>` }
    }
  }
  return base
}

// inviteOf detects a meeting invite so the reader can offer RSVP actions. A
// failure here must not block reading the message.
async function inviteOf(id: string): Promise<MeetingInvite | null> {
  try {
    const inv = await api.getInvite(id)
    return inv.isInvite ? inv : null
  } catch {
    return null
  }
}

// notesOf reads the notes annotating a mail. Annotations are an aside: a
// failure to read them must not stop the mail from being read.
async function notesOf(id: string): Promise<Note[]> {
  try {
    return (await api.getMailNotes(id)).notes ?? []
  } catch {
    return []
  }
}

// downloadBlob saves a fetched export under the given file name.
async function downloadBlob(url: string, filename: string) {
  const res = await fetch(url, { credentials: "include" })
  if (!res.ok) throw new Error()
  const href = URL.createObjectURL(await res.blob())
  const a = document.createElement("a")
  a.href = href
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(href)
}

// useReaderPrefs loads what the reader shows around the message: category
// colours, custom copy targets, the reply quoting preference, and the item
// data button, inline preview and PDF zoom from the appearance settings.
function useReaderPrefs() {
  // Category name → color, so labels render with their configured color.
  const [categoryColors, setCategoryColors] = useState<Record<string, string>>({})
  // Custom folders offered as copy-to targets, alongside the fixed built-ins.
  const [copyFolders, setCopyFolders] = useState<{ id: string; label: string }[]>([])
  // When set (a saved preference), a reply does not quote the original message.
  const [omitOriginal, setOmitOriginal] = useState(false)
  // Item data: a dev-only raw property dump (the JSON the API returned). The
  // button is hidden unless the "Show item data button" advanced setting is on
  // (reference default: off).
  const [showItemData, setShowItemData] = useState(false)
  // Inline attachment preview + PDF zoom, from the file-previewing appearance
  // settings (reference SettingsFilePreviewerWidget). Preview defaults on.
  const [filePreview, setFilePreview] = useState(true)
  const [pdfZoom, setPdfZoom] = useState("page-width")
  const [archiveEnabled, setArchiveEnabled] = useState(false)
  const [retentionPolicy, setRetentionPolicy] = useState<RetentionPolicyResponse | null>(null)
  // The cap itself is the operator's, served with the appearance settings. The
  // fallback here only covers the moment before that request answers.
  const [previewMaxBytes, setPreviewMaxBytes] = useState(FALLBACK_PREVIEW_MAX_BYTES)

  useEffect(() => {
    let cancelled = false
    api.getArchiveStatus()
      .then((st) => { if (!cancelled) setArchiveEnabled(Boolean(st.enabled)) })
      .catch(() => {})
    api.getRetentionTags()
      .then((pol) => { if (!cancelled) setRetentionPolicy(pol) })
      .catch(() => {})
    api.getCategories()
      .then((res) => {
        if (cancelled) return
        const map: Record<string, string> = {}
        for (const c of res.categories ?? []) map[c.name.toLowerCase()] = c.color
        setCategoryColors(map)
      })
      .catch(() => {})
    api.getMailboxes()
      .then((res) => {
        if (cancelled) return
        const all = res.folders ?? []
        setCopyFolders(all.map((f) => ({ id: f.id, label: folderLabel(f, all) })))
      })
      .catch(() => {})
    api.getPreferences()
      .then((res) => { if (!cancelled) setOmitOriginal(res.preferences?.omitOriginalOnReply === true) })
      .catch(() => {})
    api.getAppearanceSettings()
      .then((a) => {
        if (cancelled) return
        setShowItemData(!!a.showItemData)
        setFilePreview(a.filePreview ?? true)
        setPdfZoom(a.pdfZoom ?? "page-width")
        if (a.previewMaxBytes && a.previewMaxBytes > 0) setPreviewMaxBytes(a.previewMaxBytes)
      })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  return { categoryColors, copyFolders, omitOriginal, showItemData, filePreview, pdfZoom, previewMaxBytes, archiveEnabled, retentionPolicy }
}

type ReaderPrefs = ReturnType<typeof useReaderPrefs>

// useMessage loads the message by id (the backend resolves it across all
// folders), with its invite and notes, and marks it read.
function useMessage(id: string | undefined) {
  const navigate = useNavigate()
  const { t } = useI18n()
  const { patchInbox } = useMailbox()
  const [email, setEmail] = useState<EmailDetail | null>(null)
  const [loading, setLoading] = useState(true)
  // Remote images are blocked on open (tracking-pixel protection); the reader
  // offers a one-time "show images" once the user chooses to load them.
  const [showImages, setShowImages] = useState(false)
  const [invite, setInvite] = useState<MeetingInvite | null>(null)
  // Notes annotating this mail. They live in the Notes folder and reference the
  // mail by its Message-ID, so nothing is written to the mail itself.
  const [notes, setNotes] = useState<Note[]>([])

  useEffect(() => {
    setShowImages(false) // re-block remote images for each newly opened message
    const show = async (result: MailMessage) => {
      // A safe-listed sender or privacy-proxied message loads without prompt.
      if (result.senderTrusted || result.privacy?.autoLoadProxied) setShowImages(true)
      setEmail(emailDetailOf(result, await bodyView(result, t)))
      // The server marks the message read on open when the reader may change it
      // (a read-only delegate leaves it unread) and reports the state it left, so
      // the list follows that state rather than assuming the mark.
      patchInbox([result.id], { read: result.read })
      setInvite(await inviteOf(result.id))
      setNotes(await notesOf(result.id))
    }
    const loadEmail = async () => {
      if (!id) {
        setLoading(false)
        return
      }
      try {
        setLoading(true)
        const result = await api.getMessage(id)
        if (result?.id) {
          await show(result)
        } else {
          toast.error(t("emailDetail.notFound"))
          navigate("/inbox")
        }
      } catch (err) {
        console.error("Failed to load email:", err)
        toast.error(t("emailDetail.failedToLoad"))
        navigate("/inbox")
      } finally {
        setLoading(false)
      }
    }
    loadEmail()
  }, [id, navigate, patchInbox, t])

  return { email, setEmail, loading, showImages, setShowImages, invite, notes, setNotes }
}

// useAttachments holds the attachment selection, the bytes read ahead for a
// drag, and the PDF previews the reader asked for by hand.
function useAttachments(email: EmailDetail | null) {
  const { t } = useI18n()
  // A PDF preview renders through <object>, which the browser does not defer the
  // way it defers a lazy <img>, so every previewed PDF downloads in full the
  // moment the message opens. Above the threshold the preview waits for a click,
  // and these are the attachments the reader asked for by hand.
  const [previewRequested, setPreviewRequested] = useState<number[]>([])
  // Bytes held for a drag, by attachment index. A drag cannot fetch: the payload
  // has to be on the DataTransfer synchronously, so it is read when the reader
  // points at the attachment. A drag begun before that read answers carries no
  // payload, and dragging again works.
  const dragPayloads = useRef<Record<number, string>>({})
  // Which attachments the reader has selected. A drag or a download started
  // inside the selection covers all of it.
  const [selection, setSelection] = useState(emptySelection)

  // A request to preview, and a selection, cover one message, not the next.
  const emailId = email?.id
  useEffect(() => {
    setPreviewRequested([])
    setSelection(emptySelection)
  }, [emailId])

  // prepareDrag reads one attachment so it can ride on a drag into a composer,
  // including one in another tab, which shares no state with this page.
  const prepareDrag = async (att: AttachmentInfo) => {
    if (!email || dragPayloads.current[att.index] !== undefined) return
    if (att.size > MAX_DRAG_BYTES) return
    try {
      const res = await fetch(
        api.withOwner(`/api/v1/mail/attachment?id=${encodeURIComponent(email.id)}&index=${att.index}`),
        { credentials: "include" },
      )
      if (!res.ok) return
      dragPayloads.current[att.index] = await blobToBase64(await res.blob())
    } catch {
      // A drag that finds nothing prepared simply carries no payload.
    }
  }

  const prepareAll = (indexes: number[]) => {
    for (const a of email?.attachments ?? []) {
      if (indexes.includes(a.index)) void prepareDrag(a)
    }
  }

  const handleDragStart = (e: DragEvent, att: AttachmentInfo) => {
    if (!email) return
    const wanted = dragSet(selection, att.index)
    // The selection travels whole or not at all: handing over the part that
    // happens to be read would drop the rest without saying so. The missing
    // ones are being read now, so the next drag carries everything.
    if (wanted.some((i) => dragPayloads.current[i] === undefined)) {
      prepareAll(wanted)
      return
    }
    setAttachmentDrag(e.dataTransfer, wanted.map((i) => {
      const a = email.attachments.find((x) => x.index === i)
      return { name: a?.filename ?? "attachment", type: a?.contentType || "application/octet-stream", content: dragPayloads.current[i] }
    }))
  }

  const handleDownload = async (att: AttachmentInfo) => {
    if (!email) return
    try {
      await api.downloadAttachment(email.id, att.index, att.filename)
    } catch {
      toast.error(t("emailDetail.failedToDownload"))
    }
  }

  // handleClick selects when the click carries a modifier, and opens the
  // attachment otherwise. Selecting starts the reads, so a drag of the
  // selection can hand it over whole.
  const handleClick = (e: MouseEvent, att: AttachmentInfo) => {
    const next = selectOnClick(selection, att.index, e)
    if (!next.selected) {
      void handleDownload(att)
      return
    }
    e.preventDefault()
    setSelection(next.selection)
    prepareAll(next.selection.indexes)
  }

  // handleDownloadAll fetches an archive of the attachments. With a selection it
  // holds exactly that selection, because one archive is all the operating
  // system takes from a single gesture. A same-origin anchor carries the
  // session cookie, and the server names the file.
  const handleDownloadAll = () => {
    if (!email) return
    const indexes = selection.indexes.map((i) => `&index=${i}`).join("")
    const a = document.createElement("a")
    a.href = api.withOwner(`/api/v1/mail/attachments-zip?id=${encodeURIComponent(email.id)}${indexes}`)
    a.download = "attachments.zip"
    document.body.appendChild(a)
    a.click()
    a.remove()
  }

  const requestPreview = (index: number) => setPreviewRequested((prev) => [...prev, index])

  return { selected: selection.indexes, previewRequested, requestPreview, prepareDrag, handleDragStart, handleClick, handleDownloadAll }
}

type Attachments = ReturnType<typeof useAttachments>

// useNotes adds and removes the notes annotating the open mail. A note is
// stored in the Notes folder keyed by the mail's Message-ID, so the mail itself
// is untouched and the annotation follows it when it is filed elsewhere.
function useNotes(email: EmailDetail | null, setNotes: (notes: Note[]) => void) {
  const { t } = useI18n()
  const [draft, setDraft] = useState("")
  const [open, setOpen] = useState(false)
  const { busy, begin, end } = useBusyGate()

  const reload = async (mailId: string) => setNotes((await api.getMailNotes(mailId)).notes ?? [])

  const add = async () => {
    const body = draft.trim()
    if (!body || !email || !begin()) return
    try {
      await api.addMailNote(email.id, { title: email.subject || "", body })
      await reload(email.id)
      setDraft("")
      setOpen(false)
      toast.success(t("emailDetail.noteAdded"))
    } catch {
      toast.error(t("emailDetail.noteFailed"))
    } finally {
      end()
    }
  }

  const remove = async (id: string) => {
    if (!email) return
    try {
      await api.deleteNote(id)
      await reload(email.id)
    } catch {
      toast.error(t("emailDetail.noteFailed"))
    }
  }

  return { draft, setDraft, open, setOpen, busy, add, remove }
}

type NotesEditor = ReturnType<typeof useNotes>

// AnswerDraft is an answer the reader writes before it is sent: the answer, and
// whether it proposes a new time.
interface AnswerDraft {
  response: MeetingResponse
  propose: boolean
}

// useInviteActions answers a meeting request with the choices Outlook offers
// beside each answer: send it now, write a note first, or send nothing. A new
// time is proposed with a tentative answer or a decline. It also removes from
// the calendar the meeting a cancellation calls off.
function useInviteActions(email: EmailDetail | null, invite: MeetingInvite | null, onRemoved: () => void) {
  const { t } = useI18n()
  // The answer given here; the panel shows it until the next message opens.
  const [answered, setAnswered] = useState<MeetingResponse | null>(null)
  // One gate for every answer: they all answer the same request, so none may
  // start while another is in flight.
  const { busy, begin, end } = useBusyGate()
  const [draft, setDraft] = useState<AnswerDraft | null>(null)
  const [comment, setComment] = useState("")
  const [proposeStart, setProposeStart] = useState("")
  const [proposeEnd, setProposeEnd] = useState("")

  const emailId = email?.id
  useEffect(() => {
    setAnswered(null)
    setDraft(null)
  }, [emailId])

  // respond records the answer and, when opts says so, sends it to the organizer.
  const respond = async (response: MeetingResponse, opts: RsvpOptions) => {
    if (!email || !begin()) return
    const proposing = opts.proposeStart !== undefined
    try {
      await api.rsvp(email.id, response, opts)
      setAnswered(response)
      setDraft(null)
      toast.success(t(proposing ? "emailDetail.proposedTime" : RESPONSE_TOAST_KEYS[response]))
    } catch {
      toast.error(t(proposing ? "emailDetail.failedToPropose" : "emailDetail.failedToRsvp"))
    } finally {
      end()
    }
  }

  // openDraft opens the dialog for an answer written before it is sent. A
  // proposal starts from the meeting's own time.
  const openDraft = (response: MeetingResponse, propose: boolean) => {
    if (!invite) return
    const range = proposeWindow(invite)
    setProposeStart(range.start)
    setProposeEnd(range.end)
    setComment("")
    setDraft({ response, propose })
  }

  const sendDraft = () => {
    if (draft) void respond(draft.response, draftOptions(comment, draft.propose, proposeStart, proposeEnd))
  }

  // removeFromCalendar takes the canceled meeting off the calendar, then files
  // the cancellation away, as Outlook's "Remove from Calendar" does.
  const removeFromCalendar = async () => {
    if (!email || !begin()) return
    try {
      await api.removeFromCalendar(email.id)
      toast.success(t("emailDetail.removedFromCalendar"))
      onRemoved()
    } catch {
      toast.error(t("emailDetail.failedToRemoveFromCalendar"))
    } finally {
      end()
    }
  }

  return {
    answered, busy, respond, openDraft, sendDraft, removeFromCalendar,
    draft, setDraft, comment, setComment, proposeStart, setProposeStart, proposeEnd, setProposeEnd,
  }
}

type InviteActions = ReturnType<typeof useInviteActions>

// useInlineReply sends a quick reply from the box under the message, with no
// compose round-trip.
function useInlineReply(email: EmailDetail | null) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { user } = useAuth()
  const [open, setOpen] = useState(false)
  const [body, setBody] = useState("")
  const [personalTemplates, setPersonalTemplates] = useState<TemplateEntry[]>([])
  const [teamTemplates, setTeamTemplates] = useState<TemplateEntry[]>([])
  const [sharedTemplates, setSharedTemplates] = useState<TemplateEntry[]>([])
  const [myProfile, setMyProfile] = useState<{ displayName?: string; firstName?: string; company?: string }>({})
  const { busy, begin, end } = useBusyGate()

  useEffect(() => {
    let cancelled = false
    api.getTemplates()
      .then((res) => {
        if (cancelled) return
        setPersonalTemplates(res.templates ?? [])
        setTeamTemplates(res.teamTemplates ?? [])
        setSharedTemplates(res.sharedTemplates ?? [])
      })
      .catch(() => undefined)
    api.getProfile()
      .then((p) => {
        if (cancelled) return
        const prof = p as { display_name?: string; first_name?: string; company?: string }
        setMyProfile({ displayName: prof.display_name, firstName: prof.first_name, company: prof.company })
      })
      .catch(() => undefined)
    return () => { cancelled = true }
  }, [])

  const applyTemplateText = (entry: TemplateEntry) => {
    const rendered = renderCannedResponse(
      entry,
      {
        senderName: email?.from,
        senderEmail: email?.fromEmail,
        email: email?.fromEmail,
        myName: myProfile.displayName || user?.email,
        myEmail: user?.email,
        myFirstName: myProfile.firstName,
        myCompany: myProfile.company,
        subject: email?.subject,
      },
      false
    )
    if (entry.attachments && entry.attachments.length > 0) {
      toast.info(t("compose.templateAttachmentsHint"))
    }
    setBody((prev) => (prev ? `${prev}\n\n${rendered.body}` : rendered.body))
  }

function inlineReplyTemplateCtx(email: EmailDetail | null, myProfile: { displayName?: string; firstName?: string; company?: string }, userEmail?: string) {
  return {
    senderName: email?.from,
    senderEmail: email?.fromEmail,
    email: email?.fromEmail,
    myName: myProfile.displayName || userEmail,
    myEmail: userEmail,
    myFirstName: myProfile.firstName,
    myCompany: myProfile.company,
    subject: email?.subject,
  }
}

  const expandShortcutAt = (cursorPos: number): boolean => {
    const m = matchShortcutTrigger(body, cursorPos, [...personalTemplates, ...teamTemplates, ...sharedTemplates])
    if (!m) return false
    const rendered = renderCannedResponse(m.entry, inlineReplyTemplateCtx(email, myProfile, user?.email), false)
    if (m.entry.attachments && m.entry.attachments.length > 0) {
      toast.info(t("compose.templateAttachmentsHint"))
    }
    setBody(body.slice(0, m.start) + rendered.body + body.slice(m.end))
    return true
  }

  const saveAsTemplate = async (meta: SaveTemplateMeta) => {
    await api.saveTemplate({
      name: meta.name,
      category: meta.category,
      shortcut: meta.shortcut,
      subject: email ? replySubject(email.subject) : "",
      body,
      is_html: false,
      scope: meta.scope ?? "personal",
      workspace_ids: meta.workspace_ids,
    })
    const res = await api.getTemplates()
    setPersonalTemplates(res.templates ?? [])
    setTeamTemplates(res.teamTemplates ?? [])
    toast.success(t("settings.template.saved"))
  }

  const send = async () => {
    if (!email || !body.trim() || !begin()) return
    try {
      const res = await api.sendMail({ to: [email.fromEmail], subject: replySubject(email.subject), body, is_html: false })
      if (!showUndoSendToast(res, { t, navigate })) {
        toast.success(t("emailDetail.replySent"))
      }
      setBody("")
      setOpen(false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("emailDetail.replyFailed"))
    } finally {
      end()
    }
  }

  return {
    open, setOpen, body, setBody, busy, send,
    personalTemplates, teamTemplates, sharedTemplates, applyTemplateText, expandShortcutAt, saveAsTemplate,
  }
}

type InlineReplyState = ReturnType<typeof useInlineReply>

// copyToClipboard copies text and confirms with the given key.
async function copyToClipboard(t: TFunc, text: string, okKey: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.success(t(okKey))
  } catch {
    toast.error(t("emailDetail.copyFailed"))
  }
}

// useMessageActions holds the actions the toolbar and the header take on the
// open message.
function useMessageActions(email: EmailDetail | null, setEmail: (email: EmailDetail) => void, invite: MeetingInvite | null, omitOriginal: boolean) {
  const navigate = useNavigate()
  const { t } = useI18n()
  const { user } = useAuth()
  // Keep the shared inbox state (sidebar badge, header notifications) in sync
  // with read/flag/label/delete actions taken in the reading view.
  const { patchInbox, removeFromInbox } = useMailbox()
  const confirm = useConfirm()
  const [ownIdentities, setOwnIdentities] = useState<string[]>([])

  useEffect(() => {
    api.getIdentities()
      .then((list) => setOwnIdentities(list))
      .catch(() => undefined)
  }, [])

  // run guards an action on an open message and reports its failure.
  const run = async (failKey: string, action: (m: EmailDetail) => Promise<void>) => {
    if (!email) return
    try {
      await action(email)
    } catch {
      toast.error(t(failKey))
    }
  }

  const handleDelete = () => run("emailDetail.failedToDelete", async (m) => {
    await api.deleteMail(m.id)
    removeFromInbox([m.id])
    toast.success(t("emailDetail.movedToTrash"))
    navigate("/inbox")
  })

  const handleRecall = async () => {
    if (!email) return
    const ok = await confirm({ title: t("emailDetail.recall"), message: t("emailDetail.recallConfirm") })
    if (!ok) return
    await run("emailDetail.recallFailed", async (m) => {
      const outcome = recallOutcome(await api.recallMail(m.id))
      toast[outcome.level](t(outcome.key, outcome.params))
    })
  }

  const handleRecover = () => run("emailDetail.recoverFailed", async (m) => {
    const res = await api.recoverMail(m.id)
    toast.success(t("emailDetail.recovered", { folder: res.folder }))
    navigate("/inbox")
  })

  const handleSnooze = async (untilIso: string) => {
    if (!email) return
    try {
      await api.snoozeMail(email.id, untilIso)
      removeFromInbox([email.id])
      toast.success(email.folder === "snoozed" ? t("snoozed.rescheduled") : t("snoozed.snoozedToast"))
      navigate("/snoozed")
    } catch {
      toast.error(t("snoozed.snoozeFailed"))
    }
  }

  const handleUnsnooze = () => run("snoozed.unsnoozeFailed", async (m) => {
    const res = await api.unsnoozeMail(m.id)
    toast.success(t("snoozed.unsnoozed"))
    navigate(`/email/${encodeURIComponent(res.id)}`)
  })

  // quoteLabels resolves the localized strings the query-string builders need,
  // so those stay free of the i18n context and testable on their own.
  const quoteLabels = (m: EmailDetail): QuoteLabels => ({
    replyHeader: t("emailDetail.replyQuoteHeader", { sender: m.from, date: m.date }),
    forwardedMessage: t("emailDetail.forwardedMessage"),
    from: t("common.from"),
    date: t("common.date"),
    subject: t("common.subject"),
    to: t("common.to"),
  })

  const handleReply = () => {
    if (!email) return
    const q = replyParams(email, quoteLabels(email), omitOriginal, ownIdentities)
    q.set("sourceMessageId", email.id)
    q.set("responseAction", "reply")
    navigate(`/compose?${q.toString()}`)
  }
  const handleReplyAll = () => {
    if (!email) return
    const q = replyAllParams(email, quoteLabels(email), user?.email, omitOriginal, ownIdentities)
    q.set("sourceMessageId", email.id)
    q.set("responseAction", "reply_all")
    navigate(`/compose?${q.toString()}`)
  }
  const handleForward = () => {
    if (!email) return
    const q = forwardParams(email, quoteLabels(email))
    q.set("sourceMessageId", email.id)
    q.set("responseAction", "forward")
    navigate(`/compose?${q.toString()}`)
  }

  const handleMarkUnread = () => run("emailDetail.failedToMarkUnread", async (m) => {
    await api.setFlag(m.id, "\\Seen", false)
    patchInbox([m.id], { read: false })
    toast.success(t("emailDetail.markedUnread"))
    navigate("/inbox")
  })

  // handleFollowup sets the message's follow-up flag: a coloured flag with an
  // optional due date, mark-complete, or clear. It ports the old webmail's rich
  // follow-up beyond the plain \Flagged star (the API call also syncs \Flagged).
  const handleFollowup = (action: FollowupAction, color?: number, due?: string) => run("emailDetail.failedToUpdateFollowUp", async (m) => {
    await api.setFollowup(m.id, action, color, due)
    setEmail({ ...m, ...followupPatch(m, action, color, due) })
    patchInbox([m.id], { starred: action === "flag" })
    toast.success(t(FOLLOWUP_TOAST_KEYS[action]))
  })

  const handleBoardMove = (col: KanbanColumn | "none") => run("board.moveFailed", async (m) => {
    const res = await api.moveKanbanCard(m.id, col)
    const nextFlagged = res.flagStatus === 2
    setEmail({
      ...m,
      labels: res.labels,
      followupStatus: res.flagStatus,
      flagged: nextFlagged,
    })
    patchInbox([m.id], { labels: res.labels, starred: nextFlagged })
    toast.success(col === "none" ? t("board.removed") : t("board.moved"))
  })

  // saveLabels persists the full label set and updates state on success.
  const saveLabels = async (next: string[]) => {
    if (!email) return
    setEmail({ ...email, labels: next })
    try {
      await api.setMailLabels(email.id, next)
      patchInbox([email.id], { labels: next })
    } catch {
      setEmail(email)
      toast.error(t("emailDetail.failedToUpdateLabels"))
    }
  }

  const addLabel = (value: string) => {
    if (!email || !value || email.labels.includes(value)) return
    void saveLabels([...email.labels, value])
  }

  const removeLabel = (label: string) => {
    if (email) void saveLabels(email.labels.filter((l) => l !== label))
  }

  const exportEML = () => run("emailDetail.exportFailed", (m) =>
    downloadBlob(api.withOwner(`/api/v1/mail/export?id=${encodeURIComponent(m.id)}`), (m.subject || "message") + ".eml"))

  const exportMSG = () => run("emailDetail.exportFailed", (m) =>
    downloadBlob(api.withOwner(`/api/v1/mail/export?id=${encodeURIComponent(m.id)}&format=msg`), (m.subject || "message") + ".msg"))

  // exportICS downloads the message's embedded meeting invite as an .ics file
  // (reference mail "Export as" ICS). Only offered when the message is an
  // invite; the backend serves the calendar part verbatim to keep the iTIP
  // METHOD intact.
  const exportICS = () => run("emailDetail.exportFailed", (m) =>
    downloadBlob(api.withOwner(`/api/v1/mail/export-ics?id=${encodeURIComponent(m.id)}`), (invite?.summary || m.subject || "invite") + ".ics"))

  const handleMove = (folder: string, label: string) => run("emailDetail.failedToMove", async (m) => {
    await api.moveMail(m.id, folder)
    toast.success(t("emailDetail.movedTo", { folder: label }))
    navigate("/inbox")
  })

  // handleCopy copies the open message into another folder, leaving the original
  // in place so the reader stays valid (no navigation, unlike move).
  const handleCopy = (folder: string, label: string) => run("emailDetail.copyFailed", async (m) => {
    await api.copyMail(m.id, folder)
    toast.success(t("emailDetail.copiedTo", { folder: label }))
  })

  const handleMoveToOnlineArchive = () => run("inbox.moveToOnlineArchiveFailed", async (m) => {
    await api.moveToArchive([m.id])
    toast.success(t("inbox.movedToOnlineArchive", { count: "1" }))
    navigate("/inbox")
  })

  const handleSetRetention = async (policyTag?: string | null, archiveTag?: string | null, clear?: boolean) => {
    if (!email) return
    try {
      const res = await api.setMessageRetention(email.id, { policyTag, archiveTag, clear })
      setEmail({
        ...email,
        policyTag: res.policyTag,
        retentionDays: res.retentionDays,
        retentionDate: res.retentionDate,
        archiveTag: res.archiveTag,
        archiveDate: res.archiveDate,
      })
      toast.success(t("retention.updated"))
    } catch {
      toast.error(t("retention.updateFailed"))
    }
  }

  const copyAddr = (addr: string) => copyToClipboard(t, addr, "emailDetail.emailCopied")
  const copyAddrs = (addrs: string[]) => copyToClipboard(t, addrs.join(", "), "emailDetail.recipientsCopied")

  const handleReportPhishing = async (comment: string, blockSender: boolean): Promise<boolean> => {
    if (!email) return false
    try {
      const res = await api.reportPhishing(email.id, comment, blockSender)
      removeFromInbox([email.id])
      toast.success(t(res.simulation ? "emailDetail.reportPhishingSimSuccess" : "emailDetail.reportPhishingSuccess"))
      navigate("/inbox")
      return true
    } catch {
      toast.error(t("emailDetail.reportPhishingFailed"))
      return false
    }
  }

  const handleReportSpam = () => run("emailDetail.reportSpamFailed", async (m) => {
    await api.reportSpam(m.id, true)
    removeFromInbox([m.id])
    toast.success(t("emailDetail.reportSpamSuccess"))
    navigate("/inbox")
  })

  const handleReportNotSpam = () => run("emailDetail.notSpamFailed", async (m) => {
    await api.reportNotSpam(m.id, true)
    removeFromInbox([m.id])
    toast.success(t("emailDetail.notSpamSuccess"))
    navigate("/inbox")
  })

  const handleArchive = () => run("inbox.failedToArchive", async (m) => {
    await api.moveMail(m.id, "archive")
    removeFromInbox([m.id])
    toast.success(t("inbox.messageArchived", { count: "1" }))
    navigate("/inbox")
  })

  const handleToggleStar = () => run("inbox.failedToUpdateStar", async (m) => {
    const next = !m.flagged
    await api.setFlag(m.id, "\\Flagged", next)
    setEmail({ ...m, flagged: next })
    patchInbox([m.id], { starred: next })
  })

  const handleBack = () => navigate(-1)

  return {
    handleDelete, handleRecall, handleRecover, handleSnooze, handleUnsnooze,
    handleReply, handleReplyAll, handleForward, handleMarkUnread, handleArchive, handleToggleStar, handleBack,
    handleFollowup, handleBoardMove, addLabel, removeLabel, exportEML, exportMSG, exportICS, handleMove, handleCopy,
    handleMoveToOnlineArchive, handleSetRetention, handleReportPhishing, handleReportSpam, handleReportNotSpam, copyAddr, copyAddrs,
  }
}

type MessageActions = ReturnType<typeof useMessageActions>

// useReaderShortcuts binds the reading-view shortcuts, gated by the shortcut
// mode: r/a (reply/reply-all) are basic; F/#/U (forward/delete/mark-unread) are
// extended. Ignored while typing, and fully off when the mode is "off".
function useReaderShortcuts(actions: MessageActions, onSenderCleanup: () => void) {
  useEffect(() => {
    const handlers: Record<ReaderAction, () => void> = {
      reply: actions.handleReply,
      replyAll: actions.handleReplyAll,
      forward: actions.handleForward,
      delete: () => void actions.handleDelete(),
      markUnread: () => void actions.handleMarkUnread(),
      archive: () => void actions.handleArchive(),
      star: () => void actions.handleToggleStar(),
      back: actions.handleBack,
      senderCleanup: onSenderCleanup,
    }
    const onKey = (e: KeyboardEvent) => {
      const action = readerShortcut(e, getShortcutMode(), getShortcutProfile())
      if (!action) return
      e.preventDefault()
      handlers[action]()
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  })
}

// EmailDetailPage renders a single message. It reads the id from the route, or
// from an `id` prop when embedded in the inbox preview pane (no navigation).
function isIrmRestricted(irm: EmailDetail["irm"]): boolean {
  return Boolean(irm?.protected && !irm.isOwner)
}

function irmBlocked(restricted: boolean, allowed: boolean | undefined): boolean {
  return restricted && !allowed
}

function irmAllowed(restricted: boolean, allowed: boolean | undefined): boolean {
  return !restricted || Boolean(allowed)
}

function irmFlagsOf(irm: EmailDetail["irm"]) {
  const restricted = isIrmRestricted(irm)
  return {
    restricted,
    expired: restricted && Boolean(irm?.expired),
    blockCopy: irmBlocked(restricted, irm?.extractAllowed),
    blockPrint: irmBlocked(restricted, irm?.printAllowed),
    blockExport: irmBlocked(restricted, irm?.exportAllowed),
    allowReply: irmAllowed(restricted, irm?.replyAllowed),
  }
}

function senderAddressOf(email: EmailDetail | null): string {
  if (!email) return ""
  return splitAddress(email.from || "").email.trim().toLowerCase()
}

function isBlockedDetailKey(e: React.KeyboardEvent<HTMLDivElement>, blockCopy: boolean, blockPrint: boolean): boolean {
  if (!(e.ctrlKey || e.metaKey)) return false
  const k = e.key.toLowerCase()
  return (blockCopy && k === "c") || (blockPrint && k === "p")
}

function shouldShowDetailAttachments(count: number, expired: boolean, blockExport: boolean, blockCopy: boolean): boolean {
  if (count === 0 || expired) return false
  return !blockExport || !blockCopy
}

function DetailBodySection({
  email,
  irm,
  irmExpired,
  showImages,
  onShowImages,
  onUpdateEmail,
}: {
  email: EmailDetail
  irm: EmailDetail["irm"]
  irmExpired: boolean
  showImages: boolean
  onShowImages: () => void
  onUpdateEmail: (updater: (prev: EmailDetail) => EmailDetail) => void
}) {
  return (
    <div className="relative px-6 pb-6">
      {irm?.protected && <IrmProtectionBanner irm={irm} />}
      {email.sensitivityLabel && <SensitivityBanner label={email.sensitivityLabel} />}
      <ReceiptPrompt email={email} onAnswered={() => onUpdateEmail((e) => ({ ...e, receiptRequested: false }))} />
      <SecurityWarningBanners email={email} />
      <PrivacyProtectionBanner email={email} />
      <UnsubscribeBanner email={email} onUpdated={(u) => onUpdateEmail((e) => ({ ...e, unsubscribe: u }))} />
      <SmimeBanner email={email} />
      <OpenPGPBanner email={email} />
      <StructuredCards info={email.structuredCards} />
      <VotingBanner messageId={email.id} voting={email.voting} onUpdated={(next) => onUpdateEmail((e) => ({ ...e, voting: next }))} />
      {!irmExpired && <MessageBody content={email.content} showImages={showImages} onShowImages={onShowImages} />}
      <IrmWatermarkOverlay irm={irm} />
      {!irm?.watermarkEnabled && <SensitivityWatermarkOverlay label={email.sensitivityLabel} />}
    </div>
  )
}

function detailContainerClass(blockPrint: boolean): string {
  return blockPrint ? "space-y-4 print:hidden" : "space-y-4"
}

function detailCardClass(blockCopy: boolean): string {
  return blockCopy ? "relative overflow-hidden rounded-lg border bg-card select-none" : "relative overflow-hidden rounded-lg border bg-card"
}

function DetailOverlays({
  galleryOpen,
  setGalleryOpen,
  mailId,
  macroAction,
  setMacroAction,
  senderEmail,
  embedded,
  onDone,
}: {
  galleryOpen: boolean
  setGalleryOpen: (open: boolean) => void
  mailId: string
  macroAction: SenderMacroAction | null
  setMacroAction: (act: SenderMacroAction | null) => void
  senderEmail: string
  embedded: boolean | undefined
  onDone: () => void
}) {
  return (
    <>
      <AttachmentGalleryDrawer open={galleryOpen} onOpenChange={setGalleryOpen} mailId={mailId} />
      <SenderMacroDialog
        open={macroAction !== null}
        onOpenChange={(open) => { if (!open) setMacroAction(null) }}
        senderEmail={senderEmail}
        messageId={mailId}
        initialAction={macroAction ?? "archive_block_unsubscribe"}
        onCompleted={(res) => { if (res.unsubscribeStatus !== "manual_required" && !embedded) onDone() }}
      />
    </>
  )
}

function DetailMessageCard({
  email,
  message,
  prefs,
  actions,
  attachments,
  notes,
  inviteActions,
  reply,
  flags,
  showAttachments,
  itemDataOpen,
  onCloseItemData,
  onOpenGallery,
}: {
  email: EmailDetail
  message: ReturnType<typeof useMessage>
  prefs: ReaderPrefs
  actions: MessageActions
  attachments: ReturnType<typeof useAttachments>
  notes: ReturnType<typeof useNotes>
  inviteActions: ReturnType<typeof useInviteActions>
  reply: ReturnType<typeof useInlineReply>
  flags: ReturnType<typeof irmFlagsOf>
  showAttachments: boolean
  itemDataOpen: boolean
  onCloseItemData: () => void
  onOpenGallery: () => void
}) {
  const preventCopy = flags.blockCopy ? (e: React.SyntheticEvent) => e.preventDefault() : undefined
  return (
    <div
      className={detailCardClass(flags.blockCopy)}
      onCopy={preventCopy}
      onCut={preventCopy}
      onContextMenu={preventCopy}
    >
      <MessageHeader email={email} categoryColors={prefs.categoryColors} retentionPolicy={prefs.retentionPolicy} actions={actions} />
      {email.annotatable && <NotesPanel notes={message.notes} editor={notes} />}
      {message.invite && <InvitePanel email={email} invite={message.invite} actions={inviteActions} />}
      <AnswerDialog actions={inviteActions} />
      <Separator className="my-6" />
      <DetailBodySection
        email={email}
        irm={email.irm}
        irmExpired={flags.expired}
        showImages={message.showImages}
        onShowImages={() => message.setShowImages(true)}
        onUpdateEmail={(fn) => message.setEmail((e) => (e ? fn(e) : e))}
      />
      {showAttachments && (
        <AttachmentList email={email} prefs={prefs} attachments={attachments} onOpenGallery={onOpenGallery} />
      )}
      {reply.open && flags.allowReply && <InlineReply email={email} reply={reply} />}
      {itemDataOpen && <ItemDataPanel email={email} onClose={onCloseItemData} />}
    </div>
  )
}

export function EmailDetailPage({ id: propId, embedded }: { id?: string; embedded?: boolean } = {}) {
  const params = useParams()
  const id = propId ?? params.id
  const prefs = useReaderPrefs()
  const message = useMessage(id)
  const { email, setEmail, invite } = message
  const actions = useMessageActions(email, setEmail, invite, prefs.omitOriginal)
  const attachments = useAttachments(email)
  const notes = useNotes(email, message.setNotes)
  const inviteActions = useInviteActions(email, invite, () => void actions.handleDelete())
  const reply = useInlineReply(email)
  const [itemDataOpen, setItemDataOpen] = useState(false)
  const [galleryOpen, setGalleryOpen] = useState(false)
  const [macroAction, setMacroAction] = useState<SenderMacroAction | null>(null)
  const navigate = useNavigate()
  const senderEmail = senderAddressOf(email)
  const validSender = senderEmail.includes("@")
  const openSenderMacro = (act: SenderMacroAction = "archive_block_unsubscribe") => {
    if (validSender) setMacroAction(act)
  }
  useReaderShortcuts(actions, () => openSenderMacro())

  if (message.loading) return <div className="space-y-4"><LoadingSpinner /></div>
  if (!email) return <div className="space-y-4"><MessageNotFound /></div>
  const flags = irmFlagsOf(email.irm)
  const showAttachments = shouldShowDetailAttachments(email.attachments.length, flags.expired, flags.blockExport, flags.blockCopy)

  const handleProtectedKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (isBlockedDetailKey(e, flags.blockCopy, flags.blockPrint)) e.preventDefault()
  }

  return (
    <div className={detailContainerClass(flags.blockPrint)} onKeyDown={flags.restricted ? handleProtectedKeyDown : undefined}>
      <div className="flex items-center justify-between">
        <PrimaryActions email={email} id={id} embedded={embedded} actions={actions} onReply={() => reply.setOpen((v) => !v)} />
        <SecondaryActions
          email={email}
          actions={actions}
          prefs={prefs}
          hasInvite={invite !== null}
          onItemData={() => setItemDataOpen((v) => !v)}
          onOpenGallery={() => setGalleryOpen(true)}
          onSenderMacro={validSender ? openSenderMacro : undefined}
        />
      </div>
      <DetailMessageCard
        email={email}
        message={message}
        prefs={prefs}
        actions={actions}
        attachments={attachments}
        notes={notes}
        inviteActions={inviteActions}
        reply={reply}
        flags={flags}
        showAttachments={showAttachments}
        itemDataOpen={itemDataOpen}
        onCloseItemData={() => setItemDataOpen(false)}
        onOpenGallery={() => setGalleryOpen(true)}
      />
      <DetailOverlays
        galleryOpen={galleryOpen}
        setGalleryOpen={setGalleryOpen}
        mailId={email.id}
        macroAction={macroAction}
        setMacroAction={setMacroAction}
        senderEmail={senderEmail}
        embedded={embedded}
        onDone={() => navigate("/inbox")}
      />
    </div>
  )
}

function LoadingSpinner() {
  return (
    <div className="flex items-center justify-center py-16">
      <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
    </div>
  )
}

function MessageNotFound() {
  const { t } = useI18n()
  const navigate = useNavigate()
  return (
    <div className="flex flex-col items-center justify-center py-16 text-center">
      <h3 className="mt-4 text-lg font-semibold">{t("emailDetail.notFound")}</h3>
      <p className="text-sm text-muted-foreground">{t("emailDetail.notFoundDescription")}</p>
      <Button className="mt-4" onClick={() => navigate("/inbox")}>{t("emailDetail.backToInbox")}</Button>
    </div>
  )
}

function canSnoozeFolderName(folder: string): boolean {
  return folder !== "drafts" && folder !== "trash" && folder !== "sent"
}

function PrimarySnoozeControl({ folder, onSnooze, onUnsnooze }: { folder: string; onSnooze: (iso: string) => void; onUnsnooze: () => void }) {
  const { t } = useI18n()
  if (folder === "snoozed") {
    return (
      <>
        <SnoozePopover onSnooze={onSnooze} title={t("snoozed.reschedule")} />
        <Button variant="ghost" size="sm" onClick={onUnsnooze} title={t("snoozed.unsnooze")}>
          <Undo2 className="h-4 w-4 mr-1" />{t("snoozed.unsnooze")}
        </Button>
      </>
    )
  }
  if (!canSnoozeFolderName(folder)) return null
  return <SnoozePopover onSnooze={onSnooze} title={t("snoozed.snooze")} />
}

function primaryActionPerms(irm: EmailDetail["irm"]) {
  const restricted = isIrmRestricted(irm)
  return {
    canReply: irmAllowed(restricted, irm?.replyAllowed),
    canReplyAll: irmAllowed(restricted, irm?.replyAllAllowed),
    canForward: irmAllowed(restricted, irm?.forwardAllowed),
  }
}

// PrimaryActions is the toolbar's left group: back, reply, reply all, forward,
// pop out, and recall or recover where the folder allows it.
function PrimaryActions({ email, id, embedded, actions, onReply }: {
  email: EmailDetail
  id: string | undefined
  embedded: boolean | undefined
  actions: MessageActions
  onReply: () => void
}) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const perms = primaryActionPerms(email.irm)
  return (
    <div className="flex items-center gap-1">
      {!embedded && (
        <Button variant="ghost" size="icon" onClick={() => navigate(-1)} title={t("common.back")}><ArrowLeft className="h-5 w-5" /></Button>
      )}
      {perms.canReply && (
        <Button variant="ghost" size="sm" onClick={onReply} title={t("common.reply")}><Reply className="h-4 w-4 mr-1" />{t("common.reply")}</Button>
      )}
      {perms.canReplyAll && (
        <Button variant="ghost" size="sm" onClick={actions.handleReplyAll} title={t("common.replyAll")}><ReplyAll className="h-4 w-4 mr-1" />{t("common.replyAll")}</Button>
      )}
      {perms.canForward && (
        <Button variant="ghost" size="sm" onClick={actions.handleForward} title={t("common.forward")}><Forward className="h-4 w-4 mr-1" />{t("common.forward")}</Button>
      )}
      <Button variant="ghost" size="icon" onClick={() => window.open(`/email/${id}`, "_blank", "noopener")} title={t("emailDetail.popOut")}><ExternalLink className="h-4 w-4" /></Button>
      {recallable(email.folder) && (
        <Button variant="ghost" size="sm" onClick={actions.handleRecall} title={t("emailDetail.recall")}><Undo2 className="h-4 w-4 mr-1" />{t("emailDetail.recall")}</Button>
      )}
      {email.folder === "Recoverable Items" && (
        <Button variant="ghost" size="sm" onClick={actions.handleRecover} title={t("emailDetail.recover")}><RotateCcw className="h-4 w-4 mr-1" />{t("emailDetail.recover")}</Button>
      )}
      <PrimarySnoozeControl folder={email.folder} onSnooze={actions.handleSnooze} onUnsnooze={() => void actions.handleUnsnooze()} />
    </div>
  )
}

function IconAction({ title, onClick, children, className }: { title: string; onClick: () => void; children: ReactNode; className?: string }) {
  return (
    <Button variant="ghost" size="icon" className={className} onClick={onClick} title={title}>
      {children}
    </Button>
  )
}

function QuickStepsMenu({ emailId }: { emailId: string }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const [steps, setSteps] = useState<QuickStep[]>([])

  useEffect(() => {
    let cancelled = false
    api.listQuickSteps()
      .then((res) => { if (!cancelled) setSteps(res.quick_steps ?? []) })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  if (steps.length === 0) return null

  const runStep = async (step: QuickStep) => {
    try {
      const res = await api.runQuickStep(step.id, [emailId])
      window.dispatchEvent(new Event("hermex:mail-changed"))
      toast.success(t("emailDetail.quickStepRan", { name: step.name }))
      if (res.draft_id) {
        navigate(`/compose?draft=${encodeURIComponent(res.draft_id)}`)
        return
      }
      if (res.moved_to) {
        navigate(`/${res.moved_to}`)
      }
    } catch {
      toast.error(t("emailDetail.quickStepFailed"))
    }
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" title={t("settings.quickSteps.title")}>
          <Zap className="h-5 w-5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {steps.map((step) => (
          <DropdownMenuItem key={step.id} onClick={() => void runStep(step)}>
            <Zap className="mr-2 h-4 w-4" />
            {step.name}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// SecondaryActions is the toolbar's right group: follow-up, mark unread, move,
// copy, export, item data, print, source, headers and delete.
function SenderMacroMenu({ onPick }: { onPick: (action: SenderMacroAction) => void }) {
  const { t } = useI18n()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" title={t("senderMacro.menuTrigger")}>
          <UserX className="h-5 w-5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {SENDER_MACRO_ACTIONS.map((action) => (
          <DropdownMenuItem key={action} onClick={() => onPick(action)}>
            {t(`senderMacro.actions.${action}`)}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function canExportDetailMessage(irm: EmailDetail["irm"]): boolean {
  return !irm?.protected || irm.isOwner || irm.exportAllowed
}

function showDetailSenderMacro(folder: string, hasHandler: boolean): boolean {
  return hasHandler && folder !== "sent" && folder !== "drafts"
}

function ExportActions({ irm, onExportEML, onExportMSG }: { irm: EmailDetail["irm"]; onExportEML: () => void; onExportMSG: () => void }) {
  const { t } = useI18n()
  if (!canExportDetailMessage(irm)) return null
  return (
    <>
      <IconAction title={t("emailDetail.exportEML")} onClick={onExportEML}><Download className="h-5 w-5" /></IconAction>
      <IconAction title={t("emailDetail.exportMSG")} onClick={onExportMSG}><FileDown className="h-5 w-5" /></IconAction>
    </>
  )
}

function canPrintDetailMessage(irm: EmailDetail["irm"]): boolean {
  return !irm?.protected || irm.isOwner || irm.printAllowed
}

function SpamPhishingActions({
  folder,
  onNotSpam,
  onReportSpam,
  onOpenPhishing,
}: {
  folder: string
  onNotSpam: () => void
  onReportSpam: () => void
  onOpenPhishing: () => void
}) {
  const { t } = useI18n()
  const inSpam = ["spam", "junk", "junk email"].includes(folder.toLowerCase())
  if (inSpam) {
    return (
      <IconAction title={t("spam.notSpam")} onClick={onNotSpam}>
        <ShieldCheck className="h-5 w-5" />
      </IconAction>
    )
  }
  if (folder === "sent" || folder === "drafts") return null
  return (
    <>
      <IconAction title={t("emailDetail.reportSpam")} onClick={onReportSpam}>
        <Shield className="h-5 w-5" />
      </IconAction>
      <IconAction title={t("emailDetail.reportPhishing")} className="text-amber-600 dark:text-amber-400" onClick={onOpenPhishing}>
        <ShieldAlert className="h-5 w-5" />
      </IconAction>
    </>
  )
}

function PhishingReportDialog({
  open,
  busy,
  comment,
  blockSender,
  onCommentChange,
  onBlockChange,
  onClose,
  onSubmit,
}: {
  open: boolean
  busy: boolean
  comment: string
  blockSender: boolean
  onCommentChange: (v: string) => void
  onBlockChange: (v: boolean) => void
  onClose: () => void
  onSubmit: () => void
}) {
  const { t } = useI18n()
  return (
    <Dialog open={open} onOpenChange={(next) => { if (!busy && !next) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("emailDetail.reportPhishingTitle")}</DialogTitle>
          <DialogDescription>{t("emailDetail.reportPhishingDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="phish-comment">{t("emailDetail.reportPhishingComment")}</Label>
            <Textarea
              id="phish-comment"
              rows={3}
              value={comment}
              onChange={(e) => onCommentChange(e.target.value)}
            />
          </div>
          <div className="flex items-center gap-2">
            <Checkbox
              id="phish-block"
              checked={blockSender}
              onCheckedChange={(checked) => onBlockChange(checked === true)}
            />
            <Label htmlFor="phish-block">{t("emailDetail.blockSender")}</Label>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>{t("common.cancel")}</Button>
          <Button variant="destructive" onClick={onSubmit} disabled={busy}>{t("emailDetail.reportPhishingSubmit")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function SecondaryActions({ email, actions, prefs, hasInvite, onItemData, onOpenGallery, onSenderMacro }: {
  email: EmailDetail
  actions: MessageActions
  prefs: ReaderPrefs
  hasInvite: boolean
  onItemData: () => void
  onOpenGallery: () => void
  onSenderMacro?: (action: SenderMacroAction) => void
}) {
  const { t } = useI18n()
  const [raw, setRaw] = useState<{ kind: RawTextKind; open: boolean }>({ kind: "source", open: false })
  const openRaw = (kind: RawTextKind) => setRaw({ kind, open: true })
  const [phishOpen, setPhishOpen] = useState(false)
  const [phishComment, setPhishComment] = useState("")
  const [phishBlock, setPhishBlock] = useState(false)
  const [phishBusy, setPhishBusy] = useState(false)
  const submitPhishing = async () => {
    setPhishBusy(true)
    try {
      const ok = await actions.handleReportPhishing(phishComment.trim(), phishBlock)
      if (ok) {
        setPhishOpen(false)
        setPhishComment("")
        setPhishBlock(false)
      }
    } finally {
      setPhishBusy(false)
    }
  }
  return (
    <div className="flex items-center gap-1">
      <RawTextDialog open={raw.open} onOpenChange={(open) => setRaw((r) => ({ ...r, open }))} kind={raw.kind} id={email.id} baseName={email.subject} />
      <FollowupMenu email={email} onFollowup={actions.handleFollowup} onBoardMove={actions.handleBoardMove} />
      <QuickStepsMenu emailId={email.id} />
      {showDetailSenderMacro(email.folder, Boolean(onSenderMacro)) && onSenderMacro && <SenderMacroMenu onPick={onSenderMacro} />}
      <IconAction title={t("common.markUnread")} onClick={actions.handleMarkUnread}><Mail className="h-5 w-5" /></IconAction>
      <IconAction title={t("docPreview.gallery")} onClick={onOpenGallery}><Files className="h-5 w-5" /></IconAction>
      <FolderMenu title={t("emailDetail.moveToFolder")} icon={<FolderInput className="h-5 w-5" />} custom={[]} onPick={actions.handleMove} />
      <FolderMenu title={t("emailDetail.copyToFolder")} icon={<Copy className="h-5 w-5" />} custom={prefs.copyFolders} onPick={actions.handleCopy} />
      {prefs.archiveEnabled && (
        <IconAction title={t("inbox.moveToOnlineArchive")} onClick={actions.handleMoveToOnlineArchive}><HardDrive className="h-5 w-5" /></IconAction>
      )}
      <ExportActions irm={email.irm} onExportEML={actions.exportEML} onExportMSG={actions.exportMSG} />
      {hasInvite && (
        <IconAction title={t("emailDetail.exportICS")} onClick={actions.exportICS}>
          <CalendarArrowDown className="h-5 w-5" />
        </IconAction>
      )}
      {prefs.showItemData && (
        <IconAction title={t("emailDetail.itemData")} onClick={onItemData}>
          <Braces className="h-5 w-5" />
        </IconAction>
      )}
      {canPrintDetailMessage(email.irm) && (
        <IconAction title={t("emailDetail.print")} onClick={() => window.print()}>
          <Printer className="h-5 w-5" />
        </IconAction>
      )}
      {canExportDetailMessage(email.irm) && (
        <IconAction title={t("emailDetail.viewSource")} onClick={() => openRaw("source")}>
          <Code className="h-5 w-5" />
        </IconAction>
      )}
      <IconAction title={t("emailDetail.viewHeaders")} onClick={() => openRaw("headers")}>
        <FileText className="h-5 w-5" />
      </IconAction>
      <SpamPhishingActions
        folder={email.folder}
        onNotSpam={actions.handleReportNotSpam}
        onReportSpam={actions.handleReportSpam}
        onOpenPhishing={() => setPhishOpen(true)}
      />
      <IconAction title={t("common.delete")} className="text-destructive" onClick={actions.handleDelete}>
        <Trash2 className="h-5 w-5" />
      </IconAction>
      <PhishingReportDialog
        open={phishOpen}
        busy={phishBusy}
        comment={phishComment}
        blockSender={phishBlock}
        onCommentChange={setPhishComment}
        onBlockChange={setPhishBlock}
        onClose={() => setPhishOpen(false)}
        onSubmit={() => void submitPhishing()}
      />
    </div>
  )
}

// followupFill is the flag icon's fill: the flag's colour while it is set.
function followupFill(email: EmailDetail): string {
  if (email.followupStatus !== 2) return ""
  return FOLLOWUP_COLORS.find((c) => c.value === email.followupColor)?.fill ?? "fill-red-500 text-red-500"
}

function FollowupMenu({ email, onFollowup, onBoardMove }: {
  email: EmailDetail
  onFollowup: (action: FollowupAction, color?: number, due?: string) => void
  onBoardMove: (col: KanbanColumn | "none") => void
}) {
  const { t } = useI18n()
  const flagged = email.followupStatus === 2
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" title={t("emailDetail.followUp")} aria-pressed={flagged}>
          <Flag className={`h-5 w-5 ${followupFill(email)}`} />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60">
        <div className="flex gap-1 px-2 py-1.5">
          {FOLLOWUP_COLORS.map((c) => (
            <button
              key={c.value}
              type="button"
              title={t(`emailDetail.${c.key}`)}
              onClick={() => onFollowup("flag", c.value)}
              className={`flex h-7 w-7 items-center justify-center rounded hover:bg-accent ${
                flagged && email.followupColor === c.value ? "ring-2 ring-ring" : ""
              }`}
            >
              <Flag className={`h-4 w-4 ${c.fill}`} />
            </button>
          ))}
        </div>
        <DropdownMenuSeparator />
        <div className="px-2 py-1.5">
          <label className="text-xs text-muted-foreground">{t("emailDetail.followUpDue")}</label>
          <Input
            type="datetime-local"
            className="mt-1 h-8"
            defaultValue={toDatetimeLocal(email.followupDue)}
            onChange={(e) =>
              e.target.value &&
              onFollowup("flag", email.followupColor || 6, fromDatetimeLocal(e.target.value))
            }
          />
        </div>
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={() => onFollowup("complete")}>
          <Check className="mr-2 h-4 w-4" />
          {t("emailDetail.markComplete")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => onFollowup("clear")}>
          <X className="mr-2 h-4 w-4" />
          {t("emailDetail.clearFollowUp")}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <div className="px-2 py-1 text-xs text-muted-foreground">{t("board.menuSection")}</div>
        <DropdownMenuItem onClick={() => onBoardMove("todo")}>{t("board.colTodo")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => onBoardMove("waiting")}>{t("board.colWaiting")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => onBoardMove("done")}>{t("board.colDone")}</DropdownMenuItem>
        <DropdownMenuItem onClick={() => onBoardMove("none")}>{t("board.removeCard")}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// FolderMenu offers the fixed folder targets plus any custom folders.
function FolderMenu({ title, icon, custom, onPick }: {
  title: string
  icon: ReactNode
  custom: { id: string; label: string }[]
  onPick: (folder: string, label: string) => void
}) {
  const { t } = useI18n()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" title={title}>
          {icon}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {FOLDER_TARGETS.map((target) => (
          <DropdownMenuItem key={target.folder} onClick={() => onPick(target.folder, t(target.key))}>{t(target.key)}</DropdownMenuItem>
        ))}
        {custom.length > 0 && <DropdownMenuSeparator />}
        {custom.map((f) => (
          <DropdownMenuItem key={f.id} onClick={() => onPick(f.id, f.label)}>{f.label}</DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// MessageHeader shows the subject, the sender, the recipients, the date and
// the category labels.
function MessageHeader({ email, categoryColors, retentionPolicy, actions }: {
  email: EmailDetail
  categoryColors: Record<string, string>
  retentionPolicy: RetentionPolicyResponse | null
  actions: MessageActions
}) {
  const { t } = useI18n()
  const rows = [
    { label: t("common.to"), addrs: email.to, names: email.toNames },
    { label: t("emailDetail.cc"), addrs: email.cc ?? [], names: email.ccNames },
  ].filter((row) => row.addrs.length > 0)
  return (
    <div className="p-6 pb-0">
      <h1 className="text-2xl font-semibold leading-tight">{email.subject}</h1>
      <div className="flex items-start gap-4 mt-6">
        <div className="relative inline-block shrink-0">
          <Avatar className="h-12 w-12 ring-2 ring-primary/10">
            {email.bimi?.logoUrl && (
              <AvatarImage src={email.bimi.logoUrl} alt={email.from} />
            )}
            <AvatarFallback className="bg-gradient-to-br from-primary to-primary/80 text-primary-foreground font-semibold text-lg">
              {senderInitials(email.from)}
            </AvatarFallback>
          </Avatar>
          {email.bimi?.verified && (
            <span
              className="absolute -top-0.5 -right-0.5 rounded-full bg-background p-0.5 shadow-sm"
              title={t("emailDetail.bimiVerified")}
            >
              <BadgeCheck className="h-4 w-4 text-blue-500" />
            </span>
          )}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-semibold text-lg">{email.from}</span>
            <span className="text-sm text-muted-foreground">
              &lt;{email.fromEmail}&gt;
            </span>
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground transition-colors"
              title={t("emailDetail.copyEmail")}
              onClick={() => actions.copyAddr(email.fromEmail)}
            >
              <Copy className="h-3.5 w-3.5" />
            </button>
            <MailAuthBadge auth={email.auth} />
          </div>
          {rows.map((row) => (
            <RecipientRow key={row.label} label={row.label} addrs={row.addrs} names={row.names} actions={actions} />
          ))}
          <div className="mt-1 text-sm text-muted-foreground" title={formatAbsolute(email.date)}>{formatWhen(email.date, t)}</div>
          <LabelBar labels={email.labels} categoryColors={categoryColors} actions={actions} />
          <RetentionBar email={email} policy={retentionPolicy} onSet={actions.handleSetRetention} />
        </div>
      </div>
    </div>
  )
}

function RecipientRow({ label, addrs, names, actions }: {
  label: string
  addrs: string[]
  names: string[] | undefined
  actions: MessageActions
}) {
  const { t } = useI18n()
  return (
    <div className="mt-1 text-sm text-muted-foreground">
      <span className="font-medium text-foreground">{label}:</span>{" "}
      {addrs.map((addr, i) => {
        const nm = names?.[i]
        return (
          <span key={addr + i} className="inline-flex items-center gap-1">
            {i > 0 && ", "}
            <span>{nm ? `${nm} <${addr}>` : addr}</span>
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground transition-colors align-middle"
              title={t("emailDetail.copyEmail")}
              onClick={() => actions.copyAddr(addr)}
            >
              <Copy className="h-3 w-3" />
            </button>
          </span>
        )
      })}
      {addrs.length > 1 && (
        <button
          type="button"
          className="ml-1 text-muted-foreground hover:text-foreground transition-colors align-middle"
          title={t("emailDetail.copyAllRecipients")}
          onClick={() => actions.copyAddrs(addrs)}
        >
          <Copy className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  )
}

const AUTH_STATUS_KEYS: Record<string, string> = {
  pass: "emailDetail.authStatusPass",
  fail: "emailDetail.authStatusFail",
  softfail: "emailDetail.authStatusSoftfail",
  none: "emailDetail.authStatusNone",
  neutral: "emailDetail.authStatusNeutral",
  temperror: "emailDetail.authStatusTempError",
  permerror: "emailDetail.authStatusPermError",
  declined: "emailDetail.authStatusDeclined",
}

const AUTH_BADGE_META: Record<MailAuthLevel, { icon: LucideIcon; labelKey: string; badgeClass: string }> = {
  verified: {
    icon: ShieldCheck,
    labelKey: "emailDetail.authVerified",
    badgeClass: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
  partial: {
    icon: Shield,
    labelKey: "emailDetail.authPartial",
    badgeClass: "border-border bg-muted/60 text-muted-foreground",
  },
  failed: {
    icon: ShieldAlert,
    labelKey: "emailDetail.authFailed",
    badgeClass: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
}

function MailAuthBadge({ auth }: { auth?: MailAuth }) {
  const { t } = useI18n()
  const level = mailAuthLevel(auth)
  if (!level || !auth) return null
  const meta = AUTH_BADGE_META[level]
  const Icon = meta.icon
  const label = t(meta.labelKey)
  const formatStatus = (v?: string) => (v && AUTH_STATUS_KEYS[v] ? t(AUTH_STATUS_KEYS[v]) : (v ?? "-"))
  const rows = [
    { key: "DKIM", val: auth.dkim, extra: auth.dkimDomain ? t("emailDetail.authSignedBy", { domain: auth.dkimDomain }) : "" },
    { key: "SPF", val: auth.spf, extra: "" },
    { key: "DMARC", val: auth.dmarc, extra: "" },
    { key: "BIMI", val: auth.bimi, extra: "" },
  ].filter((row) => !!row.val)

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          title={label}
          aria-label={label}
          className={cn(
            "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium transition-opacity hover:opacity-80",
            meta.badgeClass,
          )}
        >
          <Icon className="h-3.5 w-3.5 shrink-0" />
          <span>{label}</span>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-64 p-3 text-xs">
        <div className="font-semibold text-foreground mb-2">{t("emailDetail.authDetailsTitle")}</div>
        <div className="space-y-1.5">
          {rows.map((row) => (
            <div key={row.key} className="flex items-start justify-between gap-2">
              <span className="font-medium text-muted-foreground">{row.key}</span>
              <span className="text-right text-foreground">
                <span>{formatStatus(row.val)}</span>
                {row.extra && <span className="block text-[11px] text-muted-foreground">{row.extra}</span>}
              </span>
            </div>
          ))}
        </div>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// LabelBar lists the message's category labels and adds one inline.
function hasRetentionBarInfo(email: EmailDetail, policy: RetentionPolicyResponse | null, visibleTagCount: number): boolean {
  return Boolean(email.retentionDate || email.archiveDate || email.policyTag || policy?.hold || visibleTagCount > 0)
}

function RetentionBar({ email, policy, onSet }: {
  email: EmailDetail
  policy: RetentionPolicyResponse | null
  onSet: (policyTag?: string | null, archiveTag?: string | null, clear?: boolean) => Promise<void>
}) {
  const { t } = useI18n()
  const personalRetentionTags = (policy?.tags ?? []).filter((tag) => tag.isVisible && tag.action !== "MoveToArchive")
  if (!hasRetentionBarInfo(email, policy, personalRetentionTags.length)) return null
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
      {policy?.hold && (
        <Badge variant="outline" className="border-amber-500/40 text-amber-600 dark:text-amber-400">
          {t("retention.activeHold")}
        </Badge>
      )}
      {email.retentionDate && (
        <Badge variant="outline">
          {t("retention.expiresOn", { date: email.retentionDate.slice(0, 10) })}
        </Badge>
      )}
      {email.archiveDate && (
        <Badge variant="outline">
          {t("retention.archivesOn", { date: email.archiveDate.slice(0, 10) })}
        </Badge>
      )}
      {personalRetentionTags.length > 0 && (
        <select
          aria-label={t("retention.selectMessageTag")}
          className="h-6 rounded border bg-background px-1.5 text-xs text-foreground"
          value={email.policyTag ?? ""}
          onChange={(e) => void onSet(e.target.value || "", undefined, false)}
        >
          <option value="">{t("retention.inherit")}</option>
          {personalRetentionTags.map((tag) => (
            <option key={tag.guid} value={tag.guid}>
              {tag.name} ({tag.retentionDays > 0 ? t("retention.daysUnit", { days: String(tag.retentionDays) }) : t("retention.neverExpire")})
            </option>
          ))}
        </select>
      )}
    </div>
  )
}

function LabelBar({ labels, categoryColors, actions }: {
  labels: string[]
  categoryColors: Record<string, string>
  actions: MessageActions
}) {
  const { t } = useI18n()
  const [editing, setEditing] = useState(false)
  const [newLabel, setNewLabel] = useState("")
  const commit = () => {
    actions.addLabel(newLabel.trim())
    setNewLabel("")
    setEditing(false)
  }
  return (
    <div className="mt-2 flex flex-wrap items-center gap-1.5">
      <Tag className="h-3.5 w-3.5 text-muted-foreground" />
      {labels.map((label) => (
        <LabelBadge key={label} label={label} color={categoryColors[label.toLowerCase()]} onRemove={() => actions.removeLabel(label)} />
      ))}
      {editing ? (
        <Input
          autoFocus
          value={newLabel}
          onChange={(e) => setNewLabel(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => {
            if (e.key === "Enter") commit()
            if (e.key === "Escape") { setNewLabel(""); setEditing(false) }
          }}
          placeholder={t("emailDetail.labelPlaceholder")}
          className="h-6 w-28 text-xs"
        />
      ) : (
        <button
          onClick={() => setEditing(true)}
          className="flex items-center gap-1 rounded border border-dashed px-1.5 py-0.5 text-xs text-muted-foreground hover:text-foreground"
        >
          <Plus className="h-3 w-3" />
          {t("emailDetail.addLabel")}
        </button>
      )}
    </div>
  )
}

function LabelBadge({ label, color, onRemove }: { label: string; color: string | undefined; onRemove: () => void }) {
  const { t } = useI18n()
  return (
    <Badge variant="secondary" className="gap-1" style={color ? { backgroundColor: color, color: "#fff" } : undefined}>
      {label}
      <button
        onClick={onRemove}
        className={color ? "opacity-80 hover:opacity-100" : "text-muted-foreground hover:text-destructive"}
        aria-label={t("emailDetail.removeLabel", { label })}
      >
        <X className="h-3 w-3" />
      </button>
    </Badge>
  )
}

// NotesPanel shows the sticky notes attached to this mail.
function NotesPanel({ notes, editor }: { notes: Note[]; editor: NotesEditor }) {
  const { t } = useI18n()
  return (
    <div className="mx-6 mt-4 rounded-lg border p-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm font-medium">
          <StickyNote className="h-4 w-4" />
          {t("emailDetail.notes")}
        </div>
        <Button size="sm" variant="ghost" onClick={() => editor.setOpen((open) => !open)} disabled={editor.busy}>
          <Plus className="mr-1 h-3.5 w-3.5" />
          {t("emailDetail.addNote")}
        </Button>
      </div>
      {notes.length === 0 && !editor.open && (
        <p className="mt-2 text-sm text-muted-foreground">{t("emailDetail.noNotes")}</p>
      )}
      {notes.length > 0 && (
        <ul className="mt-2 space-y-2">
          {notes.map((n) => (
            <li key={n.id} className="flex items-start justify-between gap-2 rounded-md bg-muted/50 p-2">
              {/* Note bodies are plain text; React escapes them. */}
              <span className="whitespace-pre-wrap text-sm">{n.body}</span>
              <Button
                size="icon"
                variant="ghost"
                className="h-6 w-6 shrink-0"
                onClick={() => editor.remove(n.id)}
                title={t("emailDetail.deleteNote")}
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </li>
          ))}
        </ul>
      )}
      {editor.open && <NoteEditor editor={editor} />}
    </div>
  )
}

function NoteEditor({ editor }: { editor: NotesEditor }) {
  const { t } = useI18n()
  return (
    <div className="mt-2 space-y-2">
      <Textarea
        value={editor.draft}
        onChange={(e) => editor.setDraft(e.target.value)}
        placeholder={t("emailDetail.notePlaceholder")}
        rows={3}
      />
      <div className="flex justify-end gap-2">
        <Button size="sm" variant="outline" onClick={() => { editor.setOpen(false); editor.setDraft("") }}>
          {t("common.cancel")}
        </Button>
        <Button size="sm" onClick={editor.add} disabled={editor.busy || !editor.draft.trim()}>
          {t("common.save")}
        </Button>
      </div>
    </div>
  )
}

function inviteTime(start: string): string {
  const d = new Date(start)
  return isNaN(d.getTime()) ? start : d.toLocaleString([], withTz())
}

// inviteWindow renders a meeting's span: its start, then the time it ends on the
// same day, or the whole end when it ends on another.
function inviteWindow(start: string, end?: string): string {
  const s = new Date(start)
  const e = new Date(end ?? "")
  if (isNaN(s.getTime()) || isNaN(e.getTime())) return inviteTime(start)
  const sameDay = s.toLocaleDateString([], withTz()) === e.toLocaleDateString([], withTz())
  const endText = sameDay ? e.toLocaleTimeString([], withTz({ hour: "2-digit", minute: "2-digit" })) : inviteTime(e.toISOString())
  return `${inviteTime(start)} - ${endText}`
}

// ANSWERS are the three answers to a meeting request.
const ANSWERS: { response: MeetingResponse; icon: LucideIcon; key: string }[] = [
  { response: "accept", icon: Check, key: "emailDetail.accept" },
  { response: "tentative", icon: HelpCircle, key: "emailDetail.tentative" },
  { response: "decline", icon: X, key: "emailDetail.decline" },
]

// InvitePanel shows what a message carrying a meeting is: a request to answer, an
// answer or a new time an attendee sent, a cancellation, or an event shared as a
// calendar file.
function InvitePanel({ email, invite, actions }: { email: EmailDetail; invite: MeetingInvite; actions: InviteActions }) {
  const { t } = useI18n()
  const icon = <CalendarCheck className="h-4 w-4 text-primary" />
  switch (invite.kind) {
    case "request":
      if (!invite.isOrganizer) return <RequestCard invite={invite} actions={actions} />
      return <MeetingCard icon={icon} title={t("emailDetail.meetingInvitation")} invite={invite} note={t("emailDetail.youOrganize")} />
    case "response": {
      const note = invite.response ? t(answerNoteKey(invite.response, false), { name: email.from }) : undefined
      return <MeetingCard icon={icon} title={t("emailDetail.meetingResponse")} invite={invite} note={note} />
    }
    case "counter":
      return <CounterCard email={email} invite={invite} />
    case "cancellation":
      return <CancellationCard invite={invite} actions={actions} />
  }
  return <MeetingCard icon={icon} title={t("emailDetail.calendarEvent")} invite={invite} />
}

// MeetingCard is the frame every meeting panel shares: its title, the meeting's
// details, a line stating where the meeting stands, and what the reader can do.
function MeetingCard({ icon, title, invite, note, children }: {
  icon: ReactNode
  title: string
  invite: MeetingInvite
  note?: string
  children?: ReactNode
}) {
  const { t } = useI18n()
  return (
    <div className="mx-6 mt-4 rounded-lg border border-primary/30 bg-primary/5 p-4">
      <div className="flex items-center gap-2 text-sm font-medium">
        {icon}
        {title}
      </div>
      <div className="mt-2 space-y-1 text-sm">
        {invite.summary && <div className="font-medium">{invite.summary}</div>}
        {invite.start && <div className="text-muted-foreground">{inviteWindow(invite.start, invite.end)}</div>}
        {invite.location && <div className="text-muted-foreground">{invite.location}</div>}
        {invite.organizer && (
          <div className="text-muted-foreground">{t("emailDetail.organizer", { name: invite.organizer })}</div>
        )}
      </div>
      {note && <p className="mt-2 text-sm font-medium">{note}</p>}
      {children}
    </div>
  )
}

// RequestCard offers the answers to a request and states the one already given.
// An organizer who asked for no answer is sent none, so the answers only record
// it, and no new time is offered.
function RequestCard({ invite, actions }: { invite: MeetingInvite; actions: InviteActions }) {
  const { t } = useI18n()
  const given = actions.answered ?? invite.response
  return (
    <MeetingCard
      icon={<CalendarCheck className="h-4 w-4 text-primary" />}
      title={t("emailDetail.meetingInvitation")}
      invite={invite}
      note={given ? t(answerNoteKey(given, true)) : undefined}
    >
      <div className="mt-3 flex flex-wrap items-center gap-2">
        {ANSWERS.map((answer) => (
          <AnswerButton key={answer.response} answer={answer} given={given} sends={!!invite.responseRequested} actions={actions} />
        ))}
        {invite.responseRequested && <ProposeMenu actions={actions} />}
      </div>
    </MeetingCard>
  )
}

// AnswerButton is one answer. When the organizer asked for answers, it opens the
// choice of how to send it; otherwise it records the answer alone.
function AnswerButton({ answer, given, sends, actions }: {
  answer: (typeof ANSWERS)[number]
  given: MeetingResponse | undefined
  sends: boolean
  actions: InviteActions
}) {
  const { t } = useI18n()
  const Icon = answer.icon
  const variant = given === answer.response ? "default" : "outline"
  if (!sends) {
    return (
      <Button size="sm" variant={variant} disabled={actions.busy} onClick={() => void actions.respond(answer.response, { send: false })}>
        <Icon className="mr-1 h-4 w-4" />
        {t(answer.key)}
      </Button>
    )
  }
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" variant={variant} disabled={actions.busy}>
          <Icon className="mr-1 h-4 w-4" />
          {t(answer.key)}
          <ChevronDown className="ml-1 h-3.5 w-3.5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start">
        <DropdownMenuItem onClick={() => void actions.respond(answer.response, { send: true })}>
          {t("emailDetail.sendResponseNow")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.openDraft(answer.response, false)}>
          {t("emailDetail.editResponse")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => void actions.respond(answer.response, { send: false })}>
          {t("emailDetail.noResponse")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// ProposeMenu proposes a new time with the two answers a proposal travels with:
// tentative and decline.
function ProposeMenu({ actions }: { actions: InviteActions }) {
  const { t } = useI18n()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" variant="outline" disabled={actions.busy}>
          <CalendarClock className="mr-1 h-4 w-4" />
          {t("emailDetail.proposeNewTime")}
          <ChevronDown className="ml-1 h-3.5 w-3.5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start">
        <DropdownMenuItem onClick={() => actions.openDraft("tentative", true)}>
          {t("emailDetail.tentativeProposeNewTime")}
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => actions.openDraft("decline", true)}>
          {t("emailDetail.declineProposeNewTime")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// CounterCard shows the new time an attendee proposed. The calendar part of a
// proposal carries the proposed time, not the meeting's, so it is shown as the
// proposal only.
function CounterCard({ email, invite }: { email: EmailDetail; invite: MeetingInvite }) {
  const { t } = useI18n()
  return (
    <MeetingCard
      icon={<CalendarClock className="h-4 w-4 text-primary" />}
      title={t("emailDetail.newTimeProposed")}
      invite={{ ...invite, start: undefined }}
      note={t("emailDetail.theyProposed", { name: email.from })}
    >
      {invite.proposedStart && (
        <p className="mt-1 text-sm">{t("emailDetail.proposedWindow", { time: inviteWindow(invite.proposedStart, invite.proposedEnd) })}</p>
      )}
    </MeetingCard>
  )
}

// CancellationCard shows a canceled meeting and, while it is still on the
// calendar, offers to remove it.
function CancellationCard({ invite, actions }: { invite: MeetingInvite; actions: InviteActions }) {
  const { t } = useI18n()
  return (
    <MeetingCard
      icon={<CalendarX className="h-4 w-4 text-destructive" />}
      title={t("emailDetail.meetingCanceled")}
      invite={invite}
      note={t("emailDetail.meetingCanceledNote")}
    >
      {invite.removable && (
        <div className="mt-3">
          <Button size="sm" variant="outline" onClick={() => void actions.removeFromCalendar()} disabled={actions.busy}>
            <Trash2 className="mr-1 h-4 w-4" />
            {t("emailDetail.removeFromCalendar")}
          </Button>
        </div>
      )}
    </MeetingCard>
  )
}

// AnswerDialog writes an answer before it is sent: the note for the organizer,
// and the new time when the answer proposes one.
function AnswerDialog({ actions }: { actions: InviteActions }) {
  const { t } = useI18n()
  const draft = actions.draft
  const propose = draft?.propose === true
  return (
    <Dialog open={draft !== null} onOpenChange={(open) => { if (!open) actions.setDraft(null) }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{draft ? t(draftTitleKey(draft.response, draft.propose)) : ""}</DialogTitle>
          <DialogDescription>{t(propose ? "emailDetail.proposeNewTimeHint" : "emailDetail.responseNoteHint")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          {propose && <ProposalFields actions={actions} />}
          <div className="space-y-1">
            <Label htmlFor="answer-note">{t("emailDetail.responseNote")}</Label>
            <Textarea
              id="answer-note"
              rows={4}
              value={actions.comment}
              onChange={(e) => actions.setComment(e.target.value)}
              placeholder={t("emailDetail.responseNotePlaceholder")}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => actions.setDraft(null)} disabled={actions.busy}>
            {t("common.cancel")}
          </Button>
          <Button onClick={actions.sendDraft} disabled={actions.busy || (propose && !actions.proposeStart)}>
            {t(propose ? "emailDetail.sendProposal" : "emailDetail.sendResponse")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ProposalFields picks the new time an answer proposes.
function ProposalFields({ actions }: { actions: InviteActions }) {
  const { t } = useI18n()
  return (
    <>
      <div className="space-y-1">
        <Label htmlFor="pt-start">{t("calendar.start")}</Label>
        <Input id="pt-start" type="datetime-local" value={actions.proposeStart} onChange={(e) => actions.setProposeStart(e.target.value)} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="pt-end">{t("calendar.end")}</Label>
        <Input id="pt-end" type="datetime-local" value={actions.proposeEnd} onChange={(e) => actions.setProposeEnd(e.target.value)} />
      </div>
    </>
  )
}

// smimeText is the S/MIME banner's text: encrypted, signed, or both.
function smimeText(t: TFunc, email: EmailDetail): string {
  const parts: string[] = []
  if (email.smimeEncrypted) parts.push(t("emailDetail.smimeEncrypted"))
  if (email.smimeSigned) {
    const key = email.smimeVerified ? "emailDetail.smimeSignedVerified" : "emailDetail.smimeSignedUnverified"
    parts.push(t(key, { signer: email.smimeSignedBy || "" }))
  }
  return parts.join(" · ")
}

// ReceiptPrompt asks about the read receipt the message is waiting for, when the
// reader chose to be asked.
function ReceiptPrompt({ email, onAnswered }: { email: EmailDetail; onAnswered: () => void }) {
  if (!email.receiptRequested) return null
  return <ReadReceiptBanner id={email.id} onAnswered={onAnswered} />
}

function hasPrivacySummary(privacy: EmailDetail["privacy"]): privacy is NonNullable<EmailDetail["privacy"]> {
  return Boolean(privacy && (privacy.blockedTrackers || privacy.strippedParams || privacy.proxiedImages))
}

function PrivacySummaryBadges({ privacy }: { privacy: NonNullable<EmailDetail["privacy"]> }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-2 min-w-0">
      <ShieldCheck className="h-4 w-4 shrink-0" />
      {privacy.blockedTrackers > 0 && (
        <span>{t("emailDetail.privacyBlockedTrackers", { count: String(privacy.blockedTrackers) })}</span>
      )}
      {privacy.strippedParams > 0 && (
        <span className="text-xs opacity-90">{t("emailDetail.privacyStrippedParams", { count: String(privacy.strippedParams) })}</span>
      )}
      {privacy.proxiedImages > 0 && privacy.proxyActive && (
        <Badge variant="outline" className="border-emerald-500 text-emerald-700 dark:text-emerald-300">
          {t("emailDetail.privacyProxiedImages", { count: String(privacy.proxiedImages) })}
        </Badge>
      )}
    </div>
  )
}

function PrivacyProtectionBanner({ email }: { email: EmailDetail }) {
  const { t } = useI18n()
  const [expanded, setExpanded] = useState(false)
  const privacy = email.privacy
  if (!hasPrivacySummary(privacy)) return null
  const domains = privacy.blockedDomains ?? []
  return (
    <div className="mb-3 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-100">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <PrivacySummaryBadges privacy={privacy} />
        {domains.length > 0 && (
          <Button variant="ghost" size="sm" onClick={() => setExpanded((prev) => !prev)}>
            {expanded ? t("emailDetail.privacyHideDetails") : t("emailDetail.privacyShowDetails")}
          </Button>
        )}
      </div>
      {expanded && domains.length > 0 && (
        <div className="mt-2 border-t border-emerald-200 pt-2 text-xs dark:border-emerald-800">
          <span className="font-medium">{t("emailDetail.privacyBlockedDomains")}: </span>
          <span>{domains.join(", ")}</span>
        </div>
      )}
    </div>
  )
}

function unsubscribeBannerKey(status: string, method?: string): string {
  if (status === "unsubscribed") return "emailDetail.unsubscribeBannerDone"
  if (status === "failed") return "emailDetail.unsubscribeBannerFailed"
  if (method === "one_click") return "emailDetail.unsubscribeBannerOneClick"
  if (method === "mailto") return "emailDetail.unsubscribeBannerMailto"
  return "emailDetail.unsubscribeBannerLink"
}

function UnsubscribeBanner({
  email,
  onUpdated,
}: {
  email: EmailDetail
  onUpdated: (next: NonNullable<EmailDetail["unsubscribe"]>) => void
}) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [archiveOld, setArchiveOld] = useState(false)
  const [deleteOld, setDeleteOld] = useState(false)
  const [blockSender, setBlockSender] = useState(false)
  const [busy, setBusy] = useState(false)
  const unsub = email.unsubscribe
  if (!unsub) return null

  const label = unsub.listName || email.from || unsub.senderEmail || ""
  const bannerKey = unsubscribeBannerKey(unsub.status, unsub.method)

  const confirm = async () => {
    setBusy(true)
    try {
      const res = await api.unsubscribeSender({
        key: unsub.key,
        messageId: email.id,
        archiveExisting: archiveOld,
        deleteExisting: deleteOld,
        blockSender,
      })
      if (res.method === "one_click") toast.success(t("emailDetail.unsubscribeSuccess"))
      else if (res.method === "mailto") toast.success(t("emailDetail.unsubscribeMailtoSent"))
      else {
        toast.success(t("emailDetail.unsubscribeManualHint"))
        if (res.webUrl && /^https?:\/\//i.test(res.webUrl)) {
          window.open(res.webUrl, "_blank", "noopener,noreferrer")
        }
      }
      onUpdated({ ...unsub, status: res.status, unsubscribedAt: res.unsubscribedAt, unsubscribedMethod: res.method })
      setOpen(false)
    } catch {
      toast.error(t("emailDetail.unsubscribeFailed"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-sm text-sky-900 dark:border-sky-800 dark:bg-sky-950/60 dark:text-sky-100">
        <div className="flex items-center gap-2 min-w-0">
          <MailMinus className="h-4 w-4 shrink-0" />
          <span>{t(bannerKey)}</span>
          {unsub.dkimVerified && (
            <Badge variant="outline" className="border-emerald-500 text-emerald-700 dark:text-emerald-300">
              {t("emailDetail.unsubscribeDKIMVerified")}
            </Badge>
          )}
        </div>
        {unsub.status !== "unsubscribed" && (
          <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
            {unsub.method === "http_link" ? t("emailDetail.unsubscribeOpenLink") : t("emailDetail.unsubscribeButton")}
          </Button>
        )}
      </div>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("emailDetail.unsubscribeDialogTitle", { name: label })}</DialogTitle>
            <DialogDescription>{t("emailDetail.unsubscribeDialogDesc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={archiveOld} onCheckedChange={(v) => { setArchiveOld(v === true); if (v === true) setDeleteOld(false) }} />
              <span>{t("emailDetail.unsubscribeArchiveOld")}</span>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={deleteOld} onCheckedChange={(v) => { setDeleteOld(v === true); if (v === true) setArchiveOld(false) }} />
              <span>{t("emailDetail.unsubscribeDeleteOld")}</span>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={blockSender} onCheckedChange={(v) => setBlockSender(v === true)} />
              <span>{t("emailDetail.unsubscribeBlockSender")}</span>
            </label>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
            <Button onClick={confirm} disabled={busy}>{t("emailDetail.unsubscribeButton")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

function SecurityWarningBanners({ email }: { email: EmailDetail }) {
  const { t } = useI18n()
  if (!email.external && !email.becAlert) return null
  return (
    <>
      {email.becAlert && (
        <div
          role="alert"
          className="mb-3 flex items-start gap-2 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-900 dark:border-red-700 dark:bg-red-950 dark:text-red-100"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="min-w-0">
            <div className="font-semibold">{t("emailDetail.becWarningTitle")}</div>
            {email.becReason && <div className="text-xs opacity-90">{email.becReason}</div>}
            {email.becTarget && (
              <div className="text-xs opacity-90">{t("emailDetail.becWarningTarget", { target: email.becTarget })}</div>
            )}
          </div>
        </div>
      )}
      {email.external && !email.becAlert && (
        <div
          role="note"
          className="mb-3 flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="min-w-0">
            <span className="font-semibold">{t("emailDetail.externalWarningTitle")}: </span>
            <span>{t("emailDetail.externalWarningBody")}</span>
          </div>
        </div>
      )}
    </>
  )
}

function SmimeBanner({ email }: { email: EmailDetail }) {
  const { t } = useI18n()
  if (!email.smimeSigned && !email.smimeEncrypted) return null
  const unverified = email.smimeSigned && !email.smimeVerified
  return (
    <div
      className={
        "mb-4 flex items-center gap-2 rounded-md border px-3 py-2 text-sm " +
        (unverified
          ? "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
          : "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950 dark:text-emerald-200")
      }
    >
      <ShieldCheck className="h-4 w-4 shrink-0" />
      <span>{smimeText(t, email)}</span>
    </div>
  )
}

function openpgpText(t: TFunc, email: EmailDetail): string {
  const parts: string[] = []
  if (email.pgpEncrypted) parts.push(t("emailDetail.openpgpEncrypted"))
  if (email.pgpSigned) {
    const key = email.pgpVerified ? "emailDetail.openpgpSignedVerified" : "emailDetail.openpgpSignedUnverified"
    parts.push(t(key, { signer: email.pgpSignedBy || email.fromEmail }))
  }
  if (email.pgpInline) parts.push(t("emailDetail.openpgpInlineBadge"))
  return parts.join(" · ")
}

function OpenPGPBanner({ email }: { email: EmailDetail }) {
  const { t } = useI18n()
  if (!email.pgpSigned && !email.pgpEncrypted) return null
  const unverified = email.pgpSigned && !email.pgpVerified
  return (
    <div
      className={
        "mb-4 flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm " +
        (unverified
          ? "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
          : "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-700 dark:bg-emerald-950 dark:text-emerald-200")
      }
    >
      <span className="flex items-center gap-2">
        <KeyRound className="h-4 w-4 shrink-0" />
        <span>{openpgpText(t, email)}</span>
      </span>
      {email.pgpKeyFingerprint && (
        <span className="font-mono text-xs opacity-80">{email.pgpKeyFingerprint}</span>
      )}
    </div>
  )
}

// MessageBody renders the sanitized body with smart dark-mode adaptation and
// remote-image blocking until the reader asks for them.
function MessageBody({ content, showImages, onShowImages }: { content: string; showImages: boolean; onShowImages: () => void }) {
  return (
    <SmartEmailBody
      content={content}
      blockRemote={!showImages}
      showBlockedNotice
      onShowImages={onShowImages}
      className="whitespace-pre-wrap"
    />
  )
}

function AttachmentList({ email, prefs, attachments, onOpenGallery }: {
  email: EmailDetail
  prefs: ReaderPrefs
  attachments: Attachments
  onOpenGallery: () => void
}) {
  const { t } = useI18n()
  const [previewIdx, setPreviewIdx] = useState<number | null>(null)
  const count = email.attachments.length
  const selected = attachments.selected.length
  const previewItems: PreviewableAttachmentRef[] = email.attachments.map((att) => ({
    messageId: email.id,
    index: att.index,
    filename: att.filename,
    contentType: att.contentType,
    size: att.size,
  }))
  return (
    <div className="border-t px-6 py-4">
      <div className="mb-2 flex items-center justify-between text-sm font-medium text-muted-foreground">
        <div className="flex items-center gap-1.5">
          <Paperclip className="h-4 w-4" />
          {t(count > 1 ? "emailDetail.attachments" : "emailDetail.attachment", { count: String(count) })}
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onOpenGallery}
            className="flex items-center gap-1 text-xs hover:text-foreground transition-colors"
            title={t("docPreview.gallery")}
          >
            <Files className="h-3.5 w-3.5" />
            {t("docPreview.gallery")}
          </button>
          {count > 1 && (
            <button
              onClick={attachments.handleDownloadAll}
              className="flex items-center gap-1 text-xs hover:text-foreground transition-colors"
              title={t("emailDetail.downloadAll")}
            >
              <Download className="h-3.5 w-3.5" />
              {selected > 0 ? t("emailDetail.downloadSelected", { count: String(selected) }) : t("emailDetail.downloadAll")}
            </button>
          )}
        </div>
      </div>
      <div className="flex flex-wrap gap-2">
        {email.attachments.map((att, pos) => (
          <AttachmentItem
            key={att.index}
            emailId={email.id}
            senderEmail={email.fromEmail}
            att={att}
            prefs={prefs}
            attachments={attachments}
            onPreview={() => setPreviewIdx(pos)}
          />
        ))}
      </div>
      <DocumentPreviewModal
        open={previewIdx !== null}
        onOpenChange={(open) => {
          if (!open) setPreviewIdx(null)
        }}
        items={previewItems}
        currentIndex={previewIdx ?? 0}
        onSelectIndex={(idx) => setPreviewIdx(idx)}
      />
    </div>
  )
}

function isOpenPGPKeyAttachment(att: AttachmentInfo): boolean {
  const ct = (att.contentType || "").toLowerCase()
  const name = (att.filename || "").toLowerCase()
  if (ct.includes("pgp-signature") || name.endsWith("signature.asc")) return false
  return ct.includes("pgp-keys") || name.endsWith(".asc")
}

async function importOpenPGPKeyAttachment(src: string, senderEmail: string, t: TFunc) {
  try {
    const res = await fetch(src, { credentials: "include" })
    if (!res.ok) throw new Error()
    const text = await res.text()
    const match = text.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----/)
    if (!match) throw new Error()
    const meta = await openpgpStore.inspectOpenPGPPublicKey(match[0])
    const address = meta.emails[0] || senderEmail
    await api.putOpenPGPKeyring(address, match[0])
    toast.success(t("emailDetail.openpgpAttachmentKeyImported", { address }))
  } catch {
    toast.error(t("emailDetail.openpgpAttachmentKeyInvalid"))
  }
}

function AttachmentItem({ emailId, senderEmail, att, prefs, attachments, onPreview }: {
  emailId: string
  senderEmail: string
  att: AttachmentInfo
  prefs: ReaderPrefs
  attachments: Attachments
  onPreview: () => void
}) {
  const { t } = useI18n()
  const src = api.withOwner(`/api/v1/mail/attachment?id=${encodeURIComponent(emailId)}&index=${att.index}`)
  // The server saves rather than renders unless asked, and it only honours the
  // ask for the types it serves as themselves (a PDF or an image). Everything
  // else stays opaque bytes.
  const inlineSrc = `${src}&disposition=inline`
  return (
    <div className="flex flex-col gap-1">
      <button
        draggable
        onPointerEnter={() => void attachments.prepareDrag(att)}
        onDragStart={(e) => attachments.handleDragStart(e, att)}
        onClick={(e) => attachments.handleClick(e, att)}
        className={cn(
          "flex items-center gap-2 rounded-lg border bg-card px-3 py-2 text-left text-sm transition-colors",
          attachments.selected.includes(att.index) ? "border-primary bg-primary/10" : "hover:bg-accent/50",
        )}
        title={t("emailDetail.downloadAttachment", { filename: att.filename })}
      >
        <Paperclip className="h-4 w-4 shrink-0 text-muted-foreground" />
        <span className="min-w-0">
          <span className="block truncate font-medium">{att.filename}</span>
          <span className="block text-xs text-muted-foreground">{formatFileSize(att.size)}</span>
        </span>
        <Download className="h-4 w-4 shrink-0 text-muted-foreground" />
      </button>
      {/* Open the attachment on its own, for reading a long document without
          the message around it. It is a link rather than a button so the
          browser's own "open in a new window" and "copy address" apply to it. */}
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onPreview}
          className="flex items-center gap-1 self-start text-xs text-muted-foreground hover:text-foreground transition-colors"
          title={t("docPreview.preview")}
        >
          <Eye className="h-3.5 w-3.5" />
          {t("docPreview.preview")}
        </button>
        <a
          href={inlineSrc}
          target="_blank"
          rel="noreferrer"
          className="flex items-center gap-1 self-start text-xs text-muted-foreground hover:text-foreground transition-colors"
          title={t("emailDetail.openAttachment", { filename: att.filename })}
        >
          <ExternalLink className="h-3.5 w-3.5" />
          {t("emailDetail.openInNewTab")}
        </a>
        {isOpenPGPKeyAttachment(att) && (
          <button
            type="button"
            onClick={() => void importOpenPGPKeyAttachment(src, senderEmail, t)}
            className="flex items-center gap-1 self-start text-xs text-primary hover:underline"
          >
            <KeyRound className="h-3.5 w-3.5" />
            {t("emailDetail.openpgpImportAttachmentKey")}
          </button>
        )}
      </div>
      {prefs.filePreview && <AttachmentPreview att={att} src={src} inlineSrc={inlineSrc} prefs={prefs} attachments={attachments} />}
    </div>
  )
}

// AttachmentPreview previews an image or a PDF inline. A PDF above the size cap
// waits for a click.
function AttachmentPreview({ att, src, inlineSrc, prefs, attachments }: {
  att: AttachmentInfo
  src: string
  inlineSrc: string
  prefs: ReaderPrefs
  attachments: Attachments
}) {
  const { t } = useI18n()
  if (att.contentType?.startsWith("image/")) {
    return <img src={inlineSrc} alt={att.filename} className="max-h-48 w-auto rounded border" loading="lazy" />
  }
  if (att.contentType !== "application/pdf") return null
  if (att.size > prefs.previewMaxBytes && !attachments.previewRequested.includes(att.index)) {
    return (
      <button
        onClick={() => attachments.requestPreview(att.index)}
        className="rounded-lg border bg-card px-3 py-2 text-left text-sm hover:bg-accent/50 transition-colors"
      >
        {t("emailDetail.previewLarge", { size: formatFileSize(att.size) })}
      </button>
    )
  }
  return (
    <object
      data={`${inlineSrc}#${pdfZoomFragment(prefs.pdfZoom)}`}
      type="application/pdf"
      className="h-96 w-full rounded border"
      aria-label={att.filename}
    >
      <a href={src} className="text-sm text-primary underline" download={att.filename}>
        {att.filename}
      </a>
    </object>
  )
}

function InlineReply({ email, reply }: { email: EmailDetail; reply: InlineReplyState }) {
  const { t } = useI18n()
  return (
    <div className="mt-4 rounded-lg border bg-card p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-sm text-muted-foreground">{t("emailDetail.inlineReplyTo", { who: email.fromEmail })}</span>
        <div className="flex items-center gap-2">
          <CannedResponsePicker
            personal={reply.personalTemplates}
            team={reply.teamTemplates}
            shared={reply.sharedTemplates}
            onInsert={reply.applyTemplateText}
            onSaveCurrent={reply.saveAsTemplate}
            canSaveCurrent={reply.body.trim().length > 0}
          />
          <button type="button" className="text-muted-foreground hover:text-foreground" onClick={() => reply.setOpen(false)}>×</button>
        </div>
      </div>
      <Textarea
        value={reply.body}
        onChange={(e) => reply.setBody(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Tab" || e.key === " ") {
            const pos = e.currentTarget.selectionStart ?? reply.body.length
            if (reply.expandShortcutAt(pos)) {
              e.preventDefault()
            }
          }
        }}
        rows={4}
        placeholder={t("emailDetail.replyPlaceholder")}
        className="mb-2"
      />
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-muted-foreground">{t("compose.shortcutTip")}</span>
        <div className="flex justify-end gap-2">
          <Button variant="outline" size="sm" onClick={() => reply.setOpen(false)} disabled={reply.busy}>{t("common.cancel")}</Button>
          <Button size="sm" onClick={reply.send} disabled={reply.busy || !reply.body.trim()}>
            {reply.busy ? t("common.sending") : t("common.send")}
          </Button>
        </div>
      </div>
    </div>
  )
}

function ItemDataPanel({ email, onClose }: { email: EmailDetail; onClose: () => void }) {
  const { t } = useI18n()
  return (
    <div className="mt-4 rounded-lg border bg-muted/30 p-3">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-xs font-medium uppercase text-muted-foreground">{t("emailDetail.itemData")}</span>
        <button type="button" className="text-muted-foreground hover:text-foreground" onClick={onClose}>×</button>
      </div>
      <div className="mb-2 text-xs">
        <span className="font-medium">{t("emailDetail.objectId")}:</span>{" "}
        <code className="break-all">{email.id}</code>
      </div>
      <div className="mb-1 text-xs font-medium">{t("emailDetail.properties")}</div>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all text-xs">{JSON.stringify(email, null, 2)}</pre>
    </div>
  )
}
