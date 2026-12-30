import type { TemplateEntry } from "./api"

export interface TemplateVariableContext {
  firstName?: string
  lastName?: string
  company?: string
  title?: string
  email?: string
  senderName?: string
  senderEmail?: string
  myName?: string
  myEmail?: string
  myFirstName?: string
  myCompany?: string
  subject?: string
  now?: Date
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function stripHtmlTags(raw: string): string {
  return raw
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|tr|h[1-6])>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .trim()
}

function firstWord(value: string | undefined): string {
  const cleaned = (value ?? "").trim()
  if (!cleaned || cleaned.includes("@")) return ""
  return cleaned.split(/\s+/)[0] ?? ""
}

function cleanTrim(v: string | undefined, fallback = ""): string {
  return v?.trim() || fallback
}

function formatDateTimeVars(dt: Date): { date: string; time: string } {
  const pad = (n: number) => String(n).padStart(2, "0")
  return {
    date: `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}`,
    time: `${pad(dt.getHours())}:${pad(dt.getMinutes())}`,
  }
}

function buildVarMap(ctx: TemplateVariableContext): Record<string, string> {
  const { date, time } = formatDateTimeVars(ctx.now ?? new Date())
  const senderEmail = cleanTrim(ctx.senderEmail, cleanTrim(ctx.email))
  return {
    first_name: cleanTrim(ctx.firstName, firstWord(ctx.senderName)),
    last_name: cleanTrim(ctx.lastName),
    company: cleanTrim(ctx.company),
    title: cleanTrim(ctx.title),
    email: cleanTrim(ctx.email, senderEmail),
    sender_name: cleanTrim(ctx.senderName, senderEmail),
    sender_email: senderEmail,
    my_name: cleanTrim(ctx.myName, cleanTrim(ctx.myEmail)),
    my_email: cleanTrim(ctx.myEmail),
    my_first_name: cleanTrim(ctx.myFirstName, firstWord(ctx.myName)),
    my_company: cleanTrim(ctx.myCompany),
    subject: cleanTrim(ctx.subject),
    date,
    time,
  }
}

const KNOWN_VAR_RE = /\{\{([a-zA-Z0-9_]+)\}\}|\{([a-zA-Z0-9_]+)\}/g

function substituteVars(text: string, vars: Record<string, string>, escapeValues: boolean): string {
  return text.replace(KNOWN_VAR_RE, (match, dbl?: string, sgl?: string) => {
    const key = dbl ?? sgl ?? ""
    if (!Object.prototype.hasOwnProperty.call(vars, key)) return match
    const val = vars[key]
    return escapeValues ? escapeHtml(val) : val
  })
}

export interface RenderedCannedResponse {
  subject: string
  body: string
  defaultTo: string[]
  defaultCc: string[]
  defaultBcc: string[]
}

export function renderCannedResponse(
  entry: TemplateEntry,
  ctx: TemplateVariableContext,
  targetIsHtml: boolean
): RenderedCannedResponse {
  const vars = buildVarMap(ctx)
  const subject = substituteVars(entry.subject || "", vars, false)
  const defaultTo = entry.default_to ?? []
  const defaultCc = entry.default_cc ?? []
  const defaultBcc = entry.default_bcc ?? []
  if (targetIsHtml) {
    const source = entry.is_html ? entry.body : escapeHtml(entry.body).replace(/\n/g, "<br>")
    return { subject, body: substituteVars(source, vars, true), defaultTo, defaultCc, defaultBcc }
  }
  const plainSource = entry.is_html ? stripHtmlTags(entry.body) : entry.body
  return { subject, body: substituteVars(plainSource, vars, false), defaultTo, defaultCc, defaultBcc }
}

export function filterCannedResponses(entries: TemplateEntry[], query: string, category: string): TemplateEntry[] {
  const q = query.trim().toLowerCase()
  const cat = category.trim().toLowerCase()
  return entries.filter((item) => {
    if (cat && (item.category || "").toLowerCase() !== cat) {
      return false
    }
    if (!q) return true
    const hay = [
      item.name,
      item.category || "",
      item.shortcut || "",
      item.subject,
      item.body,
      ...(item.default_to ?? []),
      ...(item.default_cc ?? []),
    ]
      .join(" ")
      .toLowerCase()
    return hay.includes(q)
  })
}

export interface ShortcutMatch {
  start: number
  end: number
  entry: TemplateEntry
}

export function matchShortcutTrigger(text: string, cursorPos: number, entries: TemplateEntry[]): ShortcutMatch | null {
  const end = Math.max(0, Math.min(cursorPos, text.length))
  const before = text.slice(0, end)
  const m = /(?:^|[\s\n])\/([a-z0-9_-]{1,32})$/i.exec(before)
  if (!m) return null
  const token = m[1].toLowerCase()
  const slashIdx = before.lastIndexOf(`/${m[1]}`)
  if (slashIdx < 0) return null
  const hit = entries.find((e) => (e.shortcut || "").toLowerCase() === token)
  if (!hit) return null
  return { start: slashIdx, end, entry: hit }
}
