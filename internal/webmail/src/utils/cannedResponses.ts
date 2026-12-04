import type { TemplateEntry } from "./api"

export interface TemplateVariableContext {
  senderName?: string
  senderEmail?: string
  myName?: string
  myEmail?: string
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

function buildVarMap(ctx: TemplateVariableContext): Record<string, string> {
  const dt = ctx.now ?? new Date()
  const yyyy = dt.getFullYear()
  const mm = String(dt.getMonth() + 1).padStart(2, "0")
  const dd = String(dt.getDate()).padStart(2, "0")
  const hh = String(dt.getHours()).padStart(2, "0")
  const min = String(dt.getMinutes()).padStart(2, "0")
  return {
    sender_name: ctx.senderName?.trim() || ctx.senderEmail?.trim() || "",
    sender_email: ctx.senderEmail?.trim() || "",
    my_name: ctx.myName?.trim() || ctx.myEmail?.trim() || "",
    my_email: ctx.myEmail?.trim() || "",
    subject: ctx.subject?.trim() || "",
    date: `${yyyy}-${mm}-${dd}`,
    time: `${hh}:${min}`,
  }
}

function substituteVars(text: string, vars: Record<string, string>, escapeValues: boolean): string {
  return text.replace(/\{\{([a-zA-Z0-9_]+)\}\}/g, (match, key: string) => {
    const val = vars[key]
    if (val === undefined) return match
    return escapeValues ? escapeHtml(val) : val
  })
}

export function renderCannedResponse(
  entry: TemplateEntry,
  ctx: TemplateVariableContext,
  targetIsHtml: boolean
): { subject: string; body: string } {
  const vars = buildVarMap(ctx)
  const subject = substituteVars(entry.subject || "", vars, false)
  if (targetIsHtml) {
    const source = entry.is_html ? entry.body : escapeHtml(entry.body).replace(/\n/g, "<br>")
    return { subject, body: substituteVars(source, vars, true) }
  }
  const plainSource = entry.is_html ? stripHtmlTags(entry.body) : entry.body
  return { subject, body: substituteVars(plainSource, vars, false) }
}

export function filterCannedResponses(entries: TemplateEntry[], query: string, category: string): TemplateEntry[] {
  const q = query.trim().toLowerCase()
  const cat = category.trim().toLowerCase()
  return entries.filter((item) => {
    if (cat && (item.category || "").toLowerCase() !== cat) {
      return false
    }
    if (!q) return true
    const hay = [item.name, item.category || "", item.shortcut || "", item.subject, item.body]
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
