export interface SearchFilterState {
  from: string
  to: string
  subject: string
  body: string
  category: string
  attachment: string
  folder: string
  after: string
  before: string
  larger: string
  smaller: string
  hasAttachment: boolean
  unreadOnly: boolean
  starredOnly: boolean
  freeText: string
}

export interface HighlightSegment {
  text: string
  match: boolean
}

export function emptySearchFilterState(): SearchFilterState {
  return {
    from: '',
    to: '',
    subject: '',
    body: '',
    category: '',
    attachment: '',
    folder: '',
    after: '',
    before: '',
    larger: '',
    smaller: '',
    hasAttachment: false,
    unreadOnly: false,
    starredOnly: false,
    freeText: '',
  }
}

export function tokenizeKQLInput(query: string): string[] {
  const tokens: string[] = []
  let cur = ''
  let inQuote = false
  for (const ch of query) {
    if (ch === '"') {
      inQuote = !inQuote
      cur += ch
      continue
    }
    if ((ch === ' ' || ch === '\t') && !inQuote) {
      if (cur.length > 0) {
        tokens.push(cur)
        cur = ''
      }
      continue
    }
    cur += ch
  }
  if (cur.length > 0) {
    tokens.push(cur)
  }
  return tokens
}

function unquoteValue(raw: string): string {
  const trimmed = raw.trim()
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1)
  }
  return trimmed.replace(/"/g, '')
}

function quoteIfNeeded(val: string): string {
  const clean = val.trim().replace(/"/g, '')
  if (!clean) return ''
  return /\s/.test(clean) ? `"${clean}"` : clean
}

function isISODate(val: string): boolean {
  return /^\d{4}-\d{2}-\d{2}$/.test(val)
}

function applyParsedToken(state: SearchFilterState, tok: string): boolean {
  if (tok.startsWith('-')) return false
  const sep = tok.indexOf(':')
  if (sep <= 0) return false
  const key = tok.slice(0, sep).toLowerCase()
  const rawVal = tok.slice(sep + 1)
  const val = unquoteValue(rawVal)
  if (!val) return false

  switch (key) {
    case 'from':
    case 'sender':
      state.from = state.from ? `${state.from} ${val}` : val
      return true
    case 'to':
    case 'recipient':
      state.to = state.to ? `${state.to} ${val}` : val
      return true
    case 'subject':
      state.subject = state.subject ? `${state.subject} ${val}` : val
      return true
    case 'body':
    case 'content':
      state.body = state.body ? `${state.body} ${val}` : val
      return true
    case 'category':
    case 'categories':
    case 'label':
      state.category = val
      return true
    case 'attachment':
    case 'filename':
    case 'att':
      state.attachment = val
      return true
    case 'in':
    case 'folder':
      state.folder = val
      return true
    case 'after':
    case 'since':
      if (!isISODate(val)) return false
      state.after = val
      return true
    case 'before':
    case 'until':
      if (!isISODate(val)) return false
      state.before = val
      return true
    case 'larger':
      state.larger = val
      return true
    case 'smaller':
      state.smaller = val
      return true
    case 'has':
      if (val.toLowerCase() === 'attachment' || val.toLowerCase() === 'attachments') {
        state.hasAttachment = true
        return true
      }
      return false
    case 'is':
      if (val.toLowerCase() === 'unread') {
        state.unreadOnly = true
        return true
      }
      if (val.toLowerCase() === 'starred' || val.toLowerCase() === 'flagged') {
        state.starredOnly = true
        return true
      }
      return false
    default:
      return false
  }
}

export function parseQueryToFilters(query: string): SearchFilterState {
  const state = emptySearchFilterState()
  const extra: string[] = []
  for (const tok of tokenizeKQLInput(query)) {
    if (!applyParsedToken(state, tok)) {
      extra.push(tok)
    }
  }
  state.freeText = extra.join(' ')
  return state
}

export function buildQueryFromFilters(f: SearchFilterState): string {
  const parts: string[] = []
  const pushKV = (k: string, v: string) => {
    const q = quoteIfNeeded(v)
    if (q) parts.push(`${k}:${q}`)
  }
  pushKV('from', f.from)
  pushKV('to', f.to)
  pushKV('subject', f.subject)
  pushKV('body', f.body)
  pushKV('category', f.category)
  pushKV('attachment', f.attachment)
  pushKV('in', f.folder)
  if (f.after.trim()) parts.push(`after:${f.after.trim()}`)
  if (f.before.trim()) parts.push(`before:${f.before.trim()}`)
  if (f.larger.trim()) parts.push(`larger:${f.larger.trim()}`)
  if (f.smaller.trim()) parts.push(`smaller:${f.smaller.trim()}`)
  if (f.hasAttachment) parts.push('has:attachment')
  if (f.unreadOnly) parts.push('is:unread')
  if (f.starredOnly) parts.push('is:starred')
  if (f.freeText.trim()) parts.push(f.freeText.trim())
  return parts.join(' ').trim()
}

export function countActiveFilters(f: SearchFilterState): number {
  let n = 0
  for (const val of [
    f.from, f.to, f.subject, f.body, f.category, f.attachment,
    f.folder, f.after, f.before, f.larger, f.smaller,
  ]) {
    if (val.trim()) n++
  }
  if (f.hasAttachment) n++
  if (f.unreadOnly) n++
  if (f.starredOnly) n++
  return n
}

export function splitHighlightSegments(text: string, terms: string[]): HighlightSegment[] {
  if (!text) return []
  const cleanTerms = Array.from(
    new Set(
      terms
        .map((t) => t.trim())
        .filter((t) => t.length >= 2),
    ),
  ).sort((a, b) => b.length - a.length)
  if (cleanTerms.length === 0) {
    return [{ text, match: false }]
  }
  const escaped = cleanTerms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  const pattern = new RegExp(`(${escaped.join('|')})`, 'gi')
  const lowerSet = new Set(cleanTerms.map((t) => t.toLowerCase()))
  const segments: HighlightSegment[] = []
  for (const part of text.split(pattern)) {
    if (!part) continue
    segments.push({
      text: part,
      match: lowerSet.has(part.toLowerCase()),
    })
  }
  return segments
}

export function formatSearchBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  const kb = bytes / 1024
  if (kb < 1024) return `${Math.round(kb)} KB`
  const mb = kb / 1024
  return `${mb.toFixed(1)} MB`
}
