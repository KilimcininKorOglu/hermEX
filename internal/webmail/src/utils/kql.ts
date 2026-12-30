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

function tokenizeKQLInput(query: string): string[] {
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

function appendField(cur: string, val: string): string {
  return cur ? `${cur} ${val}` : val
}

function applyHasOrIsToken(state: SearchFilterState, key: string, val: string): boolean {
  const lower = val.toLowerCase()
  if (key === 'has') {
    if (lower === 'attachment' || lower === 'attachments') {
      state.hasAttachment = true
      return true
    }
    return false
  }
  if (lower === 'unread') {
    state.unreadOnly = true
    return true
  }
  if (lower === 'starred' || lower === 'flagged') {
    state.starredOnly = true
    return true
  }
  return false
}

const DATE_KEYS_AFTER = new Set(['after', 'since'])
const DATE_KEYS_BEFORE = new Set(['before', 'until'])

function applyDateOrFlagToken(state: SearchFilterState, key: string, val: string): boolean {
  if (DATE_KEYS_AFTER.has(key)) {
    if (!isISODate(val)) return false
    state.after = val
    return true
  }
  if (DATE_KEYS_BEFORE.has(key)) {
    if (!isISODate(val)) return false
    state.before = val
    return true
  }
  if (key === 'has' || key === 'is') {
    return applyHasOrIsToken(state, key, val)
  }
  return false
}

function applyTokenField(state: SearchFilterState, key: string, val: string): boolean {
  const appendHandlers: Record<string, () => void> = {
    from: () => { state.from = appendField(state.from, val) },
    sender: () => { state.from = appendField(state.from, val) },
    to: () => { state.to = appendField(state.to, val) },
    recipient: () => { state.to = appendField(state.to, val) },
    subject: () => { state.subject = appendField(state.subject, val) },
    body: () => { state.body = appendField(state.body, val) },
    content: () => { state.body = appendField(state.body, val) },
  }
  if (appendHandlers[key]) {
    appendHandlers[key]()
    return true
  }
  const setHandlers: Record<string, () => void> = {
    category: () => { state.category = val },
    categories: () => { state.category = val },
    label: () => { state.category = val },
    attachment: () => { state.attachment = val },
    filename: () => { state.attachment = val },
    att: () => { state.attachment = val },
    in: () => { state.folder = val },
    folder: () => { state.folder = val },
    larger: () => { state.larger = val },
    smaller: () => { state.smaller = val },
  }
  if (setHandlers[key]) {
    setHandlers[key]()
    return true
  }
  return applyDateOrFlagToken(state, key, val)
}

function applyParsedToken(state: SearchFilterState, tok: string): boolean {
  if (tok.startsWith('-')) return false
  const sep = tok.indexOf(':')
  if (sep <= 0) return false
  const key = tok.slice(0, sep).toLowerCase()
  const val = unquoteValue(tok.slice(sep + 1))
  if (!val) return false
  return applyTokenField(state, key, val)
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
  // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- all regex metacharacters in cleanTerms are escaped immediately above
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
