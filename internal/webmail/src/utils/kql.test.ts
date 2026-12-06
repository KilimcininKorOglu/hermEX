import { describe, it, expect } from 'vitest'
import {
  buildQueryFromFilters,
  countActiveFilters,
  emptySearchFilterState,
  parseQueryToFilters,
  splitHighlightSegments,
} from './kql'

describe('kql utility', () => {
  it('round-trips structured KQL filters and preserves quoted Turkish categories', () => {
    const raw =
      'from:alice@hermex.test category:"Önemli Fatura" attachment:report.pdf in:Projects/Q4 after:2026-07-01 before:2026-07-10 larger:10KB has:attachment is:unread is:starred -spam budget'
    const parsed = parseQueryToFilters(raw)

    expect(parsed.from).toBe('alice@hermex.test')
    expect(parsed.category).toBe('Önemli Fatura')
    expect(parsed.attachment).toBe('report.pdf')
    expect(parsed.folder).toBe('Projects/Q4')
    expect(parsed.after).toBe('2026-07-01')
    expect(parsed.before).toBe('2026-07-10')
    expect(parsed.larger).toBe('10KB')
    expect(parsed.hasAttachment).toBe(true)
    expect(parsed.unreadOnly).toBe(true)
    expect(parsed.starredOnly).toBe(true)
    expect(parsed.freeText).toBe('-spam budget')
    expect(countActiveFilters(parsed)).toBe(10)

    const rebuilt = buildQueryFromFilters(parsed)
    const reparsed = parseQueryToFilters(rebuilt)
    expect(reparsed).toEqual(parsed)
  })

  it('builds a clean query when only freeText or empty state is present', () => {
    const empty = emptySearchFilterState()
    expect(buildQueryFromFilters(empty)).toBe('')
    expect(buildQueryFromFilters({ ...empty, body: 'quarterly plan', freeText: 'audit' })).toBe(
      'body:"quarterly plan" audit',
    )
  })

  it('splits highlight segments case-insensitively and preserves raw text safely', () => {
    const segs = splitHighlightSegments('Annual Zurich Audit Report <script>', ['zurich', 'AUDIT', '<script>'])
    expect(segs.filter((s) => s.match).map((s) => s.text)).toEqual(['Zurich', 'Audit', '<script>'])
    expect(segs.map((s) => s.text).join('')).toBe('Annual Zurich Audit Report <script>')
  })
})
