import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { I18nProvider } from '@/hooks/useI18n'
import API from '@/utils/api'
import { HighlightedText, SearchPage } from './search'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe('HighlightedText', () => {
  it('renders mark elements for matching terms and safely renders HTML as plain text', () => {
    const container = document.createElement('div')
    const root = createRoot(container)
    act(() => {
      root.render(
        <HighlightedText
          text="Invoice <b>Zurich</b> Audit"
          terms={['zurich', 'audit']}
        />,
      )
    })
    const marks = Array.from(container.querySelectorAll('mark')).map((m) => m.textContent)
    expect(marks).toEqual(['Zurich', 'Audit'])
    expect(container.querySelector('b')).toBeNull()
    expect(container.textContent).toBe('Invoice <b>Zurich</b> Audit')
    act(() => root.unmount())
  })
})

describe('SearchPage', () => {
  afterEach(() => vi.restoreAllMocks())

  it('toggles advanced filter panel and inserts KQL operators into the search input', async () => {
    vi.spyOn(API, 'getCategories').mockResolvedValue({
      categories: [{ name: 'FinanceVIP', color: '#10b981' }],
    })
    vi.spyOn(API, 'getMailboxes').mockResolvedValue({
      folders: [{ id: 'custom-q4', name: 'Q4', parent: '' }],
    })
    const searchSpy = vi.spyOn(API, 'search').mockResolvedValue({
      total: 1,
      query: 'has:attachment',
      emails: [
        {
          id: 'custom-q4:1',
          from: 'alice@hermex.test',
          fromName: 'Alice',
          to: ['bob@hermex.test'],
          subject: 'Audit Report',
          body: '',
          preview: 'Audit summary',
          snippet: 'Annual Zurich audit ready',
          highlightTerms: ['audit'],
          labels: ['FinanceVIP'],
          date: '2026-07-01T10:00:00Z',
          read: false,
          starred: true,
          folder: 'custom-q4',
          hasAttachments: true,
          size: 4096,
        },
      ],
    })

    const container = document.createElement('div')
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <MemoryRouter>
            <SearchPage />
          </MemoryRouter>
        </I18nProvider>,
      )
    })

    expect(container.querySelector('[data-testid="advanced-search-filters"]')).toBeNull()

    const filterBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.hasAttribute('aria-expanded'),
    )
    expect(filterBtn).toBeTruthy()
    await act(async () => {
      filterBtn?.click()
    })
    expect(container.querySelector('[data-testid="advanced-search-filters"]')).not.toBeNull()

    const hintBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'has:attachment',
    )
    expect(hintBtn).toBeTruthy()
    await act(async () => {
      hintBtn?.click()
    })
    const input = container.querySelector('input')
    expect(input?.value).toContain('has:attachment')

    const form = container.querySelector('form')
    await act(async () => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
    expect(searchSpy).toHaveBeenCalledWith('has:attachment')
    expect(container.textContent).toContain('FinanceVIP')
    expect(Array.from(container.querySelectorAll('mark')).map((m) => m.textContent)).toEqual([
      'Audit',
      'audit',
    ])

    act(() => root.unmount())
  })
})
