import { describe, it, expect, vi, afterEach } from 'vitest'
import { act, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api, { type FilterInput } from '@/utils/api'
import { emptyDraft } from '@/utils/filterDraft'
import { RuleVisualBuilder } from './rule-visual-builder'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function Harness({ onOpenInSieve }: { onOpenInSieve: (script: string, name: string) => void }) {
  const [draft, setDraft] = useState<FilterInput>({
    ...emptyDraft(),
    name: 'Invoice Rule',
    conditions: [{ field: 'subject', operator: 'startsWith', value: 'INV' }],
    actions: [{ type: 'moveToFolder', target: 'archive' }],
  })
  return (
    <RuleVisualBuilder
      draft={draft}
      setDraft={setDraft}
      folders={[
        { id: 'inbox', label: 'Inbox' },
        { id: 'archive', label: 'Archive' },
      ]}
      onOpenInSieve={onOpenInSieve}
      t={(k) => k}
    />
  )
}

describe('RuleVisualBuilder', () => {
  afterEach(() => vi.restoreAllMocks())

  it('adds conditions via palette click, previews Sieve, transfers to Sieve editor, and runs dry-run preview', async () => {
    const testSpy = vi.spyOn(api, 'testFilter').mockResolvedValue({
      folder: 'inbox',
      evaluated: 10,
      matched: 1,
      skipped: 0,
      matches: [
        {
          messageId: 42,
          subject: 'INV-2026-01',
          from: 'billing@vendor.test',
          date: '2026-12-28T10:00:00Z',
          actions: ['move'],
          targetFolder: 'Archive',
        },
      ],
    })
    const openSieve = vi.fn()
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <Harness onOpenInSieve={openSieve} />
        </I18nProvider>,
      )
    })

    const bodyChip = container.querySelector('[data-testid="condition-palette"] [data-chip-value="body"]') as HTMLButtonElement | null
    expect(bodyChip).not.toBeNull()
    await act(async () => { bodyChip?.click() })
    expect(container.querySelector('[data-testid="conditions-row-1"]')).not.toBeNull()

    const previewBtn = container.querySelector('[data-testid="builder-preview-sieve-btn"]') as HTMLButtonElement | null
    await act(async () => { previewBtn?.click() })
    expect(container.querySelector('[data-testid="builder-sieve-code"]')?.textContent).toContain('header :matches "Subject" "INV*"')

    const openBtn = container.querySelector('[data-testid="builder-open-sieve-btn"]') as HTMLButtonElement | null
    await act(async () => { openBtn?.click() })
    expect(openSieve).toHaveBeenCalledTimes(1)
    expect(openSieve.mock.calls[0][1]).toBe('Invoice Rule')

    const runBtn = container.querySelector('[data-testid="filter-test-run-btn"]') as HTMLButtonElement | null
    await act(async () => { runBtn?.click() })
    expect(testSpy).toHaveBeenCalledWith(expect.objectContaining({ folder: 'inbox', limit: 100 }))
    expect(container.querySelector('[data-testid="filter-test-matches"]')?.textContent).toContain('INV-2026-01')

    act(() => root.unmount())
    container.remove()
  })
})
