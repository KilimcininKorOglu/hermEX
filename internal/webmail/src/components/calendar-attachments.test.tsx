import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api from '@/utils/api'
import { CalendarAttachments } from './calendar-attachments'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function mount(eventUid: string) {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <CalendarAttachments eventUid={eventUid} />
      </I18nProvider>,
    )
  })
  return {
    container,
    cleanup: () => {
      act(() => root.unmount())
      container.remove()
    },
  }
}

describe('CalendarAttachments', () => {
  afterEach(() => vi.restoreAllMocks())

  it('lists and deletes managed calendar attachments', async () => {
    vi.spyOn(api, 'listCalendarAttachments').mockResolvedValue([
      { managedId: 'm-1', filename: 'agenda.pdf', mimeType: 'application/pdf', size: 2048 },
    ])
    const delSpy = vi.spyOn(api, 'deleteCalendarAttachment').mockResolvedValue()

    const { container, cleanup } = await mount('42')
    expect(container.textContent).toContain('agenda.pdf')
    expect(container.textContent).toContain('2.0 KiB')

    const buttons = Array.from(container.querySelectorAll('button'))
    const removeBtn = buttons[buttons.length - 1]
    await act(async () => {
      removeBtn?.click()
    })
    expect(delSpy).toHaveBeenCalledWith('42', 'm-1')
    expect(container.textContent).not.toContain('agenda.pdf')
    cleanup()
  })
})
