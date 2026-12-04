import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api from '@/utils/api'
import { UndoSendControls } from './undo-send-controls'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function mount() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <UndoSendControls />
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

describe('UndoSendControls', () => {
  afterEach(() => vi.restoreAllMocks())

  it('hides controls if undo-send settings fail to load', async () => {
    vi.spyOn(api, 'getUndoSendSettings').mockRejectedValue(new Error('500'))
    const { container, cleanup } = await mount()
    expect(container.querySelector('select')).toBeNull()
    cleanup()
  })

  it('renders stored delay and saves selected window', async () => {
    vi.spyOn(api, 'getUndoSendSettings').mockResolvedValue({ delaySeconds: 10 })
    const setSpy = vi.spyOn(api, 'setUndoSendSettings').mockResolvedValue({ delaySeconds: 20 })
    const { container, cleanup } = await mount()
    const select = container.querySelector('select') as HTMLSelectElement
    expect(select).not.toBeNull()
    expect(select.value).toBe('10')

    await act(async () => {
      select.value = '20'
      select.dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(setSpy).toHaveBeenCalledWith({ delaySeconds: 20 })
    cleanup()
  })
})
