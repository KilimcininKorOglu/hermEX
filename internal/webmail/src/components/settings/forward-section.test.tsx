import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api, { type ForwardSettings } from '@/utils/api'
import { ForwardSection } from './forward-section'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
if (!Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {}
}

async function mount() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <ForwardSection />
      </I18nProvider>,
    )
  })
  const cleanup = () => {
    act(() => root.unmount())
    container.remove()
  }
  return { container, cleanup }
}

describe('ForwardSection', () => {
  afterEach(() => vi.restoreAllMocks())

  it('loads and saves an expiring forward rule', async () => {
    const initial: ForwardSettings = {
      available: true,
      forwardType: 0,
      destination: 'bob@hermex.test',
      expiresAt: 1800000000,
      note: 'vacation',
      allowSelfForward: true,
      allowExternalForward: false,
      requireExpiryExternal: false,
      maxForwardDays: 30,
    }
    vi.spyOn(api, 'getForwardSettings').mockResolvedValue(initial)
    const saveSpy = vi.spyOn(api, 'setForwardSettings').mockResolvedValue({ ...initial, destination: 'carol@hermex.test' })
    const { container, cleanup } = await mount()
    const destInput = container.querySelector('#forward-dest') as HTMLInputElement
    expect(destInput.value).toBe('bob@hermex.test')
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(destInput, 'carol@hermex.test')
      destInput.dispatchEvent(new Event('input', { bubbles: true }))
    })
    const buttons = Array.from(container.querySelectorAll('button'))
    const saveBtn = buttons[buttons.length - 1]
    await act(async () => {
      saveBtn.click()
    })
    expect(saveSpy).toHaveBeenCalledWith(expect.objectContaining({ destination: 'carol@hermex.test' }))
    cleanup()
  })

  it('stays hidden when forwarding API is unavailable', async () => {
    vi.spyOn(api, 'getForwardSettings').mockResolvedValue({
      available: false,
      forwardType: 0,
      destination: '',
      expiresAt: 0,
      note: '',
      allowSelfForward: false,
      allowExternalForward: false,
      requireExpiryExternal: false,
      maxForwardDays: 0,
    })
    const { container, cleanup } = await mount()
    expect(container.querySelector('#forward-mode')).toBeNull()
    cleanup()
  })
})
