import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import { ThemeProvider } from '@/components/theme-provider'
import api from '@/utils/api'
import { SmartEmailBody } from './smart-email-body'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

window.matchMedia = ((query: string) => ({ matches: false, media: query }) as MediaQueryList) as typeof window.matchMedia

async function mount(smartDarkMail: boolean, content: string) {
  document.cookie = 'test-dm-theme=dark; Path=/'
  vi.spyOn(api, 'getAppearanceSettings').mockResolvedValue({
    theme: 'dark',
    language: 'en',
    dateFormat: 'iso',
    timeFormat: '24',
    nameDisplay: 'firstlast',
    showUnreadCounter: false,
    unreadBorder: false,
    hideWidgetPanel: false,
    startupFolder: '',
    autoCc: '',
    shortcutMode: 'extended',
    iconSet: 'breeze',
    showItemData: false,
    filePreview: true,
    pdfZoom: 'page-width',
    smartDarkMail,
  })
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <ThemeProvider storageKey="test-dm-theme">
          <SmartEmailBody content={content} blockRemote={false} />
        </ThemeProvider>
      </I18nProvider>,
    )
  })
  return {
    container,
    cleanup: () => {
      act(() => root.unmount())
      container.remove()
      document.cookie = 'test-dm-theme=; Max-Age=0; Path=/'
    },
  }
}

describe('SmartEmailBody', () => {
  afterEach(() => vi.restoreAllMocks())

  it('applies smart dark mode in dark theme and lets reader toggle original light view', async () => {
    const html = '<div style="background-color:#ffffff;color:#111111;"><p>Hello dark reader</p></div>'
    const { container, cleanup } = await mount(true, html)
    expect(container.querySelector('.hermex-mail-dark')).not.toBeNull()
    const toggle = container.querySelector('button[aria-pressed]') as HTMLButtonElement
    expect(toggle.getAttribute('aria-pressed')).toBe('false')
    await act(async () => { toggle.click() })
    expect(toggle.getAttribute('aria-pressed')).toBe('true')
    expect(container.querySelector('.hermex-mail-original')).not.toBeNull()
    cleanup()
  })

  it('disables dark transformation when smartDarkMail is false', async () => {
    const html = '<div style="background-color:#ffffff;color:#111111;"><p>Original only</p></div>'
    const { container, cleanup } = await mount(false, html)
    expect(container.querySelector('.hermex-mail-dark')).toBeNull()
    expect(container.querySelector('button[aria-pressed]')).toBeNull()
    cleanup()
  })
})
