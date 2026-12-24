import { afterEach, describe, expect, it } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider, useI18n } from './useI18n'
import { deleteCookie, setCookie } from '../utils/cookies'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const originalLanguage = navigator.language

function setNavigatorLanguage(lang: string) {
  Object.defineProperty(navigator, 'language', { value: lang, configurable: true })
}

const mountedRoots: ReturnType<typeof createRoot>[] = []

async function renderLangProbe(): Promise<string> {
  let langAtRender = ''
  function Probe() {
    const { locale } = useI18n()
    if (!langAtRender) langAtRender = document.documentElement.lang
    return <span>{locale}</span>
  }
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  mountedRoots.push(root)
  await act(async () => {
    root.render(
      <I18nProvider>
        <Probe />
      </I18nProvider>,
    )
  })
  return langAtRender
}

describe('useI18n initial document lang sync', () => {
  afterEach(() => {
    act(() => {
      while (mountedRoots.length > 0) mountedRoots.pop()?.unmount()
    })
    document.body.innerHTML = ''
    document.documentElement.lang = 'en'
    deleteCookie('hermex-language')
    setNavigatorLanguage(originalLanguage)
  })

  it('sets document.documentElement.lang from cookie before child initial render', async () => {
    // Source: user report (Turkish UI showed English dates on initial render before PrefsSync).
    document.documentElement.lang = 'en'
    setNavigatorLanguage('en-US')
    setCookie('hermex-language', 'tr')
    expect(await renderLangProbe()).toBe('tr')
    expect(document.documentElement.lang).toBe('tr')
  })

  it('sets document.documentElement.lang from browser language when cookie is absent', async () => {
    document.documentElement.lang = 'en'
    setNavigatorLanguage('tr-TR')
    expect(await renderLangProbe()).toBe('tr')
    expect(document.documentElement.lang).toBe('tr')
  })

  it('lets an explicit en cookie override a Turkish browser language', async () => {
    document.documentElement.lang = 'tr'
    setNavigatorLanguage('tr-TR')
    setCookie('hermex-language', 'en')
    expect(await renderLangProbe()).toBe('en')
    expect(document.documentElement.lang).toBe('en')
  })

  it('ignores unsupported or hostile cookie values and falls back to resolved locale', async () => {
    document.documentElement.lang = 'tr'
    setNavigatorLanguage('en-US')
    setCookie('hermex-language', 'fr"><script>')
    expect(await renderLangProbe()).toBe('en')
    expect(document.documentElement.lang).toBe('en')
  })
})
