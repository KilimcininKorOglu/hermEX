import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api, { type DeviceSetupInfo } from '@/utils/api'
import { DeviceSetupSection } from './device-setup-section'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const sampleInfo: DeviceSetupInfo = {
  email: 'alice@hermex.test',
  domain: 'hermex.test',
  hostname: 'mail.hermex.test',
  mobileconfig_enabled: true,
  allow_unsigned: false,
  signing_ready: true,
  two_factor_enabled: true,
  app_password_count: 1,
  oauth_available: true,
  oauth_required: false,
  protocols: [
    { id: 'imap', host: 'mail.hermex.test', port: 993, security: 'SSL/TLS', username: 'alice@hermex.test' },
    { id: 'smtp', host: 'mail.hermex.test', port: 465, security: 'SSL/TLS', username: 'alice@hermex.test' },
    { id: 'eas', host: 'mail.hermex.test', port: 443, security: 'HTTPS', username: 'alice@hermex.test', path: '/Microsoft-Server-ActiveSync' },
  ],
  urls: {
    autoconfig: 'https://mail.hermex.test/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice%40hermex.test',
    autodiscover: 'https://mail.hermex.test/autodiscover/autodiscover.xml',
  },
}

async function mount() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <DeviceSetupSection />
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

describe('DeviceSetupSection', () => {
  afterEach(() => vi.restoreAllMocks())

  it('shows error notice when device setup fails to load', async () => {
    vi.spyOn(api, 'getDeviceSetup').mockRejectedValue(new Error('500'))
    const { container, cleanup } = await mount()
    expect(container.querySelector('a[download]')).toBeNull()
    expect(container.textContent).toContain('Could not load')
    cleanup()
  })

  it('renders suite download link, 2FA hint, and switches to EAS/Thunderbird tabs', async () => {
    vi.spyOn(api, 'getDeviceSetup').mockResolvedValue(sampleInfo)
    const { container, cleanup } = await mount()
    const link = container.querySelector('a[download]') as HTMLAnchorElement
    expect(link).not.toBeNull()
    expect(link.getAttribute('href')).toContain('mode=suite')
    expect(container.textContent).toContain('Two-factor authentication')

    const buttons = Array.from(container.querySelectorAll('button'))
    const easBtn = buttons.find((b) => b.textContent?.includes('Exchange ActiveSync')) as HTMLButtonElement
    await act(async () => { easBtn.click() })
    expect((container.querySelector('a[download]') as HTMLAnchorElement).getAttribute('href')).toContain('mode=eas')

    const tbBtn = buttons.find((b) => b.textContent?.includes('Thunderbird')) as HTMLButtonElement
    await act(async () => { tbBtn.click() })
    expect(container.textContent).toContain('autoconfig/mail/config-v1.1.xml')
    cleanup()
  })
})
