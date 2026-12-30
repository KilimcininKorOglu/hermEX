import { useCallback, useEffect, useState } from "react"
import { Copy, Download, Laptop, Mail, ShieldAlert, Smartphone } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type DeviceSetupInfo, type DeviceSetupProtocol } from "@/utils/api"
import { SettingSection } from "./setting-layout"

type WizardTab = "ios" | "macos" | "thunderbird" | "outlook"
type ProfileMode = "suite" | "eas"
type AuthChoice = "auto" | "password" | "oauth2"

const SUITE_COMPONENTS = ["imap", "caldav", "carddav"] as const

function copyValue(val: string, okMsg: string, failMsg: string) {
  if (!navigator.clipboard) {
    toast.error(failMsg)
    return
  }
  void navigator.clipboard.writeText(val).then(
    () => toast.success(okMsg),
    () => toast.error(failMsg),
  )
}

function ProtocolTable({
  items,
  onCopy,
}: {
  items: DeviceSetupProtocol[]
  onCopy: (v: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full text-xs">
        <thead className="bg-muted/50 text-left">
          <tr>
            <th className="px-3 py-2 font-medium">{t("settings.deviceSetup.colProtocol")}</th>
            <th className="px-3 py-2 font-medium">{t("settings.deviceSetup.colHost")}</th>
            <th className="px-3 py-2 font-medium">{t("settings.deviceSetup.colPort")}</th>
            <th className="px-3 py-2 font-medium">{t("settings.deviceSetup.colSecurity")}</th>
            <th className="px-3 py-2 font-medium">{t("settings.deviceSetup.colUsername")}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((p) => (
            <tr key={p.id} className="border-t">
              <td className="px-3 py-2 font-medium uppercase">{p.id.replace("_", " ")}</td>
              <td className="px-3 py-2 font-mono">
                <button
                  type="button"
                  onClick={() => onCopy(p.host)}
                  className="inline-flex items-center gap-1 hover:underline"
                >
                  {p.host}
                  <Copy className="h-3 w-3 opacity-60" />
                </button>
              </td>
              <td className="px-3 py-2 font-mono">{p.port}</td>
              <td className="px-3 py-2">{p.security}</td>
              <td className="px-3 py-2 font-mono truncate max-w-[180px]">{p.username}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function ProfileUnavailableNotice({ info }: { info: DeviceSetupInfo }) {
  const { t } = useI18n()
  if (!info.mobileconfig_enabled) {
    return (
      <p className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
        {t("settings.deviceSetup.disabledByAdmin")}
      </p>
    )
  }
  if (!info.signing_ready && !info.allow_unsigned) {
    return (
      <p className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
        {t("settings.deviceSetup.signingUnavailable")}
      </p>
    )
  }
  return null
}

function appleProfileCanDownload(info: DeviceSetupInfo, effectiveMode: ProfileMode, components: string[]): boolean {
  if (!info.mobileconfig_enabled) return false
  if (!info.signing_ready && !info.allow_unsigned) return false
  return effectiveMode === "eas" || components.length > 0
}

function ProfileDownloadRow({
  canDownload,
  downloadUrl,
  showUnsignedNote,
}: {
  canDownload: boolean
  downloadUrl: string
  showUnsignedNote: boolean
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-3">
      {canDownload ? (
        <Button asChild size="sm">
          <a href={downloadUrl} download>
            <Download className="h-4 w-4 mr-1.5" />
            {t("settings.deviceSetup.downloadProfile")}
          </a>
        </Button>
      ) : (
        <Button type="button" size="sm" disabled>
          <Download className="h-4 w-4 mr-1.5" />
          {t("settings.deviceSetup.downloadProfile")}
        </Button>
      )}
      {showUnsignedNote && <span className="text-xs text-muted-foreground">{t("settings.deviceSetup.unsignedNote")}</span>}
    </div>
  )
}

function TwoFactorProfileHint({ enabled, count }: { enabled: boolean; count: number }) {
  const { t } = useI18n()
  if (!enabled) return null
  return (
    <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
      <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" />
      <span>{t("settings.deviceSetup.twoFactorHint", { count: String(count) })}</span>
    </div>
  )
}

function AppleModeToggle({
  platform,
  mode,
  onChange,
}: {
  platform: "ios" | "macos"
  mode: ProfileMode
  onChange: (next: ProfileMode) => void
}) {
  const { t } = useI18n()
  if (platform !== "ios") return null
  return (
    <div className="flex flex-wrap gap-2">
      <Button type="button" size="sm" variant={mode === "suite" ? "default" : "outline"} onClick={() => onChange("suite")}>
        {t("settings.deviceSetup.modeSuite")}
      </Button>
      <Button type="button" size="sm" variant={mode === "eas" ? "default" : "outline"} onClick={() => onChange("eas")}>
        {t("settings.deviceSetup.modeEAS")}
      </Button>
    </div>
  )
}

function AppleAuthSelector({
  visible,
  platform,
  auth,
  onChange,
}: {
  visible: boolean
  platform: "ios" | "macos"
  auth: AuthChoice
  onChange: (next: AuthChoice) => void
}) {
  const { t } = useI18n()
  if (!visible) return null
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Label htmlFor={`mc-auth-${platform}`} className="text-xs">{t("settings.deviceSetup.authLabel")}</Label>
      <select id={`mc-auth-${platform}`} className="rounded-md border bg-background px-2 py-1 text-xs" value={auth} onChange={(e) => onChange(e.target.value as AuthChoice)}>
        <option value="auto">{t("settings.deviceSetup.authAuto")}</option>
        <option value="password">{t("settings.deviceSetup.authPassword")}</option>
        <option value="oauth2">{t("settings.deviceSetup.authOAuth2")}</option>
      </select>
    </div>
  )
}

function AppleProfilePanel({
  info,
  platform,
}: {
  info: DeviceSetupInfo
  platform: "ios" | "macos"
}) {
  const { t } = useI18n()
  const [mode, setMode] = useState<ProfileMode>("suite")
  const [components, setComponents] = useState<string[]>([...SUITE_COMPONENTS])
  const [auth, setAuth] = useState<AuthChoice>("auto")

  const effectiveMode: ProfileMode = platform === "macos" ? "suite" : mode
  const canDownload = appleProfileCanDownload(info, effectiveMode, components)

  const toggleComp = (id: string) => {
    setComponents((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]))
  }

  const downloadUrl = api.mobileConfigDownloadUrl({
    mode: effectiveMode,
    components: effectiveMode === "suite" ? components : ["eas"],
    auth: info.oauth_available ? auth : "password",
    platform,
  })

  return (
    <div className="space-y-4">
      <ProfileUnavailableNotice info={info} />
      <TwoFactorProfileHint enabled={info.two_factor_enabled} count={info.app_password_count} />
      <AppleModeToggle platform={platform} mode={mode} onChange={setMode} />
      {effectiveMode === "suite" && (
        <div className="flex flex-wrap items-center gap-4">
          {SUITE_COMPONENTS.map((comp) => (
            <Label key={comp} className="inline-flex items-center gap-2 text-xs font-normal cursor-pointer">
              <input type="checkbox" checked={components.includes(comp)} onChange={() => toggleComp(comp)} />
              {t(`settings.deviceSetup.comp.${comp}`)}
            </Label>
          ))}
        </div>
      )}
      <AppleAuthSelector visible={effectiveMode === "eas" && info.oauth_available} platform={platform} auth={auth} onChange={setAuth} />
      <ProfileDownloadRow canDownload={canDownload} downloadUrl={downloadUrl} showUnsignedNote={!info.signing_ready && info.allow_unsigned} />
      <ol className="list-decimal pl-5 space-y-1 text-xs text-muted-foreground">
        <li>{t(`settings.deviceSetup.steps.${platform}.1`)}</li>
        <li>{t(`settings.deviceSetup.steps.${platform}.2`)}</li>
        <li>{t(`settings.deviceSetup.steps.${platform}.3`)}</li>
      </ol>
    </div>
  )
}

function DiscoveryURLRow({
  label,
  url,
  onCopy,
}: {
  label: string
  url: string
  onCopy: (v: string) => void
}) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-lg border p-2.5 text-xs">
      <div className="min-w-0">
        <p className="font-medium">{label}</p>
        <p className="font-mono text-muted-foreground truncate">{url}</p>
      </div>
      <Button type="button" variant="outline" size="sm" onClick={() => onCopy(url)}>
        <Copy className="h-3.5 w-3.5" />
      </Button>
    </div>
  )
}

function DeviceTabContent({ info, tab, onCopy }: { info: DeviceSetupInfo; tab: WizardTab; onCopy: (v: string) => void }) {
  const { t } = useI18n()
  if (tab === "ios" || tab === "macos") return <AppleProfilePanel info={info} platform={tab} />
  if (tab === "thunderbird") {
    return (
      <div className="space-y-3">
        <DiscoveryURLRow label={t("settings.deviceSetup.autoconfigLabel")} url={info.urls.autoconfig ?? ""} onCopy={onCopy} />
        <ProtocolTable items={info.protocols.filter((p) => ["imap", "smtp", "smtp_starttls", "caldav", "carddav"].includes(p.id))} onCopy={onCopy} />
      </div>
    )
  }
  return (
    <div className="space-y-3">
      <DiscoveryURLRow label={t("settings.deviceSetup.autodiscoverLabel")} url={info.urls.autodiscover ?? ""} onCopy={onCopy} />
      <ProtocolTable items={info.protocols.filter((p) => ["eas", "imap", "smtp", "jmap", "sieve"].includes(p.id))} onCopy={onCopy} />
    </div>
  )
}

// DeviceSetupSection guides users through configuring iOS/iPadOS, macOS,
// Thunderbird, and Outlook clients and downloads signed .mobileconfig profiles.
export function DeviceSetupSection() {
  const { t } = useI18n()
  const [info, setInfo] = useState<DeviceSetupInfo | null>(null)
  const [tab, setTab] = useState<WizardTab>("ios")
  const [failed, setFailed] = useState(false)

  const load = useCallback(async () => {
    try {
      const data = await api.getDeviceSetup()
      setInfo(data)
      setFailed(false)
    } catch {
      setInfo(null)
      setFailed(true)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const handleCopy = (val: string) => {
    copyValue(val, t("settings.deviceSetup.copied"), t("settings.deviceSetup.copyFailed"))
  }

  return (
    <SettingSection icon={Smartphone} title={t("settings.deviceSetup.title")} description={t("settings.deviceSetup.description")}>
      {failed && <p className="text-sm text-destructive">{t("settings.deviceSetup.loadFailed")}</p>}
      {!failed && !info && <p className="text-sm text-muted-foreground">{t("settings.deviceSetup.loading")}</p>}
      {info && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2" role="tablist">
            <Button type="button" size="sm" variant={tab === "ios" ? "default" : "outline"} onClick={() => setTab("ios")}>
              <Smartphone className="h-3.5 w-3.5 mr-1.5" />
              iOS / iPadOS
            </Button>
            <Button type="button" size="sm" variant={tab === "macos" ? "default" : "outline"} onClick={() => setTab("macos")}>
              <Laptop className="h-3.5 w-3.5 mr-1.5" />
              macOS
            </Button>
            <Button type="button" size="sm" variant={tab === "thunderbird" ? "default" : "outline"} onClick={() => setTab("thunderbird")}>
              <Mail className="h-3.5 w-3.5 mr-1.5" />
              Thunderbird
            </Button>
            <Button type="button" size="sm" variant={tab === "outlook" ? "default" : "outline"} onClick={() => setTab("outlook")}>
              <Mail className="h-3.5 w-3.5 mr-1.5" />
              Outlook
            </Button>
          </div>
          <DeviceTabContent info={info} tab={tab} onCopy={handleCopy} />
        </div>
      )}
    </SettingSection>
  )
}
