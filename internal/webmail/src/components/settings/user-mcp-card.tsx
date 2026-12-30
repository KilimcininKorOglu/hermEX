import { useCallback, useEffect, useState } from "react"
import { Bot, Copy, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import { formatWhen } from "@/utils/date"
import api, {
  type UserMCPAuditEvent,
  type UserMCPSettings,
  type UserMCPTokenInfo,
} from "@/utils/api"

const DEFAULT_SCOPES = ["mcp:mail.read", "mcp:mail.draft", "mcp:calendar.read", "mcp:contacts.read", "mcp:tasks.read"]

function isScopeDisabled(scope: string, settings: UserMCPSettings | null): boolean {
  if (!settings || !settings.enabled) return true
  if (scope === "mcp:mail.send") return !settings.allow_send
  if (scope === "mcp:shared") return !settings.allow_shared
  if (scope === "mcp:public_folders") return !settings.allow_public_folders
  return false
}

function UserMCPTokenList({
  tokens,
  busyID,
  onRevoke,
}: {
  tokens: UserMCPTokenInfo[]
  busyID: number | null
  onRevoke: (id: number) => void
}) {
  const { t } = useI18n()
  if (tokens.length === 0) return <p className="text-sm text-muted-foreground">{t("settings.userMcp.empty")}</p>
  return (
    <ul className="divide-y rounded-lg border">
      {tokens.map((tok) => (
        <li key={tok.id} className="flex items-center justify-between gap-4 px-4 py-3 text-sm">
          <div className="min-w-0">
            <div className="font-medium">
              {tok.name} <span className="font-mono text-xs text-muted-foreground">({tok.prefix}...)</span>
            </div>
            <div className="text-xs text-muted-foreground break-all">
              {tok.scopes.join(", ")} &middot;{" "}
              {tok.last_used_at
                ? t("settings.userMcp.lastUsed", { when: formatWhen(new Date(tok.last_used_at * 1000).toISOString(), t) })
                : t("settings.userMcp.neverUsed")}
            </div>
          </div>
          <Button type="button" variant="ghost" size="icon" disabled={busyID === tok.id} onClick={() => onRevoke(tok.id)} aria-label={t("settings.userMcp.revoke")}>
            <Trash2 className="h-4 w-4 text-destructive" />
          </Button>
        </li>
      ))}
    </ul>
  )
}

function UserMCPCreateForm({
  settings,
  name,
  setName,
  ttlDays,
  setTTLDays,
  availableScopes,
  selected,
  busy,
  onToggleScope,
  onCreate,
}: {
  settings: UserMCPSettings | null
  name: string
  setName: (v: string) => void
  ttlDays: number
  setTTLDays: (v: number) => void
  availableScopes: string[]
  selected: string[]
  busy: boolean
  onToggleScope: (sc: string) => void
  onCreate: () => void
}) {
  const { t } = useI18n()
  const formDisabled = !settings?.enabled || busy
  return (
    <div className="space-y-3 rounded-md border p-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="user-mcp-name">{t("settings.userMcp.tokenName")}</Label>
          <Input id="user-mcp-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t("settings.userMcp.tokenNamePlaceholder")} disabled={formDisabled} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="user-mcp-ttl">{t("settings.userMcp.ttlDays")}</Label>
          <Input id="user-mcp-ttl" type="number" min={1} max={settings?.max_token_ttl_days ?? 90} value={ttlDays} onChange={(e) => setTTLDays(Number(e.target.value) || 1)} disabled={formDisabled} />
        </div>
      </div>
      <div className="space-y-2">
        <div className="text-sm font-medium">{t("settings.userMcp.scopesLabel")}</div>
        <div className="grid gap-2 sm:grid-cols-2">
          {availableScopes.map((sc) => {
            const disabled = isScopeDisabled(sc, settings)
            return (
              <label key={sc} className="flex items-start gap-2 text-xs">
                <input type="checkbox" checked={!disabled && selected.includes(sc)} disabled={disabled} onChange={() => onToggleScope(sc)} />
                <span>
                  <span className="font-mono font-medium">{sc}</span>
                  {sc === "mcp:mail.send" && !settings?.allow_send && (
                    <span className="block text-muted-foreground">{t("settings.userMcp.sendDisabled")}</span>
                  )}
                </span>
              </label>
            )
          })}
        </div>
      </div>
      <Button type="button" onClick={onCreate} disabled={formDisabled}>
        <Plus className="mr-1 h-4 w-4" />
        {t("settings.userMcp.create")}
      </Button>
    </div>
  )
}

// UserMCPCard lets users mint, inspect, and revoke personal MCP Bearer tokens
// scoped to their own mailbox, calendar, contacts, tasks, shared mailboxes, and
// Public Folders, alongside recent /mcp/user audit events.
export function UserMCPCard() {
  const { t } = useI18n()
  const [settings, setSettings] = useState<UserMCPSettings | null>(null)
  const [tokens, setTokens] = useState<UserMCPTokenInfo[]>([])
  const [events, setEvents] = useState<UserMCPAuditEvent[]>([])
  const [name, setName] = useState("")
  const [ttlDays, setTTLDays] = useState(30)
  const [selected, setSelected] = useState<string[]>(DEFAULT_SCOPES)
  const [mintedToken, setMintedToken] = useState("")
  const [busy, setBusy] = useState(false)
  const [busyID, setBusyID] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      const [cfg, tokRes, audRes] = await Promise.all([
        api.getUserMCPSettings(),
        api.listUserMCPTokens(),
        api.listUserMCPAudit(20),
      ])
      setSettings(cfg)
      setTokens(tokRes?.tokens ?? [])
      setEvents(audRes?.events ?? [])
      setTTLDays((cur) => Math.min(cur, cfg.max_token_ttl_days || 90))
    } catch {
      setSettings(null)
      setTokens([])
      setEvents([])
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const availableScopes = settings?.available_scopes ?? []

  const toggleScope = (sc: string) => {
    setSelected((prev) => (prev.includes(sc) ? prev.filter((item) => item !== sc) : [...prev, sc]))
  }

  const create = async () => {
    if (busy || !settings?.enabled) return
    const scopes = selected.filter((sc) => availableScopes.includes(sc) && !isScopeDisabled(sc, settings))
    if (scopes.length === 0) {
      toast.error(t("settings.userMcp.selectScope"))
      return
    }
    setBusy(true)
    try {
      const res = await api.createUserMCPToken({ name: name.trim(), scopes, ttl_days: ttlDays })
      setMintedToken(res.token)
      setName("")
      toast.success(t("settings.userMcp.created"))
      await load()
    } catch {
      toast.error(t("settings.userMcp.createFailed"))
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (id: number) => {
    if (busyID !== null) return
    setBusyID(id)
    try {
      await api.revokeUserMCPToken(id)
      toast.success(t("settings.userMcp.revoked"))
      await load()
    } catch {
      toast.error(t("settings.userMcp.revokeFailed"))
    } finally {
      setBusyID(null)
    }
  }

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      toast.success(t("settings.userMcp.copied"))
    } catch {
      toast.error(t("settings.userMcp.copyFailed"))
    }
  }

  return (
    <div className="rounded-lg border bg-card p-6 space-y-5">
      <div className="flex items-center gap-4">
        <div className="rounded-full bg-primary/10 p-2">
          <Bot className="h-5 w-5 text-primary" />
        </div>
        <div>
          <h3 className="font-semibold">{t("settings.userMcp.title")}</h3>
          <p className="text-sm text-muted-foreground">{t("settings.userMcp.description")}</p>
        </div>
      </div>

      {settings && (
        <div className="rounded-md border bg-muted/40 p-3 text-sm space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-medium">{t("settings.userMcp.endpoint")}:</span>{" "}
              <code className="break-all text-xs">{settings.endpoint}</code>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={() => void copyText(settings.endpoint)}>
              <Copy className="mr-1 h-3.5 w-3.5" />
              {t("settings.userMcp.copy")}
            </Button>
          </div>
          <div className="text-xs text-muted-foreground">
            {t("settings.userMcp.policySummary", {
              rate: String(settings.rate_limit_per_min),
              ttl: String(settings.max_token_ttl_days),
              bodyKb: String(Math.round(settings.max_body_bytes / 1024)),
            })}
          </div>
          {!settings.enabled && <p className="text-xs font-medium text-destructive">{t("settings.userMcp.disabledByAdmin")}</p>}
        </div>
      )}

      {mintedToken && (
        <div className="rounded-md border border-primary/40 bg-primary/5 p-3 text-sm space-y-2">
          <div className="font-medium">{t("settings.userMcp.secretOnce")}</div>
          <div className="flex flex-wrap items-center gap-2">
            <code className="break-all rounded bg-background px-2 py-1 text-xs">{mintedToken}</code>
            <Button type="button" variant="outline" size="sm" onClick={() => void copyText(mintedToken)}>
              <Copy className="mr-1 h-3.5 w-3.5" />
              {t("settings.userMcp.copy")}
            </Button>
            <Button type="button" variant="ghost" size="sm" onClick={() => setMintedToken("")}>{t("settings.userMcp.dismiss")}</Button>
          </div>
        </div>
      )}

      <UserMCPCreateForm
        settings={settings}
        name={name}
        setName={setName}
        ttlDays={ttlDays}
        setTTLDays={setTTLDays}
        availableScopes={availableScopes}
        selected={selected}
        busy={busy}
        onToggleScope={toggleScope}
        onCreate={() => void create()}
      />

      <div className="space-y-2">
        <h4 className="text-sm font-medium">{t("settings.userMcp.activeTokens")}</h4>
        <UserMCPTokenList tokens={tokens} busyID={busyID} onRevoke={(id) => void revoke(id)} />
      </div>

      <div className="space-y-2">
        <h4 className="text-sm font-medium">{t("settings.userMcp.recentAudit")}</h4>
        {events.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("settings.userMcp.auditEmpty")}</p>
        ) : (
          <ul className="divide-y rounded-lg border text-xs">
            {events.map((ev) => (
              <li key={ev.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <div>
                  <span className="font-mono font-medium">{ev.action}</span>{" "}
                  <span className="text-muted-foreground">({ev.outcome})</span>
                  {ev.target && <span className="ml-2 text-muted-foreground">{ev.target}</span>}
                </div>
                <span className="text-muted-foreground">
                  {formatWhen(new Date(ev.occurred_at * 1000).toISOString(), t)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
