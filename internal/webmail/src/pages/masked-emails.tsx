import { useCallback, useEffect, useState } from "react"
import { useNavigate } from "react-router-dom"
import {
  Check,
  Copy,
  EyeOff,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Volume2,
  VolumeX,
} from "lucide-react"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import api, { type MaskedEmailItem, type MaskedEmailState } from "@/utils/api"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { PageHeader } from "@/components/page-header"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

function stateBadgeVariant(state: MaskedEmailState): "default" | "secondary" | "destructive" | "outline" {
  switch (state) {
    case "enabled":
      return "default"
    case "disabled":
      return "secondary"
    case "deleted":
      return "destructive"
    default:
      return "outline"
  }
}

function stateLabelKey(state: MaskedEmailState): string {
  switch (state) {
    case "enabled":
      return "maskedEmails.statusEnabled"
    case "disabled":
      return "maskedEmails.statusDisabled"
    case "deleted":
      return "maskedEmails.statusDeleted"
    default:
      return "maskedEmails.statusPending"
  }
}

interface RowProps {
  item: MaskedEmailItem
  copiedId: string | null
  busyId: string | null
  onCopy: (item: MaskedEmailItem) => void
  onCompose: (item: MaskedEmailItem) => void
  onToggle: (item: MaskedEmailItem) => void
  onEdit: (item: MaskedEmailItem) => void
  onDelete: (item: MaskedEmailItem) => void
}

function MaskedEmailRowActions({ item, copiedId, busy, onCopy, onCompose, onToggle, onEdit, onDelete }: {
  item: MaskedEmailItem
  copiedId: string | null
  busy: boolean
  onCopy: (item: MaskedEmailItem) => void
  onCompose: (item: MaskedEmailItem) => void
  onToggle: (item: MaskedEmailItem) => void
  onEdit: (item: MaskedEmailItem) => void
  onDelete: (item: MaskedEmailItem) => void
}) {
  const { t } = useI18n()
  const isDeleted = item.state === "deleted"
  const isMuted = item.state === "disabled"
  return (
    <div className="flex flex-wrap items-center justify-end gap-1">
      <Button variant="ghost" size="sm" onClick={() => onCopy(item)} title={t("maskedEmails.copy")}>
        {copiedId === item.id ? <Check className="h-4 w-4 text-emerald-600" /> : <Copy className="h-4 w-4" />}
      </Button>
      {!isDeleted && !isMuted && (
        <Button variant="ghost" size="sm" onClick={() => onCompose(item)} title={t("maskedEmails.compose")}>
          <Send className="h-4 w-4" />
        </Button>
      )}
      {!isDeleted && (
        <>
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => onToggle(item)} title={isMuted ? t("maskedEmails.unmute") : t("maskedEmails.mute")}>
            {isMuted ? <Volume2 className="h-4 w-4" /> : <VolumeX className="h-4 w-4" />}
          </Button>
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => onEdit(item)} title={t("maskedEmails.edit")}>
            <Pencil className="h-4 w-4" />
          </Button>
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => onDelete(item)} title={t("maskedEmails.delete")}>
            <Trash2 className="h-4 w-4 text-destructive" />
          </Button>
        </>
      )}
    </div>
  )
}

function MaskedEmailRow({ item, copiedId, busyId, onCopy, onCompose, onToggle, onEdit, onDelete }: RowProps) {
  const { t } = useI18n()
  const metaLine = [item.for_domain, item.description].filter(Boolean).join(" · ")
  return (
    <tr className="border-b border-border/60 align-top">
      <td className="px-4 py-3">
        <div className="font-mono text-sm font-medium text-foreground break-all">{item.email}</div>
        {metaLine && <div className="mt-0.5 text-xs text-muted-foreground">{metaLine}</div>}
      </td>
      <td className="px-4 py-3">
        <Badge variant={stateBadgeVariant(item.state)}>{t(stateLabelKey(item.state))}</Badge>
      </td>
      <td className="px-4 py-3 text-sm text-muted-foreground">
        <div>{item.message_count}</div>
        <div className="text-xs">
          {item.last_message_at > 0
            ? formatAbsolute(new Date(item.last_message_at * 1000).toISOString())
            : t("maskedEmails.neverReceived")}
        </div>
      </td>
      <td className="px-4 py-3">
        <MaskedEmailRowActions
          item={item}
          copiedId={copiedId}
          busy={busyId === item.id}
          onCopy={onCopy}
          onCompose={onCompose}
          onToggle={onToggle}
          onEdit={onEdit}
          onDelete={onDelete}
        />
      </td>
    </tr>
  )
}

interface CreateDialogProps {
  open: boolean
  domains: string[]
  defaultFormat: "words" | "alnum"
  allowCustomPrefix: boolean
  onClose: () => void
  onCreated: (item: MaskedEmailItem) => void
}

function CreateMaskedDialog({ open, domains, defaultFormat, allowCustomPrefix, onClose, onCreated }: CreateDialogProps) {
  const { t } = useI18n()
  const [forDomain, setForDomain] = useState("")
  const [description, setDescription] = useState("")
  const [url, setUrl] = useState("")
  const [prefix, setPrefix] = useState("")
  const [domain, setDomain] = useState("")
  const [format, setFormat] = useState<"words" | "alnum">(defaultFormat)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (open) {
      setFormat(defaultFormat)
      setDomain(domains[0] ?? "")
    }
  }, [open, defaultFormat, domains])

  const submit = async () => {
    setSubmitting(true)
    try {
      const created = await api.createMaskedEmail({
        for_domain: forDomain.trim() || undefined,
        description: description.trim() || undefined,
        url: url.trim() || undefined,
        prefix: allowCustomPrefix && prefix.trim() ? prefix.trim() : undefined,
        domain: domain || undefined,
        format,
        state: "enabled",
      })
      toast.success(t("maskedEmails.createdToast", { email: created.email }))
      setForDomain("")
      setDescription("")
      setUrl("")
      setPrefix("")
      onCreated(created)
      onClose()
    } catch {
      toast.error(t("maskedEmails.actionFailed"))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("maskedEmails.createTitle")}</DialogTitle>
          <DialogDescription>{t("maskedEmails.createDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldForDomain")}</label>
            <Input value={forDomain} onChange={(e) => setForDomain(e.target.value)} placeholder={t("maskedEmails.fieldForDomainPlaceholder")} />
          </div>
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldDescription")}</label>
            <Input value={description} onChange={(e) => setDescription(e.target.value)} placeholder={t("maskedEmails.fieldDescriptionPlaceholder")} />
          </div>
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldURL")}</label>
            <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" />
          </div>
          {allowCustomPrefix && (
            <div>
              <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldPrefix")}</label>
              <Input value={prefix} onChange={(e) => setPrefix(e.target.value)} placeholder={t("maskedEmails.fieldPrefixPlaceholder")} />
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldFormat")}</label>
              <select
                className="mt-1 flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm"
                value={format}
                onChange={(e) => setFormat(e.target.value === "alnum" ? "alnum" : "words")}
              >
                <option value="words">{t("maskedEmails.formatWords")}</option>
                <option value="alnum">{t("maskedEmails.formatAlnum")}</option>
              </select>
            </div>
            {domains.length > 0 && (
              <div>
                <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldDomain")}</label>
                <select
                  className="mt-1 flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                >
                  {domains.map((d) => <option key={d} value={d}>{d}</option>)}
                </select>
              </div>
            )}
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t("maskedEmails.cancel")}</Button>
          <Button disabled={submitting} onClick={submit}>{t("maskedEmails.createButton")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

interface EditDialogProps {
  item: MaskedEmailItem | null
  onClose: () => void
  onSaved: () => void
}

function EditMaskedDialog({ item, onClose, onSaved }: EditDialogProps) {
  const { t } = useI18n()
  const [forDomain, setForDomain] = useState("")
  const [description, setDescription] = useState("")
  const [url, setUrl] = useState("")
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (item) {
      setForDomain(item.for_domain)
      setDescription(item.description)
      setUrl(item.url)
    }
  }, [item])

  const save = async () => {
    if (!item) return
    setSaving(true)
    try {
      await api.updateMaskedEmail(item.id, {
        for_domain: forDomain.trim(),
        description: description.trim(),
        url: url.trim(),
      })
      toast.success(t("maskedEmails.updatedToast"))
      onSaved()
      onClose()
    } catch {
      toast.error(t("maskedEmails.actionFailed"))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={item !== null} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("maskedEmails.editTitle")}</DialogTitle>
          <DialogDescription>{item?.email}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldForDomain")}</label>
            <Input value={forDomain} onChange={(e) => setForDomain(e.target.value)} />
          </div>
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldDescription")}</label>
            <Input value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div>
            <label className="text-xs font-medium text-muted-foreground">{t("maskedEmails.fieldURL")}</label>
            <Input value={url} onChange={(e) => setUrl(e.target.value)} />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t("maskedEmails.cancel")}</Button>
          <Button disabled={saving} onClick={save}>{t("maskedEmails.save")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function MaskedEmailsPage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const [loading, setLoading] = useState(true)
  const [enabled, setEnabled] = useState(true)
  const [maxPerUser, setMaxPerUser] = useState(200)
  const [used, setUsed] = useState(0)
  const [defaultFormat, setDefaultFormat] = useState<"words" | "alnum">("words")
  const [allowCustomPrefix, setAllowCustomPrefix] = useState(true)
  const [domains, setDomains] = useState<string[]>([])
  const [items, setItems] = useState<MaskedEmailItem[]>([])
  const [search, setSearch] = useState("")
  const [stateFilter, setStateFilter] = useState("all")
  const [showDeleted, setShowDeleted] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [editTarget, setEditTarget] = useState<MaskedEmailItem | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<MaskedEmailItem | null>(null)
  const [copiedId, setCopiedId] = useState<string | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  const loadList = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const res = await api.getMaskedEmails({
        q: search.trim() || undefined,
        state: stateFilter === "all" ? undefined : stateFilter,
        includeDeleted: showDeleted || stateFilter === "deleted",
      })
      setEnabled(res.enabled)
      setMaxPerUser(res.maxPerUser)
      setUsed(res.used)
      setDefaultFormat(res.defaultFormat === "alnum" ? "alnum" : "words")
      setAllowCustomPrefix(res.allowCustomPrefix)
      setDomains(res.domains ?? [])
      setItems(res.items ?? [])
    } catch {
      toast.error(t("maskedEmails.loadFailed"))
    } finally {
      setLoading(false)
    }
  }, [search, stateFilter, showDeleted, t])

  useEffect(() => {
    void loadList()
  }, [loadList])

  const handleCopy = (item: MaskedEmailItem) => {
    void navigator.clipboard?.writeText(item.email)
    setCopiedId(item.id)
    toast.success(t("maskedEmails.copied"))
    setTimeout(() => setCopiedId((prev) => (prev === item.id ? null : prev)), 1500)
  }

  const handleToggle = async (item: MaskedEmailItem) => {
    const nextState: MaskedEmailState = item.state === "disabled" ? "enabled" : "disabled"
    setBusyId(item.id)
    try {
      await api.updateMaskedEmail(item.id, { state: nextState })
      toast.success(nextState === "disabled" ? t("maskedEmails.mutedToast") : t("maskedEmails.enabledToast"))
      await loadList(true)
    } catch {
      toast.error(t("maskedEmails.actionFailed"))
    } finally {
      setBusyId(null)
    }
  }

  const confirmDelete = async () => {
    if (!deleteTarget) return
    setBusyId(deleteTarget.id)
    try {
      await api.deleteMaskedEmail(deleteTarget.id)
      toast.success(t("maskedEmails.deletedToast"))
      setDeleteTarget(null)
      await loadList(true)
    } catch {
      toast.error(t("maskedEmails.actionFailed"))
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="flex h-full flex-col gap-4 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <PageHeader title={t("maskedEmails.title")} icon={EyeOff} />
          <p className="mt-1 text-sm text-muted-foreground">{t("maskedEmails.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline">{t("maskedEmails.quota", { used: String(used), max: String(maxPerUser) })}</Badge>
          <Button variant="outline" size="sm" onClick={() => void loadList(true)}>
            <RefreshCw className="mr-1 h-4 w-4" />
            {t("common.refresh")}
          </Button>
          {enabled && (
            <Button size="sm" onClick={() => setCreateOpen(true)}>
              <Plus className="mr-1 h-4 w-4" />
              {t("maskedEmails.createButton")}
            </Button>
          )}
        </div>
      </div>

      {!enabled && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-200">
          {t("maskedEmails.disabled")}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <Input
          className="max-w-xs"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("maskedEmails.searchPlaceholder")}
        />
        <select
          className="h-9 rounded-md border border-input bg-background px-3 text-sm"
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value)}
        >
          <option value="all">{t("maskedEmails.filterAll")}</option>
          <option value="enabled">{t("maskedEmails.filterActive")}</option>
          <option value="pending">{t("maskedEmails.filterPending")}</option>
          <option value="disabled">{t("maskedEmails.filterDisabled")}</option>
          <option value="deleted">{t("maskedEmails.filterDeleted")}</option>
        </select>
        <label className="flex items-center gap-2 text-sm text-muted-foreground">
          <Checkbox checked={showDeleted} onCheckedChange={(v) => setShowDeleted(Boolean(v))} />
          {t("maskedEmails.showDeleted")}
        </label>
      </div>

      <div className="overflow-x-auto rounded-md border border-border">
        {loading ? (
          <div className="space-y-2 p-4">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center">
            <div className="text-sm font-medium">{t("maskedEmails.emptyTitle")}</div>
            <p className="mt-1 text-xs text-muted-foreground">{t("maskedEmails.emptyDesc")}</p>
          </div>
        ) : (
          <table className="w-full text-left">
            <thead className="border-b border-border bg-muted/40 text-xs uppercase text-muted-foreground">
              <tr>
                <th className="px-4 py-2">{t("maskedEmails.colAddress")}</th>
                <th className="px-4 py-2">{t("maskedEmails.colStatus")}</th>
                <th className="px-4 py-2">{t("maskedEmails.colMessages")}</th>
                <th className="px-4 py-2 text-right">{t("maskedEmails.colActions")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <MaskedEmailRow
                  key={item.id}
                  item={item}
                  copiedId={copiedId}
                  busyId={busyId}
                  onCopy={handleCopy}
                  onCompose={(m) => navigate(`/compose?from=${encodeURIComponent(m.email)}`)}
                  onToggle={(m) => void handleToggle(m)}
                  onEdit={setEditTarget}
                  onDelete={setDeleteTarget}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>

      <CreateMaskedDialog
        open={createOpen}
        domains={domains}
        defaultFormat={defaultFormat}
        allowCustomPrefix={allowCustomPrefix}
        onClose={() => setCreateOpen(false)}
        onCreated={() => void loadList(true)}
      />
      <EditMaskedDialog item={editTarget} onClose={() => setEditTarget(null)} onSaved={() => void loadList(true)} />
      <Dialog open={deleteTarget !== null} onOpenChange={(next) => { if (!next) setDeleteTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("maskedEmails.deleteTitle", { email: deleteTarget?.email ?? "" })}</DialogTitle>
            <DialogDescription>{t("maskedEmails.deleteDesc")}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>{t("maskedEmails.cancel")}</Button>
            <Button variant="destructive" disabled={busyId !== null} onClick={() => void confirmDelete()}>{t("maskedEmails.delete")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
