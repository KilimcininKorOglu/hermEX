import { useCallback, useEffect, useState } from "react"
import { History, Layers, Sparkles, Undo2 } from "lucide-react"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { useI18n } from "@/hooks/useI18n"
import api, {
  type ContactDedupSettings,
  type ContactDuplicateCluster,
  type ContactEnrichSuggestion,
  type ContactMergeHistoryItem,
} from "@/utils/api"
import {
  buildSelectedEnrichItems,
  confidenceLabelKey,
  defaultEnrichmentSelection,
  enrichmentKey,
  reasonLabelKey,
  secondaryIdsForCluster,
} from "@/utils/contactDedup"

interface ContactDedupWizardProps {
  open: boolean
  owner?: string
  readOnly?: boolean
  settings: ContactDedupSettings | null
  onOpenChange: (open: boolean) => void
  onChanged: () => void | Promise<void>
}

type WizardTab = "duplicates" | "enrich" | "history"

type TFunc = (key: string, params?: Record<string, string>) => string

function ClusterCard({
  cluster,
  readOnly,
  busy,
  t,
  onMerge,
}: {
  cluster: ContactDuplicateCluster
  readOnly: boolean
  busy: boolean
  t: TFunc
  onMerge: (cluster: ContactDuplicateCluster, primaryId: number, overrides: Record<string, string>) => void
}) {
  const [primaryId, setPrimaryId] = useState(cluster.suggested_primary_id)
  const [overrides, setOverrides] = useState<Record<string, string>>({})

  return (
    <div className="space-y-3 rounded-md border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="secondary">{`${Math.round(cluster.confidence * 100)}% ${t(confidenceLabelKey(cluster.confidence))}`}</Badge>
          {cluster.reasons.map((r) => (
            <Badge key={`${r.reason}-${r.value ?? ""}`} variant="outline">
              {t(reasonLabelKey(r.reason))}
            </Badge>
          ))}
        </div>
        <Button
          size="sm"
          disabled={readOnly || busy}
          onClick={() => onMerge(cluster, primaryId, overrides)}
        >
          {t("contacts.dedupMergeCluster")}
        </Button>
      </div>

      <div className="grid gap-2 md:grid-cols-2">
        {cluster.contacts.map((c) => (
          <label key={c.id} className="flex cursor-pointer items-start gap-2 rounded border p-2 text-xs">
            <input
              type="radio"
              name={`primary-${cluster.cluster_id}`}
              checked={primaryId === c.id}
              onChange={() => setPrimaryId(c.id)}
            />
            <span className="min-w-0 flex-1 space-y-0.5">
              <span className="block font-medium">{c.name || c.email || `#${c.id}`}</span>
              {c.email && <span className="block truncate text-muted-foreground">{c.email}</span>}
              {c.phone && <span className="block text-muted-foreground">{c.phone}</span>}
              {c.company && <span className="block text-muted-foreground">{c.company}</span>}
              <span className="block text-[10px] text-muted-foreground">{c.folder_name}</span>
            </span>
          </label>
        ))}
      </div>

      {cluster.conflicts && cluster.conflicts.length > 0 && (
        <div className="space-y-2 rounded bg-muted/40 p-2 text-xs">
          <p className="font-medium">{t("contacts.dedupConflictsTitle")}</p>
          {cluster.conflicts.map((cf) => (
            <div key={cf.field} className="flex flex-wrap items-center gap-2">
              <span className="w-28 font-medium">{cf.field}</span>
              <select
                className="h-7 rounded border bg-background px-2 text-xs"
                value={overrides[cf.field] ?? cf.default}
                onChange={(e) => setOverrides({ ...overrides, [cf.field]: e.target.value })}
              >
                {cf.values.map((val) => (
                  <option key={val} value={val}>
                    {val}
                  </option>
                ))}
              </select>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function EnrichTab({
  suggestions,
  selected,
  readOnly,
  busy,
  t,
  onToggle,
  onScan,
  onApply,
}: {
  suggestions: ContactEnrichSuggestion[]
  selected: Set<string>
  readOnly: boolean
  busy: boolean
  t: TFunc
  onToggle: (key: string) => void
  onScan: () => void
  onApply: () => void
}) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button variant="outline" size="sm" disabled={busy} onClick={onScan}>
          <Sparkles className="mr-1 h-4 w-4" />
          {t("contacts.dedupRescanEnrich")}
        </Button>
        <Button size="sm" disabled={readOnly || busy || selected.size === 0} onClick={onApply}>
          {t("contacts.dedupApplyEnrich")}
        </Button>
      </div>
      {suggestions.length === 0 ? (
        <p className="py-6 text-center text-sm text-muted-foreground">{t("contacts.dedupNoEnrich")}</p>
      ) : (
        <div className="space-y-2">
          {suggestions.map((s) => (
            <div key={s.contact_id} className="space-y-1 rounded-md border p-3 text-xs">
              <div className="font-medium">{s.name || s.email || `#${s.contact_id}`}</div>
              {s.changes.map((ch) => {
                const key = enrichmentKey(s.contact_id, ch.field)
                return (
                  <label key={key} className="flex items-center gap-2 py-0.5">
                    <input
                      type="checkbox"
                      checked={selected.has(key)}
                      disabled={readOnly}
                      onChange={() => onToggle(key)}
                    />
                    <span className="font-medium">{ch.field}:</span>
                    <span>{ch.field === "photo" ? t("contacts.dedupPhotoSuggestion") : ch.value}</span>
                    <Badge variant="outline" className="text-[10px]">{ch.source}</Badge>
                  </label>
                )
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function HistoryTab({
  history,
  readOnly,
  busy,
  t,
  onUndo,
}: {
  history: ContactMergeHistoryItem[]
  readOnly: boolean
  busy: boolean
  t: TFunc
  onUndo: (id: number) => void
}) {
  if (history.length === 0) {
    return <p className="py-6 text-center text-sm text-muted-foreground">{t("contacts.dedupNoHistory")}</p>
  }
  return (
    <div className="space-y-2">
      {history.map((item) => (
        <div key={item.id} className="flex items-center justify-between gap-2 rounded-md border p-3 text-xs">
          <div>
            <div className="font-medium">{item.primary_name || `#${item.primary_id}`}</div>
            <div className="text-muted-foreground">
              {t("contacts.dedupHistorySummary", { count: String(item.merged_count) })}
            </div>
          </div>
          {item.undone ? (
            <Badge variant="secondary">{t("contacts.dedupUndoneBadge")}</Badge>
          ) : (
            <Button variant="outline" size="sm" disabled={readOnly || busy} onClick={() => onUndo(item.id)}>
              <Undo2 className="mr-1 h-3 w-3" />
              {t("contacts.dedupUndoBtn")}
            </Button>
          )}
        </div>
      ))}
    </div>
  )
}

function DuplicatesTab({
  clusters,
  crossFolder,
  canCrossFolder,
  readOnly,
  busy,
  t,
  onCrossFolderChange,
  onRescan,
  onBatchMerge,
  onMergeCluster,
}: {
  clusters: ContactDuplicateCluster[]
  crossFolder: boolean
  canCrossFolder: boolean
  readOnly: boolean
  busy: boolean
  t: TFunc
  onCrossFolderChange: (checked: boolean) => void
  onRescan: () => void
  onBatchMerge: () => void
  onMergeCluster: (cluster: ContactDuplicateCluster, primaryId: number, overrides: Record<string, string>) => void
}) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Switch
            id="dedup-cross-folder"
            checked={crossFolder}
            disabled={!canCrossFolder || busy}
            onCheckedChange={onCrossFolderChange}
          />
          <Label htmlFor="dedup-cross-folder" className="text-xs">
            {t("contacts.dedupCrossFolder")}
          </Label>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={busy} onClick={onRescan}>
            {t("contacts.dedupRescan")}
          </Button>
          <Button size="sm" disabled={readOnly || busy || clusters.length === 0} onClick={onBatchMerge}>
            {t("contacts.dedupBatchMergeBtn")}
          </Button>
        </div>
      </div>
      {clusters.length === 0 ? (
        <p className="py-6 text-center text-sm text-muted-foreground">{t("contacts.dedupNoDuplicates")}</p>
      ) : (
        clusters.map((cl) => (
          <ClusterCard key={cl.cluster_id} cluster={cl} readOnly={readOnly} busy={busy} t={t} onMerge={onMergeCluster} />
        ))
      )}
    </div>
  )
}

export function ContactDedupWizard({
  open,
  owner,
  readOnly = false,
  settings,
  onOpenChange,
  onChanged,
}: ContactDedupWizardProps) {
  const { t } = useI18n()
  const [tab, setTab] = useState<WizardTab>("duplicates")
  const [crossFolder, setCrossFolder] = useState(false)
  const [busy, setBusy] = useState(false)
  const [clusters, setClusters] = useState<ContactDuplicateCluster[]>([])
  const [suggestions, setSuggestions] = useState<ContactEnrichSuggestion[]>([])
  const [selectedEnrich, setSelectedEnrich] = useState<Set<string>>(new Set())
  const [history, setHistory] = useState<ContactMergeHistoryItem[]>([])

  const runScan = useCallback(async () => {
    setBusy(true)
    try {
      const res = await api.scanContactDuplicates({ cross_folder: crossFolder }, owner)
      setClusters(res.clusters ?? [])
    } catch {
      toast.error(t("contacts.dedupScanFailed"))
    } finally {
      setBusy(false)
    }
  }, [crossFolder, owner, t])

  const loadHistory = useCallback(async () => {
    try {
      const res = await api.getContactMergeHistory(owner)
      setHistory(res.history ?? [])
    } catch {
      setHistory([])
    }
  }, [owner])

  const runEnrichScan = useCallback(async () => {
    setBusy(true)
    try {
      const res = await api.scanContactEnrichment(
        { allow_gal: settings?.allow_gal_enrichment ?? true, allow_mail: settings?.allow_mail_enrichment ?? true },
        owner,
      )
      const list = res.suggestions ?? []
      setSuggestions(list)
      setSelectedEnrich(defaultEnrichmentSelection(list))
    } catch {
      toast.error(t("contacts.dedupEnrichFailed"))
    } finally {
      setBusy(false)
    }
  }, [owner, settings, t])

  useEffect(() => {
    if (!open) return
    void runScan()
    void loadHistory()
  }, [open, runScan, loadHistory])

  const handleMergeCluster = async (
    cluster: ContactDuplicateCluster,
    primaryId: number,
    overrides: Record<string, string>,
  ) => {
    setBusy(true)
    try {
      const secIds = secondaryIdsForCluster(cluster.contacts.map((c) => c.id), primaryId)
      await api.mergeContactDuplicates({ primary_id: primaryId, secondary_ids: secIds, overrides }, owner)
      toast.success(t("contacts.dedupMerged"))
      await Promise.all([runScan(), loadHistory(), Promise.resolve(onChanged())])
    } catch {
      toast.error(t("contacts.dedupMergeFailed"))
    } finally {
      setBusy(false)
    }
  }

  const handleBatchMerge = async () => {
    setBusy(true)
    try {
      const res = await api.batchMergeContactDuplicates({ cross_folder: crossFolder, min_confidence: 0.9 }, owner)
      toast.success(t("contacts.dedupBatchMerged", { count: String(res.merged_count) }))
      await Promise.all([runScan(), loadHistory(), Promise.resolve(onChanged())])
    } catch {
      toast.error(t("contacts.dedupMergeFailed"))
    } finally {
      setBusy(false)
    }
  }

  const handleApplyEnrich = async () => {
    const items = buildSelectedEnrichItems(suggestions, selectedEnrich)
    if (items.length === 0) return
    setBusy(true)
    try {
      const res = await api.applyContactEnrichment(items, owner)
      toast.success(t("contacts.dedupEnrichApplied", { count: String(res.updated_fields) }))
      await Promise.all([runEnrichScan(), Promise.resolve(onChanged())])
    } catch {
      toast.error(t("contacts.dedupEnrichFailed"))
    } finally {
      setBusy(false)
    }
  }

  const handleUndo = async (id: number) => {
    setBusy(true)
    try {
      await api.undoContactMerge(id, owner)
      toast.success(t("contacts.dedupUndone"))
      await Promise.all([runScan(), loadHistory(), Promise.resolve(onChanged())])
    } catch {
      toast.error(t("contacts.dedupUndoFailed"))
    } finally {
      setBusy(false)
    }
  }

  const toggleEnrichKey = (key: string) => {
    const next = new Set(selectedEnrich)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    setSelectedEnrich(next)
  }

  const canCrossFolder = settings?.allow_cross_folder ?? true

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("contacts.dedupTitle")}</DialogTitle>
          <DialogDescription>{t("contacts.dedupDescription")}</DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap gap-2 border-b pb-2">
          <Button variant={tab === "duplicates" ? "default" : "outline"} size="sm" onClick={() => setTab("duplicates")}>
            <Layers className="mr-1 h-4 w-4" />
            {`${t("contacts.dedupTabDuplicates")} (${clusters.length})`}
          </Button>
          <Button
            variant={tab === "enrich" ? "default" : "outline"}
            size="sm"
            onClick={() => {
              setTab("enrich")
              if (suggestions.length === 0) void runEnrichScan()
            }}
          >
            <Sparkles className="mr-1 h-4 w-4" />
            {t("contacts.dedupTabEnrich")}
          </Button>
          <Button variant={tab === "history" ? "default" : "outline"} size="sm" onClick={() => setTab("history")}>
            <History className="mr-1 h-4 w-4" />
            {t("contacts.dedupTabHistory")}
          </Button>
        </div>

        {tab === "duplicates" && (
          <DuplicatesTab
            clusters={clusters}
            crossFolder={crossFolder}
            canCrossFolder={canCrossFolder}
            readOnly={readOnly}
            busy={busy}
            t={t}
            onCrossFolderChange={setCrossFolder}
            onRescan={() => void runScan()}
            onBatchMerge={() => void handleBatchMerge()}
            onMergeCluster={(c, pid, ov) => void handleMergeCluster(c, pid, ov)}
          />
        )}

        {tab === "enrich" && (
          <EnrichTab
            suggestions={suggestions}
            selected={selectedEnrich}
            readOnly={readOnly}
            busy={busy}
            t={t}
            onToggle={toggleEnrichKey}
            onScan={() => void runEnrichScan()}
            onApply={() => void handleApplyEnrich()}
          />
        )}

        {tab === "history" && (
          <HistoryTab history={history} readOnly={readOnly} busy={busy} t={t} onUndo={(id) => void handleUndo(id)} />
        )}
      </DialogContent>
    </Dialog>
  )
}
