import { useState, useEffect, useCallback, useRef } from "react"
import { Filter as FilterIcon, Plus, Pencil, Trash2, ArrowUp, ArrowDown, Download, Upload, Play, ArrowLeftRight } from "lucide-react"
import { Button } from "@/components/ui/button"
import { PageHeader } from "@/components/page-header"
import { Switch } from "@/components/ui/switch"
import { Skeleton } from "@/components/ui/skeleton"
import { Badge } from "@/components/ui/badge"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogFooter,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import api, { folderLabel } from "@/utils/api"
import type { Filter, FilterInput, UserFolder } from "@/utils/api"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { SieveScriptsPanel } from "@/components/sieve-scripts-panel"
import { RuleConverterDialog } from "@/components/rule-converter-dialog"
import { RuleVisualBuilder } from "@/components/rule-visual-builder"
import { useBusyGate } from "@/hooks/useBusyGate"
import { draftOf, emptyDraft, toggledInput, validateDraft } from "@/utils/filterDraft"

// RUN_FOLDERS are the folders a manual filter run may sweep, matching the slugs the
// API resolves.
const RUN_FOLDERS = ["inbox", "spam", "trash", "sent", "drafts"] as const

type TFunc = (key: string, params?: Record<string, string>) => string

// FolderChoice is one folder a move or copy action may target: its slug and the
// label the picker shows.
interface FolderChoice {
  id: string
  label: string
}

// BUILTIN_TARGETS are the built-in folders a move or copy action may target, by
// slug and the i18n key of their label.
const BUILTIN_TARGETS = [
  { id: "inbox", key: "nav.inbox" },
  { id: "archive", key: "nav.archive" },
  { id: "sent", key: "nav.sent" },
  { id: "drafts", key: "nav.drafts" },
  { id: "spam", key: "nav.spam" },
  { id: "trash", key: "nav.trash" },
] as const

// folderChoices lists the move and copy targets: the built-in folders, then the
// user's own, each labelled so two folders of one name read differently.
function folderChoices(user: UserFolder[], t: TFunc): FolderChoice[] {
  return [
    ...BUILTIN_TARGETS.map((b) => ({ id: b.id, label: t(b.key) })),
    ...user.map((f) => ({ id: f.id, label: folderLabel(f, user) })),
  ]
}

// filterSummary describes a filter as its match mode and its row counts.
function filterSummary(filter: Filter, t: TFunc): string {
  return t(filter.matchAll ? "filters.summaryAll" : "filters.summaryAny", {
    conditionCount: String(filter.conditions.length),
    conditionWord: t(
      filter.conditions.length !== 1
        ? "filters.conditionPlural"
        : "filters.conditionSingular"
    ),
    actionCount: String(filter.actions.length),
    actionWord: t(
      filter.actions.length !== 1
        ? "filters.actionPlural"
        : "filters.actionSingular"
    ),
  })
}

interface FilterCardActions {
  onMove: (index: number, dir: -1 | 1) => void
  onToggle: (filter: Filter) => void
  onRun: (filterId: string) => void
  onEdit: (filter: Filter) => void
  onDelete: (filter: Filter) => void
}

// FilterCard is one saved filter with its order, enable, run, edit and delete controls.
function FilterCard({
  filter,
  index,
  count,
  running,
  actions,
  t,
}: {
  filter: Filter
  index: number
  count: number
  running: boolean
  actions: FilterCardActions
  t: TFunc
}) {
  return (
    <div className="rounded-lg border bg-card p-4">
      <div className="flex items-start justify-between gap-4">
        <div className="flex flex-col">
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6"
            disabled={index === 0}
            onClick={() => actions.onMove(index, -1)}
            title={t("filters.moveUp")}
          >
            <ArrowUp className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-6 w-6"
            disabled={index === count - 1}
            onClick={() => actions.onMove(index, 1)}
            title={t("filters.moveDown")}
          >
            <ArrowDown className="h-4 w-4" />
          </Button>
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <span className="font-medium">{filter.name}</span>
            {!filter.enabled && (
              <Badge variant="secondary" className="text-[10px]">
                {t("filters.disabled")}
              </Badge>
            )}
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            {filterSummary(filter, t)}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Switch
            checked={filter.enabled}
            onCheckedChange={() => actions.onToggle(filter)}
          />
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8"
            disabled={running || !filter.enabled}
            title={t("filters.runThis")}
            onClick={() => actions.onRun(filter.id)}
          >
            <Play className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8"
            onClick={() => actions.onEdit(filter)}
          >
            <Pencil className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-destructive"
            onClick={() => actions.onDelete(filter)}
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  )
}

// FilterList shows skeletons while loading, the empty state, or the filter cards.
function FilterList({
  loading,
  filters,
  running,
  actions,
  t,
}: {
  loading: boolean
  filters: Filter[]
  running: boolean
  actions: FilterCardActions
  t: TFunc
}) {
  if (loading) {
    return (
      <div className="space-y-3">
        {[1, 2].map((i) => (
          <div key={i} className="rounded-lg border p-4">
            <Skeleton className="h-5 w-48" />
            <Skeleton className="mt-2 h-3 w-full" />
          </div>
        ))}
      </div>
    )
  }
  if (filters.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-center">
        <div className="rounded-full bg-muted p-4">
          <FilterIcon className="h-8 w-8 text-muted-foreground" />
        </div>
        <h3 className="mt-4 text-lg font-semibold">{t("filters.empty.title")}</h3>
        <p className="text-sm text-muted-foreground">
          {t("filters.empty.description")}
        </p>
      </div>
    )
  }
  return (
    <div className="space-y-3">
      {filters.map((filter, index) => (
        <FilterCard
          key={filter.id}
          filter={filter}
          index={index}
          count={filters.length}
          running={running}
          actions={actions}
          t={t}
        />
      ))}
    </div>
  )
}

function FilterHeaderActions({
  activeTab,
  importInputRef,
  transferring,
  running,
  filtersCount,
  runFolder,
  setRunFolder,
  onImportFile,
  onExport,
  onRunNow,
  onOpenConverter,
  onOpenCreate,
}: {
  activeTab: string
  importInputRef: React.RefObject<HTMLInputElement | null>
  transferring: boolean
  running: boolean
  filtersCount: number
  runFolder: string
  setRunFolder: (f: string) => void
  onImportFile: (file: File) => void
  onExport: () => void
  onRunNow: () => void
  onOpenConverter: () => void
  onOpenCreate: () => void
}) {
  const { t } = useI18n()
  if (activeTab !== "rules") return null
  return (
    <>
      <input
        ref={importInputRef}
        type="file"
        accept=".rwz"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0]
          e.target.value = ""
          if (file) onImportFile(file)
        }}
      />
      <Button variant="outline" onClick={() => importInputRef.current?.click()} disabled={transferring} title={t("filters.importHint")}>
        <Upload className="h-4 w-4 mr-1" />
        {t("filters.import")}
      </Button>
      <Button variant="outline" onClick={onExport} disabled={transferring || filtersCount === 0} title={t("filters.exportHint")}>
        <Download className="h-4 w-4 mr-1" />
        {t("filters.export")}
      </Button>
      <Select value={runFolder} onValueChange={setRunFolder}>
        <SelectTrigger className="w-36" title={t("filters.runFolderHint")}>
          <SelectValue placeholder={t("filters.runFolder")} />
        </SelectTrigger>
        <SelectContent>
          {RUN_FOLDERS.map((f) => (
            <SelectItem key={f} value={f}>{t(`nav.${f}`)}</SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Button variant="outline" onClick={onRunNow} disabled={running || filtersCount === 0} title={t("filters.runNowHint")}>
        <Play className="h-4 w-4 mr-1" />
        {t("filters.runNow")}
      </Button>
      <Button variant="outline" data-testid="filters-open-converter" onClick={onOpenConverter}>
        <ArrowLeftRight className="h-4 w-4 mr-1" />
        {t("filters.converter.openButton")}
      </Button>
      <Button onClick={onOpenCreate}>
        <Plus className="h-4 w-4 mr-1" />
        {t("filters.newFilter")}
      </Button>
    </>
  )
}

export function FiltersPage() {
  const { t } = useI18n()
  const [filters, setFilters] = useState<Filter[]>([])
  const [loading, setLoading] = useState(true)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [converterOpen, setConverterOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [draft, setDraft] = useState<FilterInput>(emptyDraft())
  // One mutation at a time: a button's disabled attribute is not the guard,
  // because a second click can arrive before React re-renders with the new state.
  const { busy: saving, begin: beginMutation, end: endMutation } = useBusyGate()
  const [deleteTarget, setDeleteTarget] = useState<Filter | null>(null)
  const [transferring, setTransferring] = useState(false)
  const [running, setRunning] = useState(false)
  // runFolder is the folder a manual run sweeps. Filters are stored on the inbox,
  // so a rule written after the fact is applied to wherever the old mail actually
  // is by choosing that folder here.
  const [runFolder, setRunFolder] = useState("inbox")
  const importInputRef = useRef<HTMLInputElement>(null)

  const loadFilters = useCallback(async () => {
    setLoading(true)
    try {
      const result = await api.getFilters()
      setFilters(result.filters ?? [])
    } catch {
      setFilters([])
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadFilters()
  }, [loadFilters])

  // The user's own folders, offered as move and copy targets.
  const [userFolders, setUserFolders] = useState<UserFolder[]>([])
  useEffect(() => {
    let cancelled = false
    api.getMailboxes()
      .then((res) => { if (!cancelled) setUserFolders(res.folders ?? []) })
      .catch(() => { if (!cancelled) setUserFolders([]) })
    return () => { cancelled = true }
  }, [])

  const handleExport = useCallback(async () => {
    setTransferring(true)
    try {
      const skipped = await api.exportRules()
      if (skipped) {
        toast.warning(t("filters.toast.exportWarning"))
      } else {
        toast.success(t("filters.toast.exported"))
      }
    } catch {
      toast.error(t("filters.toast.exportFailed"))
    } finally {
      setTransferring(false)
    }
  }, [t])

  // handleRunNow applies the saved filters to the chosen folder's existing mail and
  // reports how many messages a rule acted on (the old webmail's "run now"). A
  // filter id runs only that one, so fixing a single filter does not re-run the rest.
  const handleRunNow = useCallback(
    async (filterId?: string) => {
      setRunning(true)
      try {
        const res = await api.runFilters({ folder: runFolder, filter: filterId })
        toast.success(
          t("filters.toast.ran", { affected: String(res.affected), evaluated: String(res.evaluated) }),
        )
      } catch {
        toast.error(t("filters.toast.runFailed"))
      } finally {
        setRunning(false)
      }
    },
    [runFolder, t],
  )

  const handleImportFile = useCallback(
    async (file: File) => {
      setTransferring(true)
      try {
        const result = await api.importRules(file)
        if (result.skippedRules > 0 || result.skippedElements > 0) {
          toast.warning(
            t("filters.toast.importPartial", {
              imported: String(result.imported),
              skipped: String(result.skippedRules + result.skippedElements),
            }),
          )
        } else {
          toast.success(t("filters.toast.imported", { imported: String(result.imported) }))
        }
        await loadFilters()
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("filters.toast.importFailed"))
      } finally {
        setTransferring(false)
      }
    },
    [t, loadFilters],
  )

  // Move a filter up/down in priority order and persist the new order.
  const moveFilter = async (index: number, dir: -1 | 1) => {
    const target = index + dir
    if (target < 0 || target >= filters.length) return
    const reordered = [...filters]
    const [item] = reordered.splice(index, 1)
    reordered.splice(target, 0, item)
    setFilters(reordered)
    try {
      await api.reorderFilters(reordered.map((f) => f.id))
    } catch (err) {
      console.error("Failed to reorder filters:", err)
      toast.error(t("filters.toast.reorderFailed"))
      loadFilters()
    }
  }

  const openCreate = () => {
    setEditingId(null)
    setDraft(emptyDraft())
    setDialogOpen(true)
  }

  const [activeTab, setActiveTab] = useState("rules")
  const [pendingSieve, setPendingSieve] = useState<{ name: string; script: string } | null>(null)

  const openEdit = (filter: Filter) => {
    setEditingId(filter.id)
    setDraft(draftOf(filter))
    setDialogOpen(true)
  }

  const handleSave = async () => {
    const error = validateDraft(draft)
    if (error) {
      toast.error(t(error))
      return
    }
    if (!beginMutation()) return
    try {
      if (editingId) {
        await api.updateFilter(editingId, draft)
        toast.success(t("filters.toast.updated"))
      } else {
        // Send the whole draft: the create handler stores the body as given,
        // so an absent `enabled` would store the new filter disabled.
        await api.createFilter(draft)
        toast.success(t("filters.toast.created"))
      }
      setDialogOpen(false)
      await loadFilters()
    } catch {
      toast.error(t("filters.toast.saveFailed"))
    } finally {
      endMutation()
    }
  }

  const handleToggle = async (filter: Filter) => {
    try {
      await api.updateFilter(filter.id, toggledInput(filter))
      await loadFilters()
    } catch {
      toast.error(t("filters.toast.updateFailed"))
    }
  }

  const handleDelete = async () => {
    if (!deleteTarget) return
    try {
      await api.deleteFilter(deleteTarget.id)
      toast.success(t("filters.toast.deleted"))
      await loadFilters()
    } catch {
      toast.error(t("filters.toast.deleteFailed"))
    } finally {
      setDeleteTarget(null)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        icon={FilterIcon}
        title={t("nav.filters")}
        actions={
          <FilterHeaderActions
            activeTab={activeTab}
            importInputRef={importInputRef}
            transferring={transferring}
            running={running}
            filtersCount={filters.length}
            runFolder={runFolder}
            setRunFolder={setRunFolder}
            onImportFile={(file) => void handleImportFile(file)}
            onExport={() => void handleExport()}
            onRunNow={() => void handleRunNow()}
            onOpenConverter={() => setConverterOpen(true)}
            onOpenCreate={openCreate}
          />
        }
      />

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList>
          <TabsTrigger value="rules">{t("filters.tabs.rules")}</TabsTrigger>
          <TabsTrigger value="sieve">{t("filters.tabs.sieve")}</TabsTrigger>
        </TabsList>
      </Tabs>
      {activeTab === "rules" ? (
        <FilterList
          loading={loading}
          filters={filters}
          running={running}
          actions={{ onMove: moveFilter, onToggle: handleToggle, onRun: handleRunNow, onEdit: openEdit, onDelete: setDeleteTarget }}
          t={t}
        />
      ) : (
        <SieveScriptsPanel
          folders={folderChoices(userFolders, t)}
          initialName={pendingSieve?.name}
          initialScript={pendingSieve?.script}
          onConsumedInitial={() => setPendingSieve(null)}
        />
      )}

      <RuleConverterDialog
        open={converterOpen}
        onOpenChange={setConverterOpen}
        initialDirection="rulesToSieve"
        onApplied={(dir) => {
          if (dir === "sieveToRules") {
            void loadFilters()
          }
        }}
      />

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{editingId ? t("filters.editTitle") : t("filters.newFilter")}</DialogTitle>
            <DialogDescription>
              {t("filters.dialogDescription")}
            </DialogDescription>
          </DialogHeader>

          <RuleVisualBuilder
            draft={draft}
            setDraft={setDraft}
            folders={folderChoices(userFolders, t)}
            onOpenInSieve={(script, name) => {
              setPendingSieve({ name, script })
              setDialogOpen(false)
              setActiveTab("sieve")
            }}
            t={t}
          />

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={saving}>
              {t("common.cancel")}
            </Button>
            <Button onClick={handleSave} disabled={saving}>
              {editingId ? t("common.save") : t("common.create")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={deleteTarget !== null} onOpenChange={(open) => { if (!open) setDeleteTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("filters.deleteTitle")}</DialogTitle>
            <DialogDescription>
              {t("filters.deleteConfirm", { name: deleteTarget?.name || "" })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button variant="destructive" onClick={handleDelete}>
              {t("common.delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
