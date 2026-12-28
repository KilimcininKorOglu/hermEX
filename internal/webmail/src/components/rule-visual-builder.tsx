import { useMemo, useState } from "react"
import { ArrowDown, ArrowUp, FileCode2, GripVertical, Plus, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import api from "@/utils/api"
import type { FilterAction, FilterCondition, FilterInput } from "@/utils/api"
import { draftToSievePreview, LEVEL_FIELDS, VALUELESS_FIELDS } from "@/utils/filterDraft"
import { RuleTestPanel } from "@/components/rule-test-panel"
import type { TestFolderChoice } from "@/components/rule-test-panel"

type TFunc = (key: string, params?: Record<string, string>) => string
type DropSection = "conditions" | "exceptions" | "actions"

const CONDITION_FIELDS = (t: TFunc): { value: FilterCondition["field"]; label: string }[] => [
  { value: "from", label: t("common.from") },
  { value: "to", label: t("common.to") },
  { value: "cc", label: t("filters.field.cc") },
  { value: "subject", label: t("common.subject") },
  { value: "body", label: t("filters.field.body") },
  { value: "header", label: t("filters.field.header") },
  { value: "size", label: t("filters.field.size") },
  { value: "flag", label: t("filters.field.flag") },
  { value: "address", label: t("filters.field.address") },
  { value: "importance", label: t("filters.field.importance") },
  { value: "sensitivity", label: t("filters.field.sensitivity") },
  { value: "oof", label: t("filters.field.oof") },
]

const CONDITION_OPERATORS = (t: TFunc): { value: FilterCondition["operator"]; label: string }[] => [
  { value: "contains", label: t("filters.operator.contains") },
  { value: "equals", label: t("filters.operator.equals") },
  { value: "startsWith", label: t("filters.operator.startsWith") },
  { value: "endsWith", label: t("filters.operator.endsWith") },
  { value: "matches", label: t("filters.operator.matches") },
]

const ACTION_TYPES = (t: TFunc): { value: FilterAction["type"]; label: string }[] => [
  { value: "moveToFolder", label: t("filters.action.moveToFolder") },
  { value: "copyToFolder", label: t("filters.action.copyToFolder") },
  { value: "markRead", label: t("filters.action.markRead") },
  { value: "markImportant", label: t("filters.action.markImportant") },
  { value: "flag", label: t("filters.action.flag") },
  { value: "forward", label: t("filters.action.forward") },
  { value: "forwardAsAttachment", label: t("filters.action.forwardAsAttachment") },
  { value: "redirect", label: t("filters.action.redirect") },
  { value: "reject", label: t("filters.action.reject") },
  { value: "addHeader", label: t("filters.action.addHeader") },
  { value: "deleteHeader", label: t("filters.action.deleteHeader") },
  { value: "categorize", label: t("filters.action.categorize") },
  { value: "delete", label: t("filters.action.delete") },
  { value: "stop", label: t("filters.action.stop") },
  { value: "vacation", label: t("filters.action.vacation") },
]

const LEVEL_OPTIONS = (t: TFunc, field: FilterCondition["field"]): { value: string; label: string }[] =>
  field === "importance"
    ? [
        { value: "high", label: t("filters.importance.high") },
        { value: "normal", label: t("filters.importance.normal") },
        { value: "low", label: t("filters.importance.low") },
      ]
    : [
        { value: "normal", label: t("filters.sensitivity.normal") },
        { value: "personal", label: t("filters.sensitivity.personal") },
        { value: "private", label: t("filters.sensitivity.private") },
        { value: "confidential", label: t("filters.sensitivity.confidential") },
      ]

type ActionTextKey = "target" | "forwardTo" | "message" | "headerName" | "headerValue" | "flagName"

const ACTION_INPUTS: Partial<Record<FilterAction["type"], { key: ActionTextKey; placeholder: string; className: string }[]>> = {
  forward: [{ key: "forwardTo", placeholder: "filters.destinationPlaceholder", className: "min-w-[140px] flex-1" }],
  forwardAsAttachment: [{ key: "forwardTo", placeholder: "filters.destinationPlaceholder", className: "min-w-[140px] flex-1" }],
  redirect: [{ key: "forwardTo", placeholder: "filters.destinationPlaceholder", className: "min-w-[140px] flex-1" }],
  reject: [{ key: "message", placeholder: "filters.rejectionPlaceholder", className: "min-w-[140px] flex-1" }],
  vacation: [{ key: "message", placeholder: "filters.autoReplyPlaceholder", className: "min-w-[140px] flex-1" }],
  categorize: [{ key: "target", placeholder: "filters.categoriesPlaceholder", className: "min-w-[140px] flex-1" }],
  addHeader: [
    { key: "headerName", placeholder: "filters.headerNamePlaceholder", className: "w-[150px]" },
    { key: "headerValue", placeholder: "filters.headerValuePlaceholder", className: "min-w-[120px] flex-1" },
  ],
  deleteHeader: [{ key: "headerName", placeholder: "filters.headerNamePlaceholder", className: "w-[150px]" }],
  flag: [{ key: "flagName", placeholder: "filters.flagNamePlaceholder", className: "w-[150px]" }],
}

const FOLDER_ACTIONS: ReadonlySet<FilterAction["type"]> = new Set(["moveToFolder", "copyToFolder"])

function moveItem<T>(items: T[], from: number, to: number): T[] {
  if (from === to || from < 0 || to < 0 || from >= items.length || to >= items.length) return items
  const next = [...items]
  const [picked] = next.splice(from, 1)
  next.splice(to, 0, picked)
  return next
}

function makeCondition(field: FilterCondition["field"]): FilterCondition {
  return {
    field,
    operator: "contains",
    value: LEVEL_FIELDS.has(field) ? "normal" : "",
  }
}

function makeAction(type: FilterAction["type"]): FilterAction {
  return { type, target: "" }
}

function DragRowControls({
  index,
  count,
  onMove,
  t,
}: {
  index: number
  count: number
  onMove: (from: number, to: number) => void
  t: TFunc
}) {
  return (
    <div className="flex items-center gap-0.5 shrink-0">
      <span
        className="cursor-grab text-muted-foreground p-1"
        title={t("filters.builder.dragHandle")}
        aria-hidden="true"
      >
        <GripVertical className="h-4 w-4" />
      </span>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        className="h-6 w-6"
        disabled={index === 0}
        aria-label={t("filters.builder.moveUp")}
        onClick={() => onMove(index, index - 1)}
      >
        <ArrowUp className="h-3.5 w-3.5" />
      </Button>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        className="h-6 w-6"
        disabled={index === count - 1}
        aria-label={t("filters.builder.moveDown")}
        onClick={() => onMove(index, index + 1)}
      >
        <ArrowDown className="h-3.5 w-3.5" />
      </Button>
    </div>
  )
}

function PaletteChips<T extends string>({
  label,
  items,
  dragPrefix,
  onPick,
  testId,
}: {
  label: string
  items: { value: T; label: string }[]
  dragPrefix: "cond" | "act"
  onPick: (value: T) => void
  testId: string
}) {
  return (
    <div className="space-y-1.5" data-testid={testId}>
      <p className="text-xs text-muted-foreground">{label}</p>
      <div className="flex flex-wrap gap-1.5">
        {items.map((item) => (
          <button
            key={item.value}
            type="button"
            draggable
            data-chip-value={item.value}
            onDragStart={(e) => {
              e.dataTransfer.setData("text/plain", `${dragPrefix}:${item.value}`)
              e.dataTransfer.effectAllowed = "copy"
            }}
            onClick={() => onPick(item.value)}
            className="inline-flex items-center gap-1 rounded-md border bg-background px-2 py-1 text-xs hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Plus className="h-3 w-3 text-muted-foreground" />
            {item.label}
          </button>
        ))}
      </div>
    </div>
  )
}

function ConditionRowEditor({
  cond,
  index,
  count,
  allowEmpty,
  section,
  onUpdate,
  onRemove,
  onReorder,
  t,
}: {
  cond: FilterCondition
  index: number
  count: number
  allowEmpty: boolean
  section: "conditions" | "exceptions"
  onUpdate: (patch: Partial<FilterCondition>) => void
  onRemove: () => void
  onReorder: (from: number, to: number) => void
  t: TFunc
}) {
  const isLevel = LEVEL_FIELDS.has(cond.field)
  const isValueless = VALUELESS_FIELDS.has(cond.field)
  const isText = !isLevel && !isValueless
  return (
    <div
      draggable
      data-testid={`${section}-row-${index}`}
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plain", `row:${section}:${index}`)
        e.dataTransfer.effectAllowed = "move"
      }}
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault()
        e.stopPropagation()
        const payload = e.dataTransfer.getData("text/plain")
        const prefix = `row:${section}:`
        if (payload.startsWith(prefix)) {
          const from = Number.parseInt(payload.slice(prefix.length), 10)
          if (Number.isFinite(from)) onReorder(from, index)
        }
      }}
      className="flex flex-wrap items-center gap-2 rounded-md border bg-background p-2"
    >
      <DragRowControls index={index} count={count} onMove={onReorder} t={t} />
      <Select value={cond.field} onValueChange={(v) => onUpdate({ field: v as FilterCondition["field"] })}>
        <SelectTrigger className="w-[120px]">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {CONDITION_FIELDS(t).map((f) => (
            <SelectItem key={f.value} value={f.value}>
              {f.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {isText && (
        <Select value={cond.operator} onValueChange={(v) => onUpdate({ operator: v as FilterCondition["operator"] })}>
          <SelectTrigger className="w-[130px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {CONDITION_OPERATORS(t).map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
      {cond.field === "header" && (
        <Input
          className="w-[140px]"
          placeholder={t("filters.headerNamePlaceholder")}
          value={cond.headerName ?? ""}
          onChange={(e) => onUpdate({ headerName: e.target.value })}
        />
      )}
      {isLevel && (
        <Select value={cond.value || "normal"} onValueChange={(v) => onUpdate({ value: v })}>
          <SelectTrigger className="min-w-[140px] flex-1">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {LEVEL_OPTIONS(t, cond.field).map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
      {isText && (
        <Input
          className="min-w-[140px] flex-1"
          placeholder={t("filters.valuePlaceholder")}
          value={cond.value}
          onChange={(e) => onUpdate({ value: e.target.value })}
        />
      )}
      {(allowEmpty || count > 1) && (
        <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={t("common.delete")} onClick={onRemove}>
          <X className="h-4 w-4" />
        </Button>
      )}
    </div>
  )
}

function ActionRowEditor({
  action,
  index,
  count,
  folders,
  onUpdate,
  onRemove,
  onReorder,
  t,
}: {
  action: FilterAction
  index: number
  count: number
  folders: TestFolderChoice[]
  onUpdate: (patch: Partial<FilterAction>) => void
  onRemove: () => void
  onReorder: (from: number, to: number) => void
  t: TFunc
}) {
  const choices = action.target && !folders.some((f) => f.id === action.target)
    ? [...folders, { id: action.target, label: action.target }]
    : folders
  return (
    <div
      draggable
      data-testid={`actions-row-${index}`}
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plain", `row:actions:${index}`)
        e.dataTransfer.effectAllowed = "move"
      }}
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        e.preventDefault()
        e.stopPropagation()
        const payload = e.dataTransfer.getData("text/plain")
        if (payload.startsWith("row:actions:")) {
          const from = Number.parseInt(payload.slice("row:actions:".length), 10)
          if (Number.isFinite(from)) onReorder(from, index)
        }
      }}
      className="flex flex-wrap items-center gap-2 rounded-md border bg-background p-2"
    >
      <DragRowControls index={index} count={count} onMove={onReorder} t={t} />
      <Select value={action.type} onValueChange={(v) => onUpdate({ type: v as FilterAction["type"] })}>
        <SelectTrigger className="w-[160px]">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {ACTION_TYPES(t).map((a) => (
            <SelectItem key={a.value} value={a.value}>
              {a.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {FOLDER_ACTIONS.has(action.type) && (
        <Select value={action.target || undefined} onValueChange={(id) => onUpdate({ target: id })}>
          <SelectTrigger className="min-w-[140px] flex-1">
            <SelectValue placeholder={t("filters.targetFolderPlaceholder")} />
          </SelectTrigger>
          <SelectContent>
            {choices.map((f) => (
              <SelectItem key={f.id} value={f.id}>
                {f.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}
      {(ACTION_INPUTS[action.type] ?? []).map((inp) => (
        <Input
          key={inp.key}
          className={inp.className}
          placeholder={t(inp.placeholder)}
          value={action[inp.key] ?? ""}
          onChange={(e) => onUpdate({ [inp.key]: e.target.value })}
        />
      ))}
      {action.type === "flag" && (
        <label className="flex items-center gap-2 text-sm text-muted-foreground">
          <Switch checked={action.clearFlag ?? false} onCheckedChange={(v) => onUpdate({ clearFlag: v })} />
          {t("filters.clear")}
        </label>
      )}
      {count > 1 && (
        <Button type="button" variant="ghost" size="icon" className="h-8 w-8" aria-label={t("common.delete")} onClick={onRemove}>
          <X className="h-4 w-4" />
        </Button>
      )}
    </div>
  )
}

export function RuleVisualBuilder({
  draft,
  setDraft,
  folders,
  onOpenInSieve,
  t,
}: {
  draft: FilterInput
  setDraft: React.Dispatch<React.SetStateAction<FilterInput>>
  folders: TestFolderChoice[]
  onOpenInSieve: (script: string, name: string) => void
  t: TFunc
}) {
  const [dropTarget, setDropTarget] = useState<DropSection | null>(null)
  const [showSieve, setShowSieve] = useState(false)
  const exceptions = draft.exceptions ?? []

  const folderLabelMap = useMemo(() => {
    const out: Record<string, string> = {}
    for (const f of folders) out[f.id] = f.label
    return out
  }, [folders])

  const sievePreview = useMemo(() => draftToSievePreview(draft, folderLabelMap), [draft, folderLabelMap])

  const patchRow = <T,>(rows: T[], index: number, patch: Partial<T>): T[] =>
    rows.map((row, i) => (i === index ? { ...row, ...patch } : row))
  const dropRow = <T,>(rows: T[], index: number): T[] => rows.filter((_, i) => i !== index)

  const handleZoneDrop = (section: DropSection, e: React.DragEvent) => {
    e.preventDefault()
    setDropTarget(null)
    const payload = e.dataTransfer.getData("text/plain")
    if (section === "actions" && payload.startsWith("act:")) {
      const type = payload.slice(4) as FilterAction["type"]
      setDraft((d) => ({ ...d, actions: [...d.actions, makeAction(type)] }))
      return
    }
    if ((section === "conditions" || section === "exceptions") && payload.startsWith("cond:")) {
      const field = payload.slice(5) as FilterCondition["field"]
      const next = makeCondition(field)
      setDraft((d) =>
        section === "conditions"
          ? { ...d, conditions: [...d.conditions, next] }
          : { ...d, exceptions: [...(d.exceptions ?? []), next] },
      )
    }
  }

  const zoneClass = (sec: DropSection) =>
    `space-y-2 rounded-lg border p-3 transition-colors ${dropTarget === sec ? "border-primary bg-primary/5" : "border-dashed"}`

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="filter-name">{t("common.name")}</Label>
        <Input
          id="filter-name"
          value={draft.name}
          onChange={(e) => setDraft({ ...draft, name: e.target.value })}
          placeholder={t("filters.namePlaceholder")}
        />
      </div>

      <div className="flex items-center justify-between">
        <div>
          <p className="font-medium text-sm">{t("filters.matchAllConditions")}</p>
          <p className="text-xs text-muted-foreground">{t("filters.matchAllHint")}</p>
        </div>
        <Switch checked={draft.matchAll} onCheckedChange={(v) => setDraft({ ...draft, matchAll: v })} />
      </div>

      <PaletteChips
        label={t("filters.builder.conditionPalette")}
        items={CONDITION_FIELDS(t)}
        dragPrefix="cond"
        testId="condition-palette"
        onPick={(field) => setDraft((d) => ({ ...d, conditions: [...d.conditions, makeCondition(field)] }))}
      />

      <div
        className={zoneClass("conditions")}
        data-testid="conditions-dropzone"
        onDragOver={(e) => {
          e.preventDefault()
          setDropTarget("conditions")
        }}
        onDragLeave={() => setDropTarget(null)}
        onDrop={(e) => handleZoneDrop("conditions", e)}
      >
        <Label>{t("filters.conditions")}</Label>
        {draft.conditions.map((cond, i) => (
          <ConditionRowEditor
            key={i}
            cond={cond}
            index={i}
            count={draft.conditions.length}
            allowEmpty={false}
            section="conditions"
            onUpdate={(patch) => setDraft((d) => ({ ...d, conditions: patchRow(d.conditions, i, patch) }))}
            onRemove={() => setDraft((d) => ({ ...d, conditions: dropRow(d.conditions, i) }))}
            onReorder={(from, to) => setDraft((d) => ({ ...d, conditions: moveItem(d.conditions, from, to) }))}
            t={t}
          />
        ))}
        <p className="text-[11px] text-muted-foreground">{t("filters.builder.dropCondition")}</p>
      </div>

      <div
        className={zoneClass("exceptions")}
        data-testid="exceptions-dropzone"
        onDragOver={(e) => {
          e.preventDefault()
          setDropTarget("exceptions")
        }}
        onDragLeave={() => setDropTarget(null)}
        onDrop={(e) => handleZoneDrop("exceptions", e)}
      >
        <Label>{t("filters.exceptions")}</Label>
        {exceptions.length === 0 ? (
          <p className="text-xs text-muted-foreground">{t("filters.builder.dropException")}</p>
        ) : (
          exceptions.map((cond, i) => (
            <ConditionRowEditor
              key={i}
              cond={cond}
              index={i}
              count={exceptions.length}
              allowEmpty={true}
              section="exceptions"
              onUpdate={(patch) => setDraft((d) => ({ ...d, exceptions: patchRow(d.exceptions ?? [], i, patch) }))}
              onRemove={() => setDraft((d) => ({ ...d, exceptions: dropRow(d.exceptions ?? [], i) }))}
              onReorder={(from, to) => setDraft((d) => ({ ...d, exceptions: moveItem(d.exceptions ?? [], from, to) }))}
              t={t}
            />
          ))
        )}
      </div>

      <PaletteChips
        label={t("filters.builder.actionPalette")}
        items={ACTION_TYPES(t)}
        dragPrefix="act"
        testId="action-palette"
        onPick={(type) => setDraft((d) => ({ ...d, actions: [...d.actions, makeAction(type)] }))}
      />

      <div
        className={zoneClass("actions")}
        data-testid="actions-dropzone"
        onDragOver={(e) => {
          e.preventDefault()
          setDropTarget("actions")
        }}
        onDragLeave={() => setDropTarget(null)}
        onDrop={(e) => handleZoneDrop("actions", e)}
      >
        <Label>{t("common.actions")}</Label>
        {draft.actions.map((action, i) => (
          <ActionRowEditor
            key={i}
            action={action}
            index={i}
            count={draft.actions.length}
            folders={folders}
            onUpdate={(patch) => setDraft((d) => ({ ...d, actions: patchRow(d.actions, i, patch) }))}
            onRemove={() => setDraft((d) => ({ ...d, actions: dropRow(d.actions, i) }))}
            onReorder={(from, to) => setDraft((d) => ({ ...d, actions: moveItem(d.actions, from, to) }))}
            t={t}
          />
        ))}
        <p className="text-[11px] text-muted-foreground">{t("filters.builder.dropAction")}</p>
      </div>

      <RuleTestPanel
        folders={folders}
        testIdPrefix="filter-test"
        onRunTest={(folder) => api.testFilter({ filter: draft, folder, limit: 100 })}
      />

      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            data-testid="builder-preview-sieve-btn"
            onClick={() => setShowSieve((v) => !v)}
          >
            <FileCode2 className="h-4 w-4 mr-1" />
            {t("filters.builder.sievePreview")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            data-testid="builder-open-sieve-btn"
            onClick={() => onOpenInSieve(sievePreview, draft.name.trim() || "visual-rule")}
          >
            {t("filters.builder.openInSieve")}
          </Button>
        </div>
        {showSieve && (
          <pre
            data-testid="builder-sieve-code"
            className="rounded-md border bg-muted/40 p-3 font-mono text-xs overflow-x-auto whitespace-pre-wrap"
          >
            {sievePreview}
          </pre>
        )}
      </div>
    </div>
  )
}
