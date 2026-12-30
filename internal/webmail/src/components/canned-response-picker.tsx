import { useMemo, useState, type ReactNode } from "react"
import { BookmarkPlus, FileText, Paperclip, Search, Users } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Badge } from "@/components/ui/badge"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { useI18n } from "@/hooks/useI18n"
import { filterCannedResponses } from "@/utils/cannedResponses"
import type { TeamWorkspace, TemplateEntry } from "@/utils/api"

export interface SaveTemplateMeta {
  name: string
  category: string
  shortcut: string
  scope?: "personal" | "team"
  workspace_ids?: string[]
}

interface CannedResponsePickerProps {
  personal: TemplateEntry[]
  team?: TemplateEntry[]
  shared: TemplateEntry[]
  workspaces?: TeamWorkspace[]
  onInsert: (entry: TemplateEntry) => void
  onSaveCurrent?: (meta: SaveTemplateMeta) => Promise<void>
  canSaveCurrent?: boolean
  trigger?: ReactNode
}

function collectCategories(entries: TemplateEntry[]): string[] {
  const seen = new Set<string>()
  for (const e of entries) {
    const cat = (e.category || "").trim()
    if (cat) seen.add(cat)
  }
  return Array.from(seen).sort((a, b) => a.localeCompare(b))
}

function countDefaultRecipients(item: TemplateEntry): number {
  return (item.default_to?.length ?? 0) + (item.default_cc?.length ?? 0) + (item.default_bcc?.length ?? 0)
}

function TemplateGroup({
  title,
  items,
  onSelect,
}: {
  title: string
  items: TemplateEntry[]
  onSelect: (e: TemplateEntry) => void
}) {
  if (items.length === 0) return null
  return (
    <div className="space-y-1">
      <div className="text-xs font-semibold uppercase tracking-wide text-muted-foreground px-1">{title}</div>
      <div className="space-y-1">
        {items.map((item) => {
          const attCount = item.attachments?.length ?? 0
          const rcptCount = countDefaultRecipients(item)
          return (
            <button
              key={`${item.scope ?? "personal"}:${item.id ?? item.name}`}
              type="button"
              onClick={() => onSelect(item)}
              className="w-full rounded-md border px-3 py-2 text-left hover:bg-accent/60 transition-colors"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-medium text-sm truncate">{item.name}</span>
                  {item.category && <Badge variant="secondary" className="text-[10px]">{item.category}</Badge>}
                  {rcptCount > 0 && (
                    <span className="inline-flex items-center gap-0.5 text-[10px] text-muted-foreground">
                      <Users className="h-3 w-3" />
                      {rcptCount}
                    </span>
                  )}
                  {attCount > 0 && (
                    <span className="inline-flex items-center gap-0.5 text-[10px] text-muted-foreground">
                      <Paperclip className="h-3 w-3" />
                      {attCount}
                    </span>
                  )}
                </div>
                {item.shortcut && <code className="text-xs text-muted-foreground">/{item.shortcut}</code>}
              </div>
              {item.subject && <div className="text-xs text-muted-foreground truncate mt-0.5">{item.subject}</div>}
            </button>
          )
        })}
      </div>
    </div>
  )
}

function toggleWorkspaceID(list: string[], id: string): string[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id]
}

function SaveTemplateDialog({
  open,
  onOpenChange,
  workspaces,
  onSaveCurrent,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  workspaces: TeamWorkspace[]
  onSaveCurrent: NonNullable<CannedResponsePickerProps["onSaveCurrent"]>
}) {
  const { t } = useI18n()
  const [saveName, setSaveName] = useState("")
  const [saveCategory, setSaveCategory] = useState("")
  const [saveShortcut, setSaveShortcut] = useState("")
  const [saveScope, setSaveScope] = useState<"personal" | "team">("personal")
  const [saveWorkspaces, setSaveWorkspaces] = useState<string[]>([])
  const [saving, setSaving] = useState(false)

  const submitDisabled = saving || !saveName.trim() || (saveScope === "team" && saveWorkspaces.length === 0)

  const submitSave = async () => {
    if (!saveName.trim() || (saveScope === "team" && saveWorkspaces.length === 0)) return
    setSaving(true)
    try {
      await onSaveCurrent({
        name: saveName.trim(),
        category: saveCategory.trim(),
        shortcut: saveShortcut.trim(),
        scope: saveScope,
        workspace_ids: saveScope === "team" ? saveWorkspaces : undefined,
      })
      setSaveName("")
      setSaveCategory("")
      setSaveShortcut("")
      setSaveScope("personal")
      setSaveWorkspaces([])
      onOpenChange(false)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-sm">
        <form onSubmit={(e) => { e.preventDefault(); void submitSave() }} className="space-y-3">
          <DialogHeader>
            <DialogTitle>{t("compose.saveAsTemplate")}</DialogTitle>
          </DialogHeader>
          <Input value={saveName} onChange={(e) => setSaveName(e.target.value)} placeholder={t("settings.template.namePlaceholder")} required />
          <Input value={saveCategory} onChange={(e) => setSaveCategory(e.target.value)} placeholder={t("settings.template.categoryPlaceholder")} />
          <Input value={saveShortcut} onChange={(e) => setSaveShortcut(e.target.value)} placeholder={t("settings.template.shortcutPlaceholder")} />
          {workspaces.length > 0 && (
            <SaveTemplateScopePicker
              workspaces={workspaces}
              scope={saveScope}
              selected={saveWorkspaces}
              onScopeChange={setSaveScope}
              onToggleWorkspace={(id) => setSaveWorkspaces((prev) => toggleWorkspaceID(prev, id))}
            />
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>{t("common.cancel")}</Button>
            <Button type="submit" disabled={submitDisabled}>{t("common.save")}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function SaveTemplateScopePicker({
  workspaces,
  scope,
  selected,
  onScopeChange,
  onToggleWorkspace,
}: {
  workspaces: TeamWorkspace[]
  scope: "personal" | "team"
  selected: string[]
  onScopeChange: (scope: "personal" | "team") => void
  onToggleWorkspace: (id: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-2 rounded-md border p-2.5">
      <div className="flex items-center gap-3 text-xs">
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input type="radio" name="tpl-scope" checked={scope === "personal"} onChange={() => onScopeChange("personal")} />
          {t("settings.template.scopePersonal")}
        </label>
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input type="radio" name="tpl-scope" checked={scope === "team"} onChange={() => onScopeChange("team")} />
          {t("settings.template.scopeTeam")}
        </label>
      </div>
      {scope === "team" && (
        <div className="space-y-1 max-h-28 overflow-y-auto">
          {workspaces.map((ws) => (
            <label key={ws.id} className="flex items-center gap-2 text-xs cursor-pointer">
              <input type="checkbox" checked={selected.includes(ws.id)} onChange={() => onToggleWorkspace(ws.id)} />
              <span className="truncate">{ws.name}</span>
            </label>
          ))}
        </div>
      )}
    </div>
  )
}

function TemplateCategoryBar({
  categories,
  category,
  onSelect,
}: {
  categories: string[]
  category: string
  onSelect: (cat: string) => void
}) {
  const { t } = useI18n()
  if (categories.length === 0) return null
  return (
    <div className="flex flex-wrap gap-1.5">
      <Button type="button" size="sm" variant={category === "" ? "secondary" : "outline"} className="h-7 text-xs" onClick={() => onSelect("")}>
        {t("common.all")}
      </Button>
      {categories.map((cat) => (
        <Button key={cat} type="button" size="sm" variant={category === cat ? "secondary" : "outline"} className="h-7 text-xs" onClick={() => onSelect(cat)}>
          {cat}
        </Button>
      ))}
    </div>
  )
}

function PickerTriggerContent({ trigger }: { trigger?: React.ReactNode }) {
  const { t } = useI18n()
  if (trigger) return <>{trigger}</>
  return (
    <Button type="button" variant="ghost" size="sm" title={t("compose.cannedResponses")}>
      <FileText className="h-4 w-4 mr-1" />
      {t("compose.templateShort")}
    </Button>
  )
}

export function CannedResponsePicker({
  personal,
  team = [],
  shared,
  workspaces = [],
  onInsert,
  onSaveCurrent,
  canSaveCurrent = false,
  trigger,
}: CannedResponsePickerProps) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [saveOpen, setSaveOpen] = useState(false)
  const [query, setQuery] = useState("")
  const [category, setCategory] = useState("")

  const categories = useMemo(() => collectCategories([...personal, ...team, ...shared]), [personal, team, shared])
  const filteredPersonal = useMemo(() => filterCannedResponses(personal, query, category), [personal, query, category])
  const filteredTeam = useMemo(() => filterCannedResponses(team, query, category), [team, query, category])
  const filteredShared = useMemo(() => filterCannedResponses(shared, query, category), [shared, query, category])
  const empty = filteredPersonal.length === 0 && filteredTeam.length === 0 && filteredShared.length === 0

  const handleSelect = (item: TemplateEntry) => {
    onInsert(item)
    setOpen(false)
  }

  return (
    <>
      <span onClick={() => setOpen(true)} className="inline-flex">
        <PickerTriggerContent trigger={trigger} />
      </span>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("compose.cannedResponses")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="relative">
              <Search className="h-4 w-4 text-muted-foreground absolute left-2.5 top-2.5" />
              <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("compose.searchTemplates")} className="pl-8" />
            </div>
            <TemplateCategoryBar categories={categories} category={category} onSelect={setCategory} />
            <div className="max-h-72 overflow-y-auto space-y-3 pr-1">
              <TemplateGroup title={t("compose.personalTemplates")} items={filteredPersonal} onSelect={handleSelect} />
              <TemplateGroup title={t("compose.teamTemplates")} items={filteredTeam} onSelect={handleSelect} />
              <TemplateGroup title={t("compose.sharedTemplates")} items={filteredShared} onSelect={handleSelect} />
              {empty && <p className="text-sm text-muted-foreground py-6 text-center">{t("compose.noTemplates")}</p>}
            </div>
          </div>
          {onSaveCurrent && canSaveCurrent && (
            <DialogFooter>
              <Button type="button" variant="outline" size="sm" onClick={() => { setOpen(false); setSaveOpen(true) }} className="gap-1.5">
                <BookmarkPlus className="h-4 w-4" />
                {t("compose.saveAsTemplate")}
              </Button>
            </DialogFooter>
          )}
        </DialogContent>
      </Dialog>

      {onSaveCurrent && (
        <SaveTemplateDialog open={saveOpen} onOpenChange={setSaveOpen} workspaces={workspaces} onSaveCurrent={onSaveCurrent} />
      )}
    </>
  )
}
