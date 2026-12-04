import { useMemo, useState, type ReactNode } from "react"
import { BookmarkPlus, FileText, Search } from "lucide-react"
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
import type { TemplateEntry } from "@/utils/api"

interface CannedResponsePickerProps {
  personal: TemplateEntry[]
  shared: TemplateEntry[]
  onInsert: (entry: TemplateEntry) => void
  onSaveCurrent?: (meta: { name: string; category: string; shortcut: string }) => Promise<void>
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
        {items.map((item) => (
          <button
            key={`${item.scope ?? "personal"}:${item.name}`}
            type="button"
            onClick={() => onSelect(item)}
            className="w-full rounded-md border px-3 py-2 text-left hover:bg-accent/60 transition-colors"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-medium text-sm truncate">{item.name}</span>
                {item.category && <Badge variant="secondary" className="text-[10px]">{item.category}</Badge>}
              </div>
              {item.shortcut && <code className="text-xs text-muted-foreground">/{item.shortcut}</code>}
            </div>
            {item.subject && <div className="text-xs text-muted-foreground truncate mt-0.5">{item.subject}</div>}
          </button>
        ))}
      </div>
    </div>
  )
}

export function CannedResponsePicker({
  personal,
  shared,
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
  const [saveName, setSaveName] = useState("")
  const [saveCategory, setSaveCategory] = useState("")
  const [saveShortcut, setSaveShortcut] = useState("")
  const [saving, setSaving] = useState(false)

  const categories = useMemo(() => collectCategories([...personal, ...shared]), [personal, shared])
  const filteredPersonal = useMemo(() => filterCannedResponses(personal, query, category), [personal, query, category])
  const filteredShared = useMemo(() => filterCannedResponses(shared, query, category), [shared, query, category])

  const handleSelect = (item: TemplateEntry) => {
    onInsert(item)
    setOpen(false)
  }

  const submitSave = async () => {
    if (!onSaveCurrent || !saveName.trim()) return
    setSaving(true)
    try {
      await onSaveCurrent({
        name: saveName.trim(),
        category: saveCategory.trim(),
        shortcut: saveShortcut.trim(),
      })
      setSaveName("")
      setSaveCategory("")
      setSaveShortcut("")
      setSaveOpen(false)
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <span onClick={() => setOpen(true)} className="inline-flex">
        {trigger ?? (
          <Button type="button" variant="ghost" size="sm" title={t("compose.cannedResponses")}>
            <FileText className="h-4 w-4 mr-1" />
            {t("compose.templateShort")}
          </Button>
        )}
      </span>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("compose.cannedResponses")}</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <div className="relative">
              <Search className="h-4 w-4 text-muted-foreground absolute left-2.5 top-2.5" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("compose.searchTemplates")}
                className="pl-8"
              />
            </div>

            {categories.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant={category === "" ? "secondary" : "outline"}
                  className="h-7 text-xs"
                  onClick={() => setCategory("")}
                >
                  {t("common.all")}
                </Button>
                {categories.map((cat) => (
                  <Button
                    key={cat}
                    type="button"
                    size="sm"
                    variant={category === cat ? "secondary" : "outline"}
                    className="h-7 text-xs"
                    onClick={() => setCategory(cat)}
                  >
                    {cat}
                  </Button>
                ))}
              </div>
            )}

            <div className="max-h-72 overflow-y-auto space-y-3 pr-1">
              <TemplateGroup title={t("compose.personalTemplates")} items={filteredPersonal} onSelect={handleSelect} />
              <TemplateGroup title={t("compose.sharedTemplates")} items={filteredShared} onSelect={handleSelect} />
              {filteredPersonal.length === 0 && filteredShared.length === 0 && (
                <p className="text-sm text-muted-foreground py-6 text-center">{t("compose.noTemplates")}</p>
              )}
            </div>
          </div>
          {onSaveCurrent && canSaveCurrent && (
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => { setOpen(false); setSaveOpen(true) }}
                className="gap-1.5"
              >
                <BookmarkPlus className="h-4 w-4" />
                {t("compose.saveAsTemplate")}
              </Button>
            </DialogFooter>
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={saveOpen} onOpenChange={setSaveOpen}>
        <DialogContent className="max-w-sm">
          <form onSubmit={(e) => { e.preventDefault(); void submitSave() }} className="space-y-3">
            <DialogHeader>
              <DialogTitle>{t("compose.saveAsTemplate")}</DialogTitle>
            </DialogHeader>
            <Input
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder={t("settings.template.namePlaceholder")}
              required
            />
            <Input
              value={saveCategory}
              onChange={(e) => setSaveCategory(e.target.value)}
              placeholder={t("settings.template.categoryPlaceholder")}
            />
            <Input
              value={saveShortcut}
              onChange={(e) => setSaveShortcut(e.target.value)}
              placeholder={t("settings.template.shortcutPlaceholder")}
            />
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setSaveOpen(false)}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={saving || !saveName.trim()}>{t("common.save")}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
