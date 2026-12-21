import { useEffect, useState } from "react"
import { Plus, Trash2, Zap } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { useI18n } from "@/hooks/useI18n"
import api, { type QuickStep, type QuickStepAction, type QuickStepActionType } from "@/utils/api"
import { SettingSection } from "./setting-layout"

const ACTION_OPTIONS: { type: QuickStepActionType; labelKey: string }[] = [
  { type: "move", labelKey: "settings.quickSteps.actionMove" },
  { type: "copy", labelKey: "settings.quickSteps.actionCopy" },
  { type: "mark_read", labelKey: "settings.quickSteps.actionMarkRead" },
  { type: "mark_unread", labelKey: "settings.quickSteps.actionMarkUnread" },
  { type: "flag", labelKey: "settings.quickSteps.actionFlag" },
  { type: "clear_flag", labelKey: "settings.quickSteps.actionClearFlag" },
  { type: "categorize", labelKey: "settings.quickSteps.actionCategorize" },
  { type: "archive", labelKey: "settings.quickSteps.actionArchive" },
  { type: "delete", labelKey: "settings.quickSteps.actionDelete" },
  { type: "reply", labelKey: "settings.quickSteps.actionReply" },
  { type: "forward", labelKey: "settings.quickSteps.actionForward" },
]

const FOLDER_SLUGS = ["inbox", "archive", "spam", "trash", "drafts", "sent"]

function actionSummary(a: QuickStepAction, t: (k: string) => string): string {
  const opt = ACTION_OPTIONS.find((o) => o.type === a.type)
  const label = opt ? t(opt.labelKey) : a.type
  if ((a.type === "move" || a.type === "copy") && a.folder_slug) {
    return `${label}: ${a.folder_slug}`
  }
  if (a.type === "categorize" && a.categories && a.categories.length > 0) {
    return `${label}: ${a.categories.join(", ")}`
  }
  return label
}

function ActionRowEditor({
  action,
  onChange,
  onRemove,
  t,
}: {
  action: QuickStepAction
  onChange: (next: QuickStepAction) => void
  onRemove: () => void
  t: (k: string) => string
}) {
  const needsFolder = action.type === "move" || action.type === "copy"
  const needsCategories = action.type === "categorize"
  const needsDraft = action.type === "reply" || action.type === "forward"

  return (
    <div className="space-y-2 rounded-md border p-2">
      <div className="flex items-center gap-2">
        <select
          value={action.type}
          onChange={(e) => {
            const typ = e.target.value as QuickStepActionType
            onChange({
              type: typ,
              folder_slug: typ === "move" || typ === "copy" ? "archive" : undefined,
            })
          }}
          className="h-9 flex-1 rounded-md border border-input bg-background px-2 text-sm"
          aria-label={t("settings.quickSteps.actionTypeAria")}
        >
          {ACTION_OPTIONS.map((o) => (
            <option key={o.type} value={o.type}>{t(o.labelKey)}</option>
          ))}
        </select>
        {needsFolder && (
          <select
            value={action.folder_slug || "archive"}
            onChange={(e) => onChange({ ...action, folder_slug: e.target.value })}
            className="h-9 rounded-md border border-input bg-background px-2 text-sm"
            aria-label={t("settings.quickSteps.folderAria")}
          >
            {FOLDER_SLUGS.map((slug) => (
              <option key={slug} value={slug}>{slug}</option>
            ))}
          </select>
        )}
        <Button type="button" variant="ghost" size="icon" onClick={onRemove} aria-label={t("common.delete")}>
          <Trash2 className="h-4 w-4" />
        </Button>
      </div>
      {needsCategories && (
        <Input
          value={(action.categories ?? []).join(", ")}
          onChange={(e) =>
            onChange({
              ...action,
              categories: e.target.value.split(",").map((s) => s.trim()).filter(Boolean),
            })
          }
          placeholder={t("settings.quickSteps.categoriesPlaceholder")}
        />
      )}
      {needsDraft && (
        <div className="space-y-2">
          <Input
            value={(action.recipients ?? []).join(", ")}
            onChange={(e) =>
              onChange({
                ...action,
                recipients: e.target.value.split(",").map((s) => s.trim()).filter(Boolean),
              })
            }
            placeholder={t("settings.quickSteps.recipientsPlaceholder")}
          />
          <Input
            value={action.subject ?? ""}
            onChange={(e) => onChange({ ...action, subject: e.target.value })}
            placeholder={t("settings.quickSteps.subjectPlaceholder")}
          />
          <Textarea
            rows={2}
            value={action.body ?? ""}
            onChange={(e) => onChange({ ...action, body: e.target.value })}
            placeholder={t("settings.quickSteps.bodyPlaceholder")}
          />
        </div>
      )}
    </div>
  )
}

/**
 * QuickStepsSection manages Outlook-compatible Quick Steps stored as
 * IPM.Microsoft.CustomAction FAI items inside Quick Step Settings.
 */
export function QuickStepsSection() {
  const { t } = useI18n()
  const [steps, setSteps] = useState<QuickStep[]>([])
  const [name, setName] = useState("")
  const [tooltip, setTooltip] = useState("")
  const [actions, setActions] = useState<QuickStepAction[]>([{ type: "mark_read" }])
  const [editingId, setEditingId] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    api.listQuickSteps()
      .then((res) => { if (!cancelled) setSteps(res.quick_steps ?? []) })
      .catch(() => {})
    return () => { cancelled = true }
  }, [])

  const resetForm = () => {
    setEditingId(null)
    setName("")
    setTooltip("")
    setActions([{ type: "mark_read" }])
  }

  const submit = async () => {
    const trimmed = name.trim()
    if (!trimmed || actions.length === 0) return
    setBusy(true)
    try {
      const payload = {
        name: trimmed,
        tooltip: tooltip.trim() || undefined,
        ordinal: editingId !== null ? steps.find((s) => s.id === editingId)?.ordinal ?? steps.length : steps.length,
        actions,
      }
      if (editingId !== null) {
        const updated = await api.updateQuickStep(editingId, payload)
        setSteps((prev) => prev.map((s) => (s.id === editingId ? updated : s)))
      } else {
        const created = await api.createQuickStep(payload)
        setSteps((prev) => [...prev, created])
      }
      toast.success(t("settings.quickSteps.saved"))
      resetForm()
    } catch {
      toast.error(t("settings.quickSteps.saveFailed"))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: number) => {
    setBusy(true)
    try {
      await api.deleteQuickStep(id)
      setSteps((prev) => prev.filter((s) => s.id !== id))
      if (editingId === id) resetForm()
    } catch {
      toast.error(t("settings.quickSteps.deleteFailed"))
    } finally {
      setBusy(false)
    }
  }

  const startEdit = (step: QuickStep) => {
    setEditingId(step.id)
    setName(step.name)
    setTooltip(step.tooltip ?? "")
    setActions(step.actions.length > 0 ? step.actions : [{ type: "mark_read" }])
  }

  return (
    <SettingSection icon={Zap} title={t("settings.quickSteps.title")} description={t("settings.quickSteps.description")}>
      <div className="space-y-4">
        <div className="space-y-2">
          {steps.length === 0 && (
            <p className="text-sm text-muted-foreground">{t("settings.quickSteps.empty")}</p>
          )}
          {steps.map((step) => (
            <div key={step.id} className="flex items-center justify-between gap-2 rounded-md border px-3 py-2">
              <button type="button" onClick={() => startEdit(step)} className="flex-1 text-left">
                <div className="text-sm font-medium">{step.name}</div>
                <div className="text-xs text-muted-foreground">
                  {step.actions.map((a) => actionSummary(a, t)).join(" → ")}
                </div>
              </button>
              <Button type="button" variant="ghost" size="icon" disabled={busy} onClick={() => void remove(step.id)} aria-label={t("settings.quickSteps.removeAria", { name: step.name })}>
                <Trash2 className="h-4 w-4" />
              </Button>
            </div>
          ))}
        </div>

        <div className="space-y-2 rounded-md border bg-muted/20 p-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <Input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("settings.quickSteps.namePlaceholder")}
            />
            <Input
              value={tooltip}
              onChange={(e) => setTooltip(e.target.value)}
              placeholder={t("settings.quickSteps.tooltipPlaceholder")}
            />
          </div>
          {actions.map((act, idx) => (
            <ActionRowEditor
              key={idx}
              action={act}
              t={t}
              onChange={(next) => setActions((prev) => prev.map((item, i) => (i === idx ? next : item)))}
              onRemove={() => setActions((prev) => prev.filter((_, i) => i !== idx))}
            />
          ))}
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setActions((prev) => [...prev, { type: "mark_read" }])}
            >
              <Plus className="mr-1 h-4 w-4" />
              {t("settings.quickSteps.addAction")}
            </Button>
            <Button type="button" size="sm" disabled={busy || !name.trim() || actions.length === 0} onClick={() => void submit()}>
              {editingId !== null ? t("common.save") : t("common.add")}
            </Button>
            {editingId !== null && (
              <Button type="button" variant="ghost" size="sm" onClick={resetForm}>
                {t("common.cancel")}
              </Button>
            )}
          </div>
        </div>
      </div>
    </SettingSection>
  )
}
