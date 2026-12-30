import { useEffect, useRef, useState } from "react"
import { FileText, Mail, Paperclip, Trash2, Upload, Users } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { HelpTip } from "@/components/ui/help-tip"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { RichTextEditor } from "@/components/RichTextEditor"
import { useI18n } from "@/hooks/useI18n"
import api, { type SignatureEntry, type TeamWorkspace, type TemplateAttachment, type TemplateEntry } from "@/utils/api"
import { SettingSection } from "./setting-layout"

type EditorHandle = { getHTML: () => string; setHTML: (html: string) => void }

interface SnippetDraft {
  id?: number
  originalName?: string
  name: string
  category: string
  shortcut: string
  subject: string
  body: string
  isHtml: boolean
  scope: "personal" | "team"
  defaultTo: string
  defaultCc: string
  defaultBcc: string
  workspaceIds: string[]
}

const EMPTY_DRAFT: SnippetDraft = {
  name: "", category: "", shortcut: "", subject: "", body: "", isHtml: false,
  scope: "personal", defaultTo: "", defaultCc: "", defaultBcc: "", workspaceIds: [],
}

interface SaveKeys {
  nameRequired: string
  saved: string
  saveFailed: string
}

const signatureSaveKeys: SaveKeys = {
  nameRequired: "settings.signature.nameRequired",
  saved: "settings.signature.saved",
  saveFailed: "settings.signature.saveFailed",
}

const templateSaveKeys: SaveKeys = {
  nameRequired: "settings.template.nameRequired",
  saved: "settings.template.saved",
  saveFailed: "settings.template.saveFailed",
}

function splitRecipients(raw: string): string[] {
  return raw.split(/[,;]/).map((s) => s.trim()).filter(Boolean)
}

function toggleID(list: string[], id: string): string[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id]
}

function useSnippetDraft() {
  const [draft, setDraft] = useState<SnippetDraft>(EMPTY_DRAFT)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const bodyRef = useRef<EditorHandle | null>(null)

  const patch = (change: Partial<SnippetDraft>) => setDraft((d) => ({ ...d, ...change }))
  const reset = () => {
    setDraft(EMPTY_DRAFT)
    setError(null)
  }
  const edit = (next: SnippetDraft) => {
    setDraft(next)
    setError(null)
  }
  const body = () => (draft.isHtml && bodyRef.current ? bodyRef.current.getHTML() : draft.body)

  const save = async (store: (name: string, body: string) => Promise<void>, keys: SaveKeys, t: (k: string) => string) => {
    const name = draft.name.trim()
    if (!name) { setError(t(keys.nameRequired)); return }
    setError(null)
    setSaving(true)
    try {
      await store(name, body())
      reset()
      toast.success(t(keys.saved))
    } catch {
      toast.error(t(keys.saveFailed))
    } finally {
      setSaving(false)
    }
  }

  return { draft, patch, reset, edit, saving, error, bodyRef, save }
}

type Draft = ReturnType<typeof useSnippetDraft>

function FormatBadge({ isHtml }: { isHtml: boolean }) {
  return <span className="text-xs rounded px-1.5 py-0.5 bg-muted font-mono">{isHtml ? "HTML" : "TXT"}</span>
}

function SnippetRow({ isHtml, name, detail, onEdit, onDelete }: {
  isHtml: boolean
  name: string
  detail: React.ReactNode
  onEdit: () => void
  onDelete: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex items-center justify-between rounded-md border px-3 py-2">
      <div className="flex items-center gap-2 min-w-0">
        <FormatBadge isHtml={isHtml} />
        <span className="truncate text-sm font-medium">{name}</span>
        {detail}
      </div>
      <div className="flex items-center gap-1 ml-2">
        <Button variant="ghost" size="sm" onClick={onEdit}>{t("common.edit")}</Button>
        <Button variant="ghost" size="sm" onClick={onDelete}>
          <Trash2 className="h-4 w-4 text-destructive" />
        </Button>
      </div>
    </div>
  )
}

function SnippetBody({ form, htmlPlaceholder, textPlaceholder }: { form: Draft; htmlPlaceholder: string; textPlaceholder: string }) {
  if (form.draft.isHtml) {
    return (
      <RichTextEditor
        ref={form.bodyRef}
        value={form.draft.body}
        onChange={(body) => form.patch({ body })}
        placeholder={htmlPlaceholder}
      />
    )
  }
  return (
    <Textarea
      value={form.draft.body}
      onChange={(e) => form.patch({ body: e.target.value })}
      placeholder={textPlaceholder}
      rows={4}
    />
  )
}

function TemplateExtrasFields({ form, workspaces }: { form: Draft; workspaces: TeamWorkspace[] }) {
  const { t } = useI18n()
  const { draft } = form
  return (
    <>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        <Input
          value={draft.defaultTo}
          onChange={(e) => form.patch({ defaultTo: e.target.value })}
          placeholder={t("settings.template.defaultToPlaceholder")}
        />
        <Input
          value={draft.defaultCc}
          onChange={(e) => form.patch({ defaultCc: e.target.value })}
          placeholder={t("settings.template.defaultCcPlaceholder")}
        />
        <Input
          value={draft.defaultBcc}
          onChange={(e) => form.patch({ defaultBcc: e.target.value })}
          placeholder={t("settings.template.defaultBccPlaceholder")}
        />
      </div>
      {workspaces.length > 0 && (
        <div className="rounded-md border p-2.5 space-y-2">
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <span className="font-medium text-muted-foreground">{t("settings.template.scopeLabel")}:</span>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input type="radio" name="settings-tpl-scope" checked={draft.scope === "personal"} onChange={() => form.patch({ scope: "personal" })} />
              {t("settings.template.scopePersonal")}
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input type="radio" name="settings-tpl-scope" checked={draft.scope === "team"} onChange={() => form.patch({ scope: "team" })} />
              {t("settings.template.scopeTeam")}
            </label>
          </div>
          {draft.scope === "team" && (
            <div className="flex flex-wrap gap-3">
              {workspaces.map((ws) => (
                <label key={ws.id} className="flex items-center gap-1.5 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={draft.workspaceIds.includes(ws.id)}
                    onChange={() => form.patch({ workspaceIds: toggleID(draft.workspaceIds, ws.id) })}
                  />
                  <span>{ws.name}</span>
                </label>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  )
}

function SnippetForm({ form, keys, withSubject, workspaces = [], onSave }: {
  form: Draft
  keys: { edit: string; addNew: string; name: string; subject?: string; bodyHtml: string; body: string }
  withSubject: boolean
  workspaces?: TeamWorkspace[]
  onSave: () => void
}) {
  const { t } = useI18n()
  const { draft } = form
  return (
    <div className="space-y-2 rounded-md border p-3">
      <p className="text-sm font-medium">{draft.name ? t(keys.edit) : t(keys.addNew)}</p>
      <div className="flex flex-wrap items-center gap-2">
        <Input value={draft.name} onChange={(e) => form.patch({ name: e.target.value })} placeholder={t(keys.name)} className="max-w-xs" />
        {withSubject && (
          <>
            <Input
              value={draft.subject}
              onChange={(e) => form.patch({ subject: e.target.value })}
              placeholder={t(keys.subject ?? "")}
              className="max-w-xs"
            />
            <Input
              value={draft.category}
              onChange={(e) => form.patch({ category: e.target.value })}
              placeholder={t("settings.template.categoryPlaceholder")}
              className="max-w-[160px]"
            />
            <Input
              value={draft.shortcut}
              onChange={(e) => form.patch({ shortcut: e.target.value })}
              placeholder={t("settings.template.shortcutPlaceholder")}
              className="max-w-[140px]"
            />
          </>
        )}
        <label className="flex items-center gap-1.5 text-sm cursor-pointer">
          <input type="checkbox" checked={draft.isHtml} onChange={(e) => form.patch({ isHtml: e.target.checked })} />
          {t("settings.signature.isHtml")}
          <HelpTip text={t("help.snippetHtml")} />
        </label>
      </div>
      {withSubject && <TemplateExtrasFields form={form} workspaces={workspaces} />}
      {form.error && <p className="text-xs text-destructive">{form.error}</p>}
      <SnippetBody form={form} htmlPlaceholder={t(keys.bodyHtml)} textPlaceholder={t(keys.body)} />
      <div className="flex items-center gap-2">
        <Button onClick={onSave} disabled={form.saving || !draft.name.trim()}>
          {form.saving ? t("common.saving") : t("common.save")}
        </Button>
        {draft.name && (
          <Button variant="ghost" size="sm" onClick={form.reset}>{t("common.cancel")}</Button>
        )}
      </div>
    </div>
  )
}

function preview(body: string): string {
  return body.length > 60 ? `${body.slice(0, 60)}…` : body
}

function useStoredList<T>(load: () => Promise<T[]>) {
  const [items, setItems] = useState<T[]>([])
  useEffect(() => {
    let cancelled = false
    load()
      .then((list) => { if (!cancelled) setItems(list) })
      .catch(() => {})
    return () => { cancelled = true }
  }, [load])
  return [items, setItems] as const
}

const loadSignatures = async () => (await api.getSignatures()).signatures ?? []

export function SignatureSection() {
  const { t } = useI18n()
  const [signatures, setSignatures] = useStoredList<SignatureEntry>(loadSignatures)
  const form = useSnippetDraft()

  const save = () => form.save(async (name, body) => {
    await api.saveSignature({ name, body, is_html: form.draft.isHtml, ord: 0 })
    setSignatures(await loadSignatures())
  }, signatureSaveKeys, t)

  const remove = async (name: string) => {
    try {
      await api.deleteSignature(name)
      setSignatures((prev) => prev.filter((s) => s.name !== name))
      toast.success(t("settings.signature.deleted"))
    } catch {
      toast.error(t("settings.signature.deleteFailed"))
    }
  }

  return (
    <SettingSection icon={Mail} title={t("settings.signature.title")} description={t("settings.signature.description")}>
      <div className="space-y-4">
        {signatures.length > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{t("settings.signature.current")}</p>
            {signatures.map((sig) => (
              <SnippetRow
                key={sig.name}
                isHtml={sig.is_html}
                name={sig.name}
                detail={<span className="text-xs text-muted-foreground truncate hidden sm:inline">{preview(sig.body)}</span>}
                onEdit={() => form.edit({
                  ...EMPTY_DRAFT, name: sig.name, body: sig.body, isHtml: sig.is_html,
                })}
                onDelete={() => void remove(sig.name)}
              />
            ))}
          </div>
        )}
        <SnippetForm
          form={form}
          withSubject={false}
          keys={{
            edit: "settings.signature.edit",
            addNew: "settings.signature.addNew",
            name: "settings.signature.namePlaceholder",
            bodyHtml: "settings.signature.placeholderHtml",
            body: "settings.signature.placeholder",
          }}
          onSave={() => void save()}
        />
      </div>
    </SettingSection>
  )
}

function AttachmentBadges({
  templateId,
  attachments,
  canEdit,
  onUpload,
  onDelete,
}: {
  templateId?: number
  attachments?: TemplateAttachment[]
  canEdit: boolean
  onUpload: (tplId: number, file: File) => void
  onDelete: (tplId: number, attId: number) => void
}) {
  const { t } = useI18n()
  const list = attachments ?? []
  if (!templateId) return null
  if (!canEdit && list.length === 0) return null
  return (
    <div className="flex flex-wrap items-center gap-1.5 mt-1.5 pl-1">
      {list.map((att) => (
        <span key={att.id} className="inline-flex items-center gap-1 rounded bg-muted px-2 py-0.5 text-xs">
          <Paperclip className="h-3 w-3" />
          <a href={api.templateAttachmentUrl(templateId, att.id)} className="hover:underline" target="_blank" rel="noreferrer">
            {att.filename}
          </a>
          {canEdit && (
            <button type="button" className="text-destructive ml-0.5" onClick={() => onDelete(templateId, att.id)}>×</button>
          )}
        </span>
      ))}
      {canEdit && (
        <label className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs cursor-pointer hover:bg-accent">
          <Upload className="h-3 w-3" />
          {t("settings.template.uploadAttachment")}
          <input
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) onUpload(templateId, f)
              e.target.value = ""
            }}
          />
        </label>
      )}
    </div>
  )
}

function toDraft(tpl: TemplateEntry): SnippetDraft {
  return {
    id: tpl.id,
    originalName: tpl.name,
    name: tpl.name,
    category: tpl.category ?? "",
    shortcut: tpl.shortcut ?? "",
    subject: tpl.subject,
    body: tpl.body,
    isHtml: tpl.is_html,
    scope: tpl.scope === "team" ? "team" : "personal",
    defaultTo: (tpl.default_to ?? []).join(", "),
    defaultCc: (tpl.default_cc ?? []).join(", "),
    defaultBcc: (tpl.default_bcc ?? []).join(", "),
    workspaceIds: tpl.workspace_ids ?? [],
  }
}

function templateRecipientCount(tpl: TemplateEntry): number {
  return (tpl.default_to?.length ?? 0) + (tpl.default_cc?.length ?? 0) + (tpl.default_bcc?.length ?? 0)
}

function TemplateDetailSummary({ tpl }: { tpl: TemplateEntry }) {
  const { t } = useI18n()
  const rcpts = templateRecipientCount(tpl)
  return (
    <span className="text-xs text-muted-foreground truncate hidden sm:inline-flex items-center gap-1.5">
      {tpl.category ? `[${tpl.category}]` : ""}
      {tpl.shortcut ? `/${tpl.shortcut}` : ""}
      {tpl.subject ? `${t("settings.template.subject")}: ${tpl.subject}` : ""}
      {rcpts > 0 && (
        <span className="inline-flex items-center gap-0.5">
          <Users className="h-3 w-3" />
          {rcpts}
        </span>
      )}
    </span>
  )
}

export function TemplateSection() {
  const { t } = useI18n()
  const [templates, setTemplates] = useState<TemplateEntry[]>([])
  const [teamTemplates, setTeamTemplates] = useState<TemplateEntry[]>([])
  const [sharedTemplates, setSharedTemplates] = useState<TemplateEntry[]>([])
  const [workspaces, setWorkspaces] = useState<TeamWorkspace[]>([])
  const form = useSnippetDraft()

  const refreshTemplates = async () => {
    const res = await api.getTemplates()
    setTemplates(res.templates ?? [])
    setTeamTemplates(res.teamTemplates ?? [])
    setSharedTemplates(res.sharedTemplates ?? [])
  }

  useEffect(() => {
    refreshTemplates().catch(() => {})
    api.getWorkspaces().then((r) => setWorkspaces((r.workspaces ?? []).filter((w) => w.status === "active"))).catch(() => {})
  }, [])

  const save = () => {
    if (form.draft.scope === "team" && form.draft.workspaceIds.length === 0) {
      toast.error(t("settings.template.teamRequired"))
      return
    }
    void form.save(async (name, body) => {
      await api.saveTemplate({
        id: form.draft.id,
        originalName: form.draft.originalName,
        name,
        category: form.draft.category,
        shortcut: form.draft.shortcut,
        subject: form.draft.subject,
        body,
        is_html: form.draft.isHtml,
        scope: form.draft.scope,
        default_to: splitRecipients(form.draft.defaultTo),
        default_cc: splitRecipients(form.draft.defaultCc),
        default_bcc: splitRecipients(form.draft.defaultBcc),
        workspace_ids: form.draft.scope === "team" ? form.draft.workspaceIds : undefined,
      })
      await refreshTemplates()
    }, templateSaveKeys, t)
  }

  const remove = async (tpl: TemplateEntry) => {
    try {
      await api.deleteTemplate(tpl.id ?? tpl.name)
      await refreshTemplates()
      toast.success(t("settings.template.deleted"))
    } catch {
      toast.error(t("settings.template.deleteFailed"))
    }
  }

  const uploadAttachment = async (tplId: number, file: File) => {
    try {
      await api.uploadTemplateAttachment(tplId, file)
      await refreshTemplates()
      toast.success(t("settings.template.attachmentUploaded"))
    } catch {
      toast.error(t("settings.template.attachmentFailed"))
    }
  }

  const removeAttachment = async (tplId: number, attId: number) => {
    try {
      await api.deleteTemplateAttachment(tplId, attId)
      await refreshTemplates()
      toast.success(t("settings.template.attachmentDeleted"))
    } catch {
      toast.error(t("settings.template.attachmentFailed"))
    }
  }

  return (
    <SettingSection icon={FileText} title={t("settings.template.title")} description={t("settings.template.description")}>
      <div className="space-y-4">
        {templates.length > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{t("settings.template.current")}</p>
            {templates.map((tpl) => (
              <div key={tpl.id ?? tpl.name} className="rounded-md border p-2">
                <SnippetRow
                  isHtml={tpl.is_html}
                  name={tpl.name}
                  detail={<TemplateDetailSummary tpl={tpl} />}
                  onEdit={() => form.edit(toDraft(tpl))}
                  onDelete={() => void remove(tpl)}
                />
                <AttachmentBadges templateId={tpl.id} attachments={tpl.attachments} canEdit onUpload={(id, f) => void uploadAttachment(id, f)} onDelete={(id, a) => void removeAttachment(id, a)} />
              </div>
            ))}
          </div>
        )}
        {teamTemplates.length > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{t("settings.template.teamCurrent")}</p>
            {teamTemplates.map((tpl) => (
              <div key={tpl.id ?? tpl.name} className="rounded-md border p-2 bg-muted/20">
                {tpl.editable ? (
                  <SnippetRow
                    isHtml={tpl.is_html}
                    name={tpl.name}
                    detail={<TemplateDetailSummary tpl={tpl} />}
                    onEdit={() => form.edit(toDraft(tpl))}
                    onDelete={() => void remove(tpl)}
                  />
                ) : (
                  <div className="flex items-center justify-between px-3 py-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <FormatBadge isHtml={tpl.is_html} />
                      <span className="truncate text-sm font-medium">{tpl.name}</span>
                      <TemplateDetailSummary tpl={tpl} />
                    </div>
                  </div>
                )}
                <AttachmentBadges templateId={tpl.id} attachments={tpl.attachments} canEdit={!!tpl.editable} onUpload={(id, f) => void uploadAttachment(id, f)} onDelete={(id, a) => void removeAttachment(id, a)} />
              </div>
            ))}
          </div>
        )}
        {sharedTemplates.length > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{t("compose.sharedTemplates")}</p>
            {sharedTemplates.map((tpl) => (
              <div key={tpl.id ?? tpl.name} className="rounded-md border px-3 py-2 bg-muted/30">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 min-w-0">
                    <FormatBadge isHtml={tpl.is_html} />
                    <span className="truncate text-sm font-medium">{tpl.name}</span>
                    {tpl.shortcut && <code className="text-xs text-muted-foreground">/{tpl.shortcut}</code>}
                  </div>
                  {tpl.category && <span className="text-xs text-muted-foreground">{tpl.category}</span>}
                </div>
                <AttachmentBadges templateId={tpl.id} attachments={tpl.attachments} canEdit={false} onUpload={() => {}} onDelete={() => {}} />
              </div>
            ))}
          </div>
        )}
        <p className="text-xs text-muted-foreground">{t("settings.template.variablesHint")}</p>
        <SnippetForm
          form={form}
          withSubject
          workspaces={workspaces}
          keys={{
            edit: "settings.template.edit",
            addNew: "settings.template.addNew",
            name: "settings.template.namePlaceholder",
            subject: "settings.template.subjectPlaceholder",
            bodyHtml: "settings.template.bodyPlaceholderHtml",
            body: "settings.template.bodyPlaceholder",
          }}
          onSave={save}
        />
      </div>
    </SettingSection>
  )
}
