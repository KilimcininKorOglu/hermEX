import { useCallback, useEffect, useState } from "react"
import { useSearchParams } from "react-router-dom"
import { Send, Eye, XCircle, Upload, RefreshCw } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { useI18n } from "@/hooks/useI18n"
import { sanitizeHTML } from "@/utils/sanitize"
import api, {
  type MailMergeJob,
  type MailMergePayload,
  type MailMergePreviewResponse,
  type MailMergeSettings,
  type MailMergeSource,
} from "@/utils/api"

type SourceKind = "csv" | "contact_group" | "mlist"

function parseSourceKind(raw: string | null): SourceKind {
  if (raw === "contact_group" || raw === "mlist") return raw
  return "csv"
}

function progressPercent(job: MailMergeJob): number {
  if (job.total_count <= 0) return 0
  return Math.round(((job.sent_count + job.failed_count + job.skipped_count) / job.total_count) * 100)
}

function SourcePicker({
  sourceType,
  setSourceType,
  sourceId,
  setSourceId,
  csvText,
  setCsvText,
  sources,
}: {
  sourceType: SourceKind
  setSourceType: (v: SourceKind) => void
  sourceId: string
  setSourceId: (v: string) => void
  csvText: string
  setCsvText: (v: string) => void
  sources: MailMergeSource[]
}) {
  const { t } = useI18n()
  const filtered = sources.filter((s) => s.type === sourceType)

  const onFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setCsvText(await file.text())
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {(["csv", "contact_group", "mlist"] as SourceKind[]).map((kind) => (
          <Button
            key={kind}
            type="button"
            variant={sourceType === kind ? "default" : "outline"}
            size="sm"
            onClick={() => setSourceType(kind)}
          >
            {t(`mailMerge.source.${kind}`)}
          </Button>
        ))}
      </div>
      {sourceType === "csv" ? (
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <Label className="inline-flex cursor-pointer items-center gap-1.5 rounded border px-3 py-1.5 text-sm hover:bg-muted">
              <Upload className="h-4 w-4" />
              {t("mailMerge.uploadCsv")}
              <input type="file" accept=".csv,text/csv" className="hidden" onChange={(e) => void onFileChange(e)} />
            </Label>
          </div>
          <Textarea
            rows={5}
            value={csvText}
            onChange={(e) => setCsvText(e.target.value)}
            placeholder="email,name,company&#10;alice@example.com,Alice,Acme"
          />
        </div>
      ) : (
        <select
          className="w-full rounded-md border bg-background px-3 py-2 text-sm"
          value={sourceId}
          onChange={(e) => setSourceId(e.target.value)}
        >
          <option value="">{t("mailMerge.selectGroup")}</option>
          {filtered.map((s) => (
            <option key={`${s.type}:${s.id}`} value={s.id}>
              {s.label} ({s.members})
            </option>
          ))}
        </select>
      )}
    </div>
  )
}

function PreviewCard({ preview }: { preview: MailMergePreviewResponse }) {
  const { t } = useI18n()
  return (
    <section className="rounded-lg border bg-card p-5 space-y-3">
      <div>
        <h2 className="text-base font-semibold">{t("mailMerge.previewTitle")}</h2>
        <p className="text-sm text-muted-foreground">
          {t("mailMerge.previewSummary", { count: String(preview.totalValid), errors: String(preview.errors?.length ?? 0) })}
        </p>
      </div>
      <div className="space-y-3">
        {preview.samples.map((row) => (
          <div key={row.email} className="rounded-md border p-3 text-sm space-y-1">
            <div className="font-medium">{row.email}</div>
            <div className="text-muted-foreground">{row.renderedSubject}</div>
            <div
              className="prose prose-sm max-w-none pt-1"
              dangerouslySetInnerHTML={{ __html: sanitizeHTML(row.renderedBody) }}
            />
          </div>
        ))}
      </div>
    </section>
  )
}

function JobsTable({
  jobs,
  onCancel,
  onRefresh,
}: {
  jobs: MailMergeJob[]
  onCancel: (id: string) => void
  onRefresh: () => void
}) {
  const { t } = useI18n()
  return (
    <section className="rounded-lg border bg-card p-5 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold">{t("mailMerge.jobsTitle")}</h2>
          <p className="text-sm text-muted-foreground">{t("mailMerge.jobsDesc")}</p>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={onRefresh}>
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
          {t("mailMerge.refresh")}
        </Button>
      </div>
      <div className="space-y-3">
        {jobs.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("mailMerge.noJobs")}</p>
        ) : (
          jobs.map((job) => {
            const pct = progressPercent(job)
            const active = job.status === "queued" || job.status === "running"
            return (
              <div key={job.id} className="rounded-md border p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="font-medium text-sm">{job.subject_template}</div>
                    <div className="text-xs text-muted-foreground">
                      {job.source_label} ({job.sent_count}/{job.total_count}, fail={job.failed_count})
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="outline">{job.status}</Badge>
                    {active && (
                      <Button type="button" variant="destructive" size="sm" onClick={() => onCancel(job.id)}>
                        <XCircle className="mr-1 h-3.5 w-3.5" />
                        {t("mailMerge.cancel")}
                      </Button>
                    )}
                  </div>
                </div>
                <div className="h-2 w-full rounded bg-muted overflow-hidden">
                  <div className="h-full bg-primary transition-all" style={{ width: `${pct}%` }} />
                </div>
              </div>
            )
          })
        )}
      </div>
    </section>
  )
}

export function MailMergePage() {
  const { t } = useI18n()
  const [searchParams] = useSearchParams()
  const [settings, setSettings] = useState<MailMergeSettings | null>(null)
  const [sources, setSources] = useState<MailMergeSource[]>([])
  const [identities, setIdentities] = useState<string[]>([])
  const [jobs, setJobs] = useState<MailMergeJob[]>([])
  const [sourceType, setSourceType] = useState<SourceKind>(() => parseSourceKind(searchParams.get("source")))
  const [sourceId, setSourceId] = useState(() => searchParams.get("id") ?? "")
  const [csvText, setCsvText] = useState("")
  const [fromAddr, setFromAddr] = useState("")
  const [subjectTpl, setSubjectTpl] = useState("")
  const [bodyTpl, setBodyTpl] = useState("")
  const [isHtml, setIsHtml] = useState(true)
  const [saveSentCopy, setSaveSentCopy] = useState(true)
  const [preview, setPreview] = useState<MailMergePreviewResponse | null>(null)
  const [busy, setBusy] = useState(false)

  const loadAll = useCallback(async () => {
    try {
      const [st, src, idents, jl] = await Promise.all([
        api.getMailMergeSettings(),
        api.getMailMergeSources(),
        api.getIdentities(),
        api.listMailMergeJobs(),
      ])
      setSettings(st)
      setSources(src.sources ?? [])
      setIdentities(idents ?? [])
      setJobs(jl.jobs ?? [])
      if (!fromAddr && idents?.[0]) setFromAddr(idents[0])
    } catch {
      toast.error(t("mailMerge.loadFailed"))
    }
  }, [fromAddr, t])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  const buildPayload = (): MailMergePayload => ({
    sourceType,
    sourceId: sourceType === "csv" ? undefined : sourceId,
    csv: sourceType === "csv" ? csvText : undefined,
    from: fromAddr || undefined,
    subjectTemplate: subjectTpl,
    bodyTemplate: bodyTpl,
    isHtml,
    saveSentCopy,
  })

  const runPreview = async () => {
    setBusy(true)
    try {
      setPreview(await api.previewMailMerge(buildPayload()))
    } catch {
      toast.error(t("mailMerge.actionFailed"))
    } finally {
      setBusy(false)
    }
  }

  const startJob = async () => {
    setBusy(true)
    try {
      await api.createMailMergeJob(buildPayload())
      toast.success(t("mailMerge.started"))
      await loadAll()
    } catch {
      toast.error(t("mailMerge.actionFailed"))
    } finally {
      setBusy(false)
    }
  }

  const cancelJob = async (id: string) => {
    try {
      await api.cancelMailMergeJob(id)
      toast.success(t("mailMerge.cancelled"))
      await loadAll()
    } catch {
      toast.error(t("mailMerge.actionFailed"))
    }
  }

  const chips = preview?.headers?.length ? preview.headers : ["email", "name"]

  return (
    <div className="space-y-6 p-6 max-w-5xl mx-auto">
      <PageHeader title={t("mailMerge.title")} />
      <p className="text-sm text-muted-foreground -mt-4">{t("mailMerge.description")}</p>
      {settings && !settings.enabled && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
          {t("mailMerge.disabledNotice")}
        </div>
      )}
      <section className="rounded-lg border bg-card p-5 space-y-4">
        <div>
          <h2 className="text-base font-semibold">{t("mailMerge.composerTitle")}</h2>
          <p className="text-sm text-muted-foreground">
            {settings ? t("mailMerge.limitsHint", { max: String(settings.max_recipients_per_job), daily: String(settings.max_jobs_per_day) }) : ""}
          </p>
        </div>
        <div className="space-y-4">
          <SourcePicker
            sourceType={sourceType}
            setSourceType={setSourceType}
            sourceId={sourceId}
            setSourceId={setSourceId}
            csvText={csvText}
            setCsvText={setCsvText}
            sources={sources}
          />
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label>{t("mailMerge.from")}</Label>
              <select className="w-full rounded-md border bg-background px-3 py-2 text-sm" value={fromAddr} onChange={(e) => setFromAddr(e.target.value)}>
                {identities.map((email) => (
                  <option key={email} value={email}>{email}</option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <Label>{t("mailMerge.subject")}</Label>
              <Input value={subjectTpl} onChange={(e) => setSubjectTpl(e.target.value)} placeholder="Hello {{name}}" />
            </div>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {chips.map((col) => (
              <Button key={col} type="button" variant="outline" size="sm" onClick={() => setBodyTpl((prev) => `${prev}{{${col}}}`)}>
                {`{{${col}}}`}
              </Button>
            ))}
          </div>
          <Textarea rows={8} value={bodyTpl} onChange={(e) => setBodyTpl(e.target.value)} placeholder="<p>Hello {{name}}</p>" />
          <div className="flex flex-wrap items-center gap-6">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={isHtml} onCheckedChange={(v) => setIsHtml(v === true)} />
              {t("mailMerge.isHtml")}
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={saveSentCopy} onCheckedChange={(v) => setSaveSentCopy(v === true)} />
              {t("mailMerge.saveSentCopy")}
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={() => void runPreview()}>
              <Eye className="mr-1.5 h-4 w-4" />
              {t("mailMerge.previewBtn")}
            </Button>
            <Button type="button" disabled={busy || settings?.enabled === false} onClick={() => void startJob()}>
              <Send className="mr-1.5 h-4 w-4" />
              {t("mailMerge.startBtn")}
            </Button>
          </div>
        </div>
      </section>
      {preview && <PreviewCard preview={preview} />}
      <JobsTable jobs={jobs} onCancel={(id) => void cancelJob(id)} onRefresh={() => void loadAll()} />
    </div>
  )
}
