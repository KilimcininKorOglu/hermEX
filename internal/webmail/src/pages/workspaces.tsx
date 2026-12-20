import { useCallback, useEffect, useState } from "react"
import { useNavigate } from "react-router-dom"
import { Briefcase, Mail, CalendarDays, Users, ListTodo, Settings2, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { PageHeader } from "@/components/page-header"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useMailbox } from "@/contexts/MailboxContext"
import { useI18n } from "@/hooks/useI18n"
import api, { type TeamWorkspace, type TeamWorkspaceMember, type TeamWorkspaceRole } from "@/utils/api"

type TFunc = (key: string) => string

function categoryLabelKey(cat: string): string {
  if (cat === "client") return "workspaces.catClient"
  if (cat === "team") return "workspaces.catTeam"
  return "workspaces.catProject"
}

function roleLabelKey(role?: string): string {
  if (role === "owner") return "workspaces.roleOwner"
  if (role === "viewer") return "workspaces.roleViewer"
  return "workspaces.roleMember"
}

function WorkspaceCard({
  ws,
  t,
  onOpenMail,
  onNavigate,
  onManage,
}: {
  ws: TeamWorkspace
  t: TFunc
  onOpenMail: (ws: TeamWorkspace) => void
  onNavigate: (path: string) => void
  onManage: (ws: TeamWorkspace) => void
}) {
  const canManage = ws.caller_role === "owner" && ws.status === "active"
  const q = `?owner=${encodeURIComponent(ws.address)}`
  return (
    <div className="rounded-lg border bg-card p-4 space-y-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h2 className="font-semibold truncate">{ws.name}</h2>
            <Badge variant="outline" className="text-xs">{t(categoryLabelKey(ws.category))}</Badge>
            <Badge variant={ws.status === "archived" ? "secondary" : "default"} className="text-xs">
              {ws.status === "archived" ? t("workspaces.statusArchived") : t("workspaces.statusActive")}
            </Badge>
          </div>
          <p className="text-xs text-muted-foreground truncate mt-0.5">{ws.address}</p>
          {ws.client_name && <p className="text-xs text-muted-foreground truncate">{ws.client_name}</p>}
          {ws.description && <p className="text-sm text-muted-foreground mt-1">{ws.description}</p>}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Badge variant="secondary" className="text-xs">{t(roleLabelKey(ws.caller_role))}</Badge>
          {canManage && (
            <Button variant="outline" size="sm" onClick={() => onManage(ws)}>
              <Settings2 className="h-3.5 w-3.5 mr-1.5" />
              {t("workspaces.manage")}
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 pt-1 border-t">
        <Button variant="secondary" size="sm" onClick={() => onOpenMail(ws)}>
          <Mail className="h-3.5 w-3.5 mr-1.5" />
          {t("workspaces.openMail")}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => onNavigate(`/calendar${q}`)}>
          <CalendarDays className="h-3.5 w-3.5 mr-1.5" />
          {t("workspaces.openCalendar")}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => onNavigate(`/contacts${q}`)}>
          <Users className="h-3.5 w-3.5 mr-1.5" />
          {t("workspaces.openContacts")}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => onNavigate(`/tasks${q}`)}>
          <ListTodo className="h-3.5 w-3.5 mr-1.5" />
          {t("workspaces.openTasks")}
        </Button>
        <span className="ml-auto text-xs text-muted-foreground">
          {ws.members.length} {t("workspaces.membersCount")}
        </span>
      </div>
    </div>
  )
}

function WorkspaceManageDialog({
  ws,
  t,
  onClose,
  onSaved,
}: {
  ws: TeamWorkspace | null
  t: TFunc
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState("")
  const [clientName, setClientName] = useState("")
  const [description, setDescription] = useState("")
  const [copyToMembers, setCopyToMembers] = useState(false)
  const [members, setMembers] = useState<TeamWorkspaceMember[]>([])
  const [newEmail, setNewEmail] = useState("")
  const [newRole, setNewRole] = useState<TeamWorkspaceRole>("member")
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    if (!ws) return
    setName(ws.name)
    setClientName(ws.client_name ?? "")
    setDescription(ws.description ?? "")
    setCopyToMembers(Boolean(ws.copy_to_members))
    setMembers(ws.members.map((m) => ({ ...m })))
    setNewEmail("")
    setNewRole("member")
  }, [ws])

  if (!ws) return null

  const addMember = () => {
    const email = newEmail.trim().toLowerCase()
    if (!email || !email.includes("@")) {
      toast.error(t("workspaces.invalidEmail"))
      return
    }
    setMembers((prev) => {
      const rest = prev.filter((m) => m.email.toLowerCase() !== email)
      return [...rest, { email, role: newRole, copy_inbox: true }]
    })
    setNewEmail("")
  }

  const saveAll = async () => {
    setSaving(true)
    try {
      await api.updateWorkspaceSettings(ws.id, {
        name: name.trim(),
        client_name: clientName.trim(),
        description: description.trim(),
        copy_to_members: copyToMembers,
      })
      await api.setWorkspaceMembers(ws.id, members)
      toast.success(t("workspaces.saved"))
      onSaved()
      onClose()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("workspaces.saveFailed"))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={Boolean(ws)} onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogContent className="max-w-lg max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("workspaces.manageTitle")}</DialogTitle>
          <DialogDescription>{ws.address}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="ws-name">{t("workspaces.name")}</Label>
            <Input id="ws-name" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ws-client">{t("workspaces.clientName")}</Label>
            <Input id="ws-client" value={clientName} onChange={(e) => setClientName(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ws-desc">{t("workspaces.description")}</Label>
            <Textarea id="ws-desc" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div className="flex items-center justify-between">
            <Label htmlFor="ws-copy">{t("workspaces.copyToMembers")}</Label>
            <Switch id="ws-copy" checked={copyToMembers} onCheckedChange={setCopyToMembers} />
          </div>

          <div className="space-y-2 border-t pt-3">
            <Label>{t("workspaces.membersLabel")}</Label>
            <div className="flex gap-2">
              <Input
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="user@example.com"
                className="flex-1"
              />
              <Select value={newRole} onValueChange={(v) => setNewRole(v as TeamWorkspaceRole)}>
                <SelectTrigger className="w-[110px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="owner">{t("workspaces.roleOwner")}</SelectItem>
                  <SelectItem value="member">{t("workspaces.roleMember")}</SelectItem>
                  <SelectItem value="viewer">{t("workspaces.roleViewer")}</SelectItem>
                </SelectContent>
              </Select>
              <Button type="button" variant="outline" size="icon" onClick={addMember} aria-label={t("workspaces.addMember")}>
                <Plus className="h-4 w-4" />
              </Button>
            </div>
            <div className="space-y-1.5">
              {members.map((m) => (
                <div key={m.email} className="flex items-center gap-2 rounded border px-2.5 py-1.5 text-sm">
                  <span className="flex-1 truncate">{m.email}</span>
                  <Select
                    value={m.role}
                    onValueChange={(v) => setMembers((prev) => prev.map((it) => (it.email === m.email ? { ...it, role: v as TeamWorkspaceRole } : it)))}
                  >
                    <SelectTrigger className="w-[105px] h-7 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="owner">{t("workspaces.roleOwner")}</SelectItem>
                      <SelectItem value="member">{t("workspaces.roleMember")}</SelectItem>
                      <SelectItem value="viewer">{t("workspaces.roleViewer")}</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="h-7 w-7 text-destructive"
                    onClick={() => setMembers((prev) => prev.filter((it) => it.email !== m.email))}
                    aria-label={t("workspaces.removeMember")}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t("common.cancel")}</Button>
          <Button onClick={saveAll} disabled={saving}>{t("common.save")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function WorkspacesPage() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { switchMailbox } = useMailbox()
  const [workspaces, setWorkspaces] = useState<TeamWorkspace[]>([])
  const [loading, setLoading] = useState(true)
  const [categoryFilter, setCategoryFilter] = useState("all")
  const [statusFilter, setStatusFilter] = useState("all")
  const [editing, setEditing] = useState<TeamWorkspace | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getWorkspaces()
      setWorkspaces(res.workspaces ?? [])
    } catch {
      toast.error(t("workspaces.loadFailed"))
      setWorkspaces([])
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void load()
  }, [load])

  const filtered = workspaces.filter((ws) => {
    if (categoryFilter !== "all" && ws.category !== categoryFilter) return false
    if (statusFilter !== "all" && ws.status !== statusFilter) return false
    return true
  })

  const openMail = (ws: TeamWorkspace) => {
    switchMailbox(ws.address, ws.address)
    navigate("/inbox")
  }

  return (
    <div className="space-y-4">
      <PageHeader
        icon={Briefcase}
        title={t("workspaces.title")}
        actions={
          <div className="flex items-center gap-2">
            <Select value={categoryFilter} onValueChange={setCategoryFilter}>
              <SelectTrigger className="w-[130px] h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("workspaces.filterAll")}</SelectItem>
                <SelectItem value="project">{t("workspaces.catProject")}</SelectItem>
                <SelectItem value="client">{t("workspaces.catClient")}</SelectItem>
                <SelectItem value="team">{t("workspaces.catTeam")}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-[130px] h-8 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("workspaces.filterAll")}</SelectItem>
                <SelectItem value="active">{t("workspaces.statusActive")}</SelectItem>
                <SelectItem value="archived">{t("workspaces.statusArchived")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        }
      />

      {loading ? (
        <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
      ) : filtered.length === 0 ? (
        <div className="rounded-lg border p-8 text-center text-sm text-muted-foreground">
          {t("workspaces.empty")}
        </div>
      ) : (
        <div className="grid gap-3">
          {filtered.map((ws) => (
            <WorkspaceCard
              key={ws.id}
              ws={ws}
              t={t}
              onOpenMail={openMail}
              onNavigate={navigate}
              onManage={setEditing}
            />
          ))}
        </div>
      )}

      <WorkspaceManageDialog
        ws={editing}
        t={t}
        onClose={() => setEditing(null)}
        onSaved={() => void load()}
      />
    </div>
  )
}
