import { useEffect, useState } from "react"
import { Building2, ChevronDown, ChevronRight, Mail, Network, Users } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import api, { type HABDirectory, type HABMember, type HABTreeNode, type OrgChartNode } from "@/utils/api"

type TFunc = (key: string, params?: Record<string, string>) => string

function memberMatches(member: HABMember, query: string): boolean {
  if (!query) return true
  const hay = `${member.display_name} ${member.email} ${member.title ?? ""} ${member.department ?? ""}`.toLowerCase()
  return hay.includes(query)
}

function filterDeptNode(node: HABTreeNode, query: string): HABTreeNode | null {
  if (!query) return node
  const nameMatch = `${node.name} ${node.email ?? ""} ${node.description ?? ""}`.toLowerCase().includes(query)
  const members = nameMatch ? node.members : node.members.filter((m) => memberMatches(m, query))
  const children = node.children
    .map((child) => filterDeptNode(child, query))
    .filter((child): child is HABTreeNode => child !== null)
  if (nameMatch || members.length > 0 || children.length > 0) {
    return { ...node, members, children }
  }
  return null
}

function filterOrgNode(node: OrgChartNode, query: string): OrgChartNode | null {
  if (!query) return node
  const selfMatch = `${node.display_name} ${node.email} ${node.title ?? ""} ${node.department ?? ""}`.toLowerCase().includes(query)
  const reports = node.reports
    .map((rep) => filterOrgNode(rep, query))
    .filter((rep): rep is OrgChartNode => rep !== null)
  if (selfMatch || reports.length > 0) {
    return { ...node, reports }
  }
  return null
}

function DepartmentNode({
  node,
  depth,
  expanded,
  onToggle,
  onSelectEmail,
  t,
}: {
  node: HABTreeNode
  depth: number
  expanded: Set<number>
  onToggle: (id: number) => void
  onSelectEmail: (email: string) => void
  t: TFunc
}) {
  const isOpen = expanded.has(node.id)
  const hasContent = node.members.length > 0 || node.children.length > 0
  return (
    <div className={depth > 0 ? "ml-5 border-l pl-3" : ""}>
      <div className="flex items-center justify-between gap-2 rounded-md px-2 py-2 hover:bg-accent/50">
        <button
          type="button"
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
          onClick={() => onToggle(node.id)}
          aria-expanded={isOpen}
        >
          {hasContent ? (
            isOpen ? <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" /> : <ChevronRight className="h-4 w-4 shrink-0 text-muted-foreground" />
          ) : (
            <span className="h-4 w-4 shrink-0" />
          )}
          <Building2 className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="truncate font-medium">{node.name}</span>
          <Badge variant="outline" className="text-[10px]">
            {t("contacts.habMembersCount", { count: String(node.members.length) })}
          </Badge>
        </button>
        {node.email && (
          <Button variant="ghost" size="sm" onClick={() => onSelectEmail(node.email!)} title={t("contacts.habCompose")}>
            <Mail className="h-3.5 w-3.5 mr-1" />
            {node.email}
          </Button>
        )}
      </div>
      {isOpen && (
        <div className="space-y-1 pb-1">
          {node.members.map((member) => (
            <div key={`${node.id}-${member.email}`} className="ml-8 flex items-center justify-between gap-2 rounded px-2 py-1 text-sm hover:bg-accent/40">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="truncate font-medium">{member.display_name || member.email}</span>
                  {member.title && <span className="truncate text-xs text-muted-foreground">{member.title}</span>}
                </div>
                <div className="truncate text-xs text-muted-foreground">{member.email}</div>
              </div>
              <Button variant="ghost" size="icon" onClick={() => onSelectEmail(member.email)} aria-label={member.email}>
                <Mail className="h-3.5 w-3.5" />
              </Button>
            </div>
          ))}
          {node.children.map((child) => (
            <DepartmentNode
              key={child.id}
              node={child}
              depth={depth + 1}
              expanded={expanded}
              onToggle={onToggle}
              onSelectEmail={onSelectEmail}
              t={t}
            />
          ))}
        </div>
      )}
    </div>
  )
}

function OrgNode({
  node,
  depth,
  onSelectEmail,
  t,
}: {
  node: OrgChartNode
  depth: number
  onSelectEmail: (email: string) => void
  t: TFunc
}) {
  return (
    <div className={depth > 0 ? "ml-6 border-l pl-3" : ""}>
      <div className="flex items-center justify-between gap-2 rounded-md px-2 py-2 hover:bg-accent/50">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{node.display_name || node.email}</span>
            {node.title && <Badge variant="secondary" className="text-[10px]">{node.title}</Badge>}
            {node.department && <span className="text-xs text-muted-foreground">{node.department}</span>}
            {node.reports.length > 0 && (
              <Badge variant="outline" className="text-[10px]">
                {t("contacts.habReportsCount", { count: String(node.reports.length) })}
              </Badge>
            )}
          </div>
          <div className="text-xs text-muted-foreground">{node.email}</div>
        </div>
        <Button variant="ghost" size="icon" onClick={() => onSelectEmail(node.email)} aria-label={node.email}>
          <Mail className="h-3.5 w-3.5" />
        </Button>
      </div>
      {node.reports.length > 0 && (
        <div className="space-y-1">
          {node.reports.map((rep) => (
            <OrgNode key={rep.email} node={rep} depth={depth + 1} onSelectEmail={onSelectEmail} t={t} />
          ))}
        </div>
      )}
    </div>
  )
}

export function HabDirectoryView({
  searchQuery,
  onSelectEmail,
  t,
}: {
  searchQuery: string
  onSelectEmail: (email: string) => void
  t: TFunc
}) {
  const [data, setData] = useState<HABDirectory | null>(null)
  const [error, setError] = useState(false)
  const [tab, setTab] = useState<"departments" | "org">("departments")
  const [expanded, setExpanded] = useState<Set<number>>(new Set())

  useEffect(() => {
    let active = true
    api.getHABTree()
      .then((res) => {
        if (!active) return
        setData(res)
        setExpanded(new Set((res.departments ?? []).map((d) => d.id)))
      })
      .catch(() => {
        if (active) setError(true)
      })
    return () => {
      active = false
    }
  }, [])

  const toggleNode = (id: number) => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  if (error) {
    return <div className="rounded-lg border bg-card p-4 text-sm text-destructive">{t("contacts.habLoadFailed")}</div>
  }
  if (!data) {
    return <div className="rounded-lg border bg-card p-4 text-sm text-muted-foreground">...</div>
  }

  const query = searchQuery.trim().toLowerCase()
  const departments = (data.departments ?? [])
    .map((node) => filterDeptNode(node, query))
    .filter((node): node is HABTreeNode => node !== null)
  const orgChart = (data.org_chart ?? [])
    .map((node) => filterOrgNode(node, query))
    .filter((node): node is OrgChartNode => node !== null)

  return (
    <div className="space-y-3 rounded-lg border bg-card p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant={tab === "departments" ? "default" : "outline"}
          onClick={() => setTab("departments")}
        >
          <Users className="h-3.5 w-3.5 mr-1" />
          {t("contacts.habTabDepartments")} ({departments.length})
        </Button>
        <Button
          type="button"
          size="sm"
          variant={tab === "org" ? "default" : "outline"}
          onClick={() => setTab("org")}
        >
          <Network className="h-3.5 w-3.5 mr-1" />
          {t("contacts.habTabOrgChart")} ({orgChart.length})
        </Button>
      </div>
      {tab === "departments" ? (
        departments.length === 0 ? (
          <p className="px-2 py-4 text-sm text-muted-foreground">{t("contacts.habEmptyDepartments")}</p>
        ) : (
          <div className="space-y-1">
            {departments.map((node) => (
              <DepartmentNode
                key={node.id}
                node={node}
                depth={0}
                expanded={expanded}
                onToggle={toggleNode}
                onSelectEmail={onSelectEmail}
                t={t}
              />
            ))}
          </div>
        )
      ) : orgChart.length === 0 ? (
        <p className="px-2 py-4 text-sm text-muted-foreground">{t("contacts.habEmptyOrgChart")}</p>
      ) : (
        <div className="space-y-1">
          {orgChart.map((node) => (
            <OrgNode key={node.email} node={node} depth={0} onSelectEmail={onSelectEmail} t={t} />
          ))}
        </div>
      )}
    </div>
  )
}
