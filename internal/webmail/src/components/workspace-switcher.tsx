import { useEffect, useState } from "react"
import { useSearchParams } from "react-router-dom"
import { Badge } from "@/components/ui/badge"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import api, { type TeamWorkspace } from "@/utils/api"
import { useI18n } from "@/hooks/useI18n"

const PERSONAL_VALUE = "__personal__"

export function useWorkspaceOwner() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [workspaces, setWorkspaces] = useState<TeamWorkspace[]>([])
  const owner = (searchParams.get("owner") ?? "").trim().toLowerCase()

  useEffect(() => {
    let active = true
    api.getWorkspaces()
      .then((res) => {
        if (active) setWorkspaces(res.workspaces ?? [])
      })
      .catch(() => {
        if (active) setWorkspaces([])
      })
    return () => {
      active = false
    }
  }, [])

  const activeWorkspace = workspaces.find((ws) => ws.address.toLowerCase() === owner) ?? null
  const readOnly = Boolean(
    activeWorkspace && (activeWorkspace.status === "archived" || activeWorkspace.caller_role === "viewer"),
  )

  const setOwner = (nextOwner: string) => {
    const next = new URLSearchParams(searchParams)
    if (!nextOwner) {
      next.delete("owner")
    } else {
      next.set("owner", nextOwner)
    }
    setSearchParams(next)
  }

  return { owner, workspaces, activeWorkspace, readOnly, setOwner }
}

interface WorkspaceSwitcherProps {
  owner: string
  workspaces: TeamWorkspace[]
  activeWorkspace: TeamWorkspace | null
  readOnly: boolean
  onChange: (owner: string) => void
}

export function WorkspaceSwitcher({
  owner,
  workspaces,
  activeWorkspace,
  readOnly,
  onChange,
}: WorkspaceSwitcherProps) {
  const { t } = useI18n()
  if (workspaces.length === 0 && !owner) return null
  return (
    <div className="flex items-center gap-2">
      <Select
        value={owner || PERSONAL_VALUE}
        onValueChange={(val) => onChange(val === PERSONAL_VALUE ? "" : val)}
      >
        <SelectTrigger className="w-[220px] h-8 text-xs">
          <SelectValue placeholder={t("workspaces.personalMailbox")} />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={PERSONAL_VALUE}>{t("workspaces.personalMailbox")}</SelectItem>
          {workspaces.map((ws) => (
            <SelectItem key={ws.id} value={ws.address}>
              {ws.name} ({ws.address})
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {readOnly && activeWorkspace && (
        <Badge variant="secondary" className="text-xs">
          {activeWorkspace.status === "archived"
            ? t("workspaces.statusArchived")
            : t("workspaces.readOnlyBadge")}
        </Badge>
      )}
    </div>
  )
}
