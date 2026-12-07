import { useEffect, useState } from "react"
import { Globe, Loader2, Trash2, UserPlus } from "lucide-react"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { useBusyGate } from "@/hooks/useBusyGate"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { Switch } from "@/components/ui/switch"
import api, {
  DirectoryEntry,
  FOLDER_PROFILES,
  FOLDER_RIGHTS,
  FolderProfile,
  profileToRights,
  PublicACLEntry,
  rightsToProfile,
} from "@/utils/api"

interface PublicFolderAclDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  folderId: number
  folderName: string
  isOwner: boolean
  onUpdated?: () => void
}

export function PublicFolderAclDialog({
  open,
  onOpenChange,
  folderId,
  folderName,
  isOwner,
  onUpdated,
}: PublicFolderAclDialogProps) {
  const { t } = useI18n()
  const [grants, setGrants] = useState<PublicACLEntry[]>([])
  const [loading, setLoading] = useState(false)
  const { busy: saving, begin, end } = useBusyGate()

  const [newGrantee, setNewGrantee] = useState("")
  const [suggestions, setSuggestions] = useState<DirectoryEntry[]>([])
  const [rights, setRights] = useState<number>(profileToRights("reviewer") ?? 0x0401)
  const [recursive, setRecursive] = useState(false)

  const profile = rightsToProfile(rights)

  const reloadACL = async () => {
    const res = await api.getPublicFolderACL(folderId)
    setGrants(res.acl ?? [])
  }

  useEffect(() => {
    if (!open || !folderId) return
    setLoading(true)
    api.getPublicFolderACL(folderId)
      .then((res) => setGrants(res.acl ?? []))
      .catch(() => toast.error(t("share.fetchFailed")))
      .finally(() => setLoading(false))
  }, [open, folderId, t])

  useEffect(() => {
    const q = newGrantee.trim()
    if (!open || !isOwner || q.length < 2 || q.toLowerCase() === "anyone") {
      setSuggestions([])
      return
    }
    let cancelled = false
    api.searchDirectory(q, 0, 6)
      .then((res) => {
        if (!cancelled) setSuggestions(res.entries ?? [])
      })
      .catch(() => {
        if (!cancelled) setSuggestions([])
      })
    return () => { cancelled = true }
  }, [open, isOwner, newGrantee])

  const handleProfileChange = (value: string) => {
    const preset = profileToRights(value as FolderProfile)
    if (preset !== undefined) setRights(preset)
  }

  const toggleRight = (bit: number, checked: boolean) => {
    setRights((prev) => (checked ? prev | bit : prev & ~bit))
  }

  const handleAddGrant = async () => {
    const target = newGrantee.trim().toLowerCase()
    if (!target || !begin()) return
    try {
      await api.setPublicFolderACL(folderId, target, rights, recursive)
      await reloadACL()
      setNewGrantee("")
      setSuggestions([])
      setRights(profileToRights("reviewer") ?? 0x0401)
      setRecursive(false)
      toast.success(t("share.grantAdded"))
      onUpdated?.()
    } catch (err) {
      const msg = err instanceof Error ? err.message : ""
      toast.error(msg.includes("409") ? t("publicFolders.aclLastOwnerError") : t("share.grantFailed"))
    } finally {
      end()
    }
  }

  const handleRemoveGrant = async (grantee: string) => {
    if (!begin()) return
    try {
      await api.deletePublicFolderACL(folderId, grantee)
      setGrants((prev) => prev.filter((g) => g.grantee !== grantee))
      toast.success(t("share.grantRemoved"))
      onUpdated?.()
    } catch (err) {
      const msg = err instanceof Error ? err.message : ""
      toast.error(msg.includes("409") ? t("publicFolders.aclLastOwnerError") : t("share.removeFailed"))
    } finally {
      end()
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("publicFolders.aclDialogTitle")}</DialogTitle>
          <DialogDescription>
            {t("publicFolders.aclDialogDescription", { folder: folderName })}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          {loading ? (
            <div className="flex justify-center py-4">
              <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
            </div>
          ) : grants.length > 0 ? (
            <div className="space-y-2">
              <p className="text-sm font-medium">{t("share.currentGrants")}</p>
              {grants.map((grant) => (
                <div
                  key={`${grant.member_id}-${grant.grantee}`}
                  className="flex items-center justify-between rounded-md border px-3 py-2"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-sm font-medium truncate">
                      {grant.is_default ? t("publicFolders.anyoneOption") : grant.grantee}
                    </span>
                    <Badge variant="secondary" className="text-xs shrink-0">
                      {t(`share.profile.${rightsToProfile(grant.rights)}`)}
                    </Badge>
                  </div>
                  {isOwner && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-destructive hover:text-destructive shrink-0"
                      onClick={() => void handleRemoveGrant(grant.grantee)}
                      disabled={saving}
                      aria-label={t("common.delete")}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  )}
                </div>
              ))}
              <Separator />
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{t("share.noGrants")}</p>
          )}

          {isOwner && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <p className="text-sm font-medium">{t("share.addGrant")}</p>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setNewGrantee("anyone")
                    setSuggestions([])
                  }}
                >
                  <Globe className="mr-1.5 h-3.5 w-3.5" />
                  {t("publicFolders.grantAnyoneShortcut")}
                </Button>
              </div>

              <div className="relative">
                <Input
                  type="text"
                  placeholder={t("publicFolders.granteePlaceholder")}
                  value={newGrantee}
                  onChange={(e) => setNewGrantee(e.target.value)}
                />
                {suggestions.length > 0 && (
                  <div className="mt-1 rounded-md border bg-popover shadow-md divide-y">
                    {suggestions.map((entry) => (
                      <button
                        key={entry.email}
                        type="button"
                        onClick={() => {
                          setNewGrantee(entry.email)
                          setSuggestions([])
                        }}
                        className="w-full px-3 py-1.5 text-left text-xs hover:bg-accent flex items-center justify-between"
                      >
                        <span className="font-medium truncate">{entry.name || entry.email}</span>
                        <span className="text-muted-foreground ml-2 truncate">{entry.email}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">{t("share.profileLabel")}</Label>
                <Select value={profile} onValueChange={handleProfileChange}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {FOLDER_PROFILES.map((p) => (
                      <SelectItem key={p.value} value={p.value}>
                        {t(`share.profile.${p.value}`)}
                      </SelectItem>
                    ))}
                    {profile === "custom" && (
                      <SelectItem value="custom">{t("share.profile.custom")}</SelectItem>
                    )}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-1.5">
                <Label className="text-xs text-muted-foreground">{t("share.customRights")}</Label>
                <div className="grid grid-cols-2 gap-2 rounded-md border p-3">
                  {FOLDER_RIGHTS.map((r) => (
                    <label key={r.key} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        checked={(rights & r.bit) !== 0}
                        onCheckedChange={(c) => toggleRight(r.bit, c === true)}
                      />
                      {t(`share.right.${r.key}`)}
                    </label>
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-between">
                <Label htmlFor="pf-acl-recursive" className="text-sm">
                  {t("share.applyRecursive")}
                </Label>
                <Switch
                  id="pf-acl-recursive"
                  checked={recursive}
                  onCheckedChange={setRecursive}
                />
              </div>

              <Button
                onClick={() => void handleAddGrant()}
                disabled={saving || !newGrantee.trim()}
                className="w-full"
              >
                {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <UserPlus className="mr-2 h-4 w-4" />}
                {t("share.addGrant")}
              </Button>
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
