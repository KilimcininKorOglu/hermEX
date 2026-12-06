import { useCallback, useEffect, useState } from "react"
import { ShieldCheck, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import { formatWhen } from "@/utils/date"
import api, { type OAuthGrantEntry } from "@/utils/api"

// OAuthGrantsCard lists active OAuth2 connected applications authorized by the
// signed-in account and lets the user revoke any grant individually.
export function OAuthGrantsCard() {
  const { t } = useI18n()
  const [grants, setGrants] = useState<OAuthGrantEntry[]>([])
  const [busyID, setBusyID] = useState<number | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await api.listOAuthGrants()
      setGrants(res?.grants ?? [])
    } catch {
      setGrants([])
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const revoke = async (id: number) => {
    if (busyID !== null) return
    setBusyID(id)
    try {
      await api.revokeOAuthGrant(id)
      toast.success(t("settings.oauthGrants.revoked"))
      await load()
    } catch {
      toast.error(t("settings.oauthGrants.revokeFailed"))
    } finally {
      setBusyID(null)
    }
  }

  return (
    <div className="rounded-lg border bg-card p-6">
      <div className="flex items-center gap-4">
        <div className="rounded-full bg-primary/10 p-2">
          <ShieldCheck className="h-5 w-5 text-primary" />
        </div>
        <div>
          <h3 className="font-semibold">{t("settings.oauthGrants.title")}</h3>
          <p className="text-sm text-muted-foreground">{t("settings.oauthGrants.description")}</p>
        </div>
      </div>

      {grants.length === 0 ? (
        <p className="mt-4 text-sm text-muted-foreground">{t("settings.oauthGrants.empty")}</p>
      ) : (
        <ul className="mt-4 divide-y rounded-lg border">
          {grants.map((g) => (
            <li key={g.id} className="flex items-center justify-between gap-4 px-4 py-3 text-sm">
              <div>
                <div className="font-medium">{g.client_name || g.client_id}</div>
                <div className="text-muted-foreground">
                  {g.scopes} &middot;{" "}
                  {g.last_used_at
                    ? t("settings.oauthGrants.lastUsed", {
                        when: formatWhen(new Date(g.last_used_at * 1000).toISOString(), t),
                      })
                    : t("settings.oauthGrants.neverUsed")}
                </div>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                disabled={busyID === g.id}
                onClick={() => void revoke(g.id)}
                aria-label={t("settings.oauthGrants.revoke")}
              >
                <Trash2 className="h-4 w-4 text-destructive" />
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
