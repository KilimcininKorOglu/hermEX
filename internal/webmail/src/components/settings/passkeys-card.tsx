import { useCallback, useEffect, useState } from "react"
import { Fingerprint, Pencil, RefreshCw, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { useI18n } from "@/hooks/useI18n"
import { formatWhen } from "@/utils/date"
import { createPasskeyCredential, isWebAuthnSupported } from "@/utils/webauthn"
import api, { type WebAuthnCredentialInfo } from "@/utils/api"

function formatCredentialUsage(lastUsedAt: number, t: (k: string, p?: Record<string, string>) => string): string {
  return lastUsedAt > 0 ? t("settings.passkeys.lastUsed", { when: formatWhen(lastUsedAt * 1000, t) }) : t("settings.passkeys.neverUsed")
}

function credentialBadgeKey(cred: WebAuthnCredentialInfo): string {
  return cred.backupState || cred.backupEligible ? "settings.passkeys.syncedBadge" : "settings.passkeys.hardwareBadge"
}

function PasskeyRow({
  cred,
  busy,
  onRename,
  onDelete,
}: {
  cred: WebAuthnCredentialInfo
  busy: boolean
  onRename: (cred: WebAuthnCredentialInfo) => void
  onDelete: (cred: WebAuthnCredentialInfo) => void
}) {
  const { t } = useI18n()
  return (
    <li className="flex items-center justify-between gap-3 px-4 py-2.5">
      <div>
        <div className="flex items-center gap-2">
          <p className="text-sm font-medium">{cred.name}</p>
          <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{t(credentialBadgeKey(cred))}</span>
        </div>
        <p className="text-xs text-muted-foreground">{formatCredentialUsage(cred.lastUsedAt, t)}</p>
      </div>
      <div className="flex items-center gap-1">
        <Button variant="ghost" size="icon" aria-label={t("settings.passkeys.rename")} onClick={() => onRename(cred)} disabled={busy}>
          <Pencil className="h-4 w-4" />
        </Button>
        <Button variant="ghost" size="icon" aria-label={t("settings.passkeys.delete")} onClick={() => onDelete(cred)} disabled={busy}>
          <Trash2 className="h-4 w-4" />
        </Button>
      </div>
    </li>
  )
}

function PasskeysHeader({
  anySecondFactor,
  recoveryRemaining,
  busy,
  supported,
  onOpenRegen,
  onOpenAdd,
}: {
  anySecondFactor: boolean
  recoveryRemaining: number
  busy: boolean
  supported: boolean
  onOpenRegen: () => void
  onOpenAdd: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex items-center gap-4">
        <div className="rounded-full bg-primary/10 p-2">
          <Fingerprint className="h-5 w-5 text-primary" />
        </div>
        <div>
          <h3 className="font-semibold">{t("settings.passkeys.title")}</h3>
          <p className="text-sm text-muted-foreground">
            {anySecondFactor
              ? t("settings.passkeys.activeDescription", { count: String(recoveryRemaining) })
              : t("settings.passkeys.description")}
          </p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {anySecondFactor && (
          <Button variant="outline" onClick={onOpenRegen} disabled={busy}>
            <RefreshCw className="mr-1.5 h-4 w-4" />
            {t("settings.passkeys.regenerateCodes")}
          </Button>
        )}
        <Button variant="outline" onClick={onOpenAdd} disabled={busy || !supported}>
          {t("settings.passkeys.add")}
        </Button>
      </div>
    </div>
  )
}

function RecoveryCodesDialog({
  codes,
  onClose,
}: {
  codes: string[]
  onClose: () => void
}) {
  const { t } = useI18n()
  return (
    <Dialog open={codes.length > 0} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("settings.twoFactor.recoveryTitle")}</DialogTitle>
          <DialogDescription>{t("settings.twoFactor.recoveryDescription")}</DialogDescription>
        </DialogHeader>
        <div className="grid grid-cols-2 gap-2">
          {codes.map((c) => (
            <code key={c} className="select-all rounded bg-muted px-2 py-1 text-center text-sm">
              {c}
            </code>
          ))}
        </div>
        <DialogFooter>
          <Button onClick={onClose}>{t("settings.twoFactor.savedThem")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// PasskeysCard manages FIDO2 passkeys and hardware security keys plus shared
// recovery codes under Settings.
export function PasskeysCard() {
  const { t } = useI18n()
  const [credentials, setCredentials] = useState<WebAuthnCredentialInfo[]>([])
  const [totpEnabled, setTotpEnabled] = useState(false)
  const [recoveryRemaining, setRecoveryRemaining] = useState(0)
  const [addOpen, setAddOpen] = useState(false)
  const [name, setName] = useState("")
  const [password, setPassword] = useState("")
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [renameTarget, setRenameTarget] = useState<WebAuthnCredentialInfo | null>(null)
  const [renameValue, setRenameValue] = useState("")
  const [deleteTarget, setDeleteTarget] = useState<WebAuthnCredentialInfo | null>(null)
  const [deletePassword, setDeletePassword] = useState("")
  const [regenOpen, setRegenOpen] = useState(false)
  const [regenPassword, setRegenPassword] = useState("")
  const [busy, setBusy] = useState(false)

  const supported = isWebAuthnSupported()

  const load = useCallback(async () => {
    try {
      const res = await api.listWebAuthn()
      setCredentials(res.credentials ?? [])
      setTotpEnabled(Boolean(res.totpEnabled))
      setRecoveryRemaining(res.recoveryRemaining ?? 0)
    } catch {
      setCredentials([])
    }
  }, [])

  useEffect(() => {
    void load()
    const onChanged = () => void load()
    window.addEventListener("hermex:2fa-changed", onChanged)
    return () => window.removeEventListener("hermex:2fa-changed", onChanged)
  }, [load])

  const notify2FAChanged = () => {
    window.dispatchEvent(new Event("hermex:2fa-changed"))
  }

  const registerPasskey = async () => {
    if (busy || !supported) return
    setBusy(true)
    try {
      const begin = await api.beginWebAuthnRegister(password)
      const attestation = await createPasskeyCredential(begin.publicKey)
      const res = await api.finishWebAuthnRegister(begin.challengeId, name.trim(), attestation)
      setAddOpen(false)
      setName("")
      setPassword("")
      if (res.recoveryCodes && res.recoveryCodes.length > 0) {
        setRecoveryCodes(res.recoveryCodes)
      } else {
        toast.success(t("settings.passkeys.added"))
      }
      await load()
      notify2FAChanged()
    } catch {
      toast.error(t("settings.passkeys.addFailed"))
    } finally {
      setBusy(false)
    }
  }

  const submitRename = async () => {
    if (busy || !renameTarget) return
    setBusy(true)
    try {
      await api.renameWebAuthn(renameTarget.id, renameValue.trim())
      setRenameTarget(null)
      toast.success(t("settings.passkeys.renamed"))
      await load()
    } catch {
      toast.error(t("settings.passkeys.renameFailed"))
    } finally {
      setBusy(false)
    }
  }

  const submitDelete = async () => {
    if (busy || !deleteTarget) return
    setBusy(true)
    try {
      await api.deleteWebAuthn(deleteTarget.id, deletePassword)
      setDeleteTarget(null)
      setDeletePassword("")
      toast.success(t("settings.passkeys.deleted"))
      await load()
      notify2FAChanged()
    } catch {
      toast.error(t("settings.passkeys.deleteFailed"))
    } finally {
      setBusy(false)
    }
  }

  const submitRegenerate = async () => {
    if (busy) return
    setBusy(true)
    try {
      const res = await api.regenerateRecoveryCodes(regenPassword)
      setRegenOpen(false)
      setRegenPassword("")
      setRecoveryCodes(res.recoveryCodes)
      await load()
      notify2FAChanged()
    } catch {
      toast.error(t("settings.passkeys.regenFailed"))
    } finally {
      setBusy(false)
    }
  }

  const anySecondFactor = totpEnabled || credentials.length > 0

  return (
    <div className="rounded-lg border bg-card p-6">
      <PasskeysHeader
        anySecondFactor={anySecondFactor}
        recoveryRemaining={recoveryRemaining}
        busy={busy}
        supported={supported}
        onOpenRegen={() => setRegenOpen(true)}
        onOpenAdd={() => setAddOpen(true)}
      />

      {!supported && <p className="mt-3 text-xs text-muted-foreground">{t("settings.passkeys.unsupported")}</p>}

      {credentials.length > 0 && (
        <ul className="mt-4 divide-y rounded-lg border">
          {credentials.map((cred) => (
            <PasskeyRow
              key={cred.id}
              cred={cred}
              busy={busy}
              onRename={(c) => { setRenameTarget(c); setRenameValue(c.name) }}
              onDelete={(c) => { setDeleteTarget(c); setDeletePassword("") }}
            />
          ))}
        </ul>
      )}

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("settings.passkeys.addTitle")}</DialogTitle>
            <DialogDescription>{t("settings.passkeys.addDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1.5">
              <label className="text-sm font-medium" htmlFor="pk-name">
                {t("settings.passkeys.nameLabel")}
              </label>
              <input
                id="pk-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("settings.passkeys.namePlaceholder")}
                className="w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-primary/20"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-sm font-medium" htmlFor="pk-password">
                {t("settings.passkeys.passwordLabel")}
              </label>
              <input
                id="pk-password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-primary/20"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={() => void registerPasskey()} disabled={busy || !password}>
              {t("settings.passkeys.continue")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={renameTarget !== null} onOpenChange={(open) => !open && setRenameTarget(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("settings.passkeys.renameTitle")}</DialogTitle>
            <DialogDescription>{t("settings.passkeys.renameDescription")}</DialogDescription>
          </DialogHeader>
          <input
            value={renameValue}
            onChange={(e) => setRenameValue(e.target.value)}
            className="w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-primary/20"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRenameTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={() => void submitRename()} disabled={busy || !renameValue.trim()}>
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={deleteTarget !== null} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("settings.passkeys.deleteTitle")}</DialogTitle>
            <DialogDescription>
              {t("settings.passkeys.deleteDescription", { name: deleteTarget?.name ?? "" })}
            </DialogDescription>
          </DialogHeader>
          <input
            type="password"
            autoComplete="current-password"
            value={deletePassword}
            onChange={(e) => setDeletePassword(e.target.value)}
            className="w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-primary/20"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button variant="destructive" onClick={() => void submitDelete()} disabled={busy || !deletePassword}>
              {t("settings.passkeys.delete")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={regenOpen} onOpenChange={setRegenOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("settings.passkeys.regenTitle")}</DialogTitle>
            <DialogDescription>{t("settings.passkeys.regenDescription")}</DialogDescription>
          </DialogHeader>
          <input
            type="password"
            autoComplete="current-password"
            value={regenPassword}
            onChange={(e) => setRegenPassword(e.target.value)}
            className="w-full rounded-lg border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-primary/20"
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRegenOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button onClick={() => void submitRegenerate()} disabled={busy || !regenPassword}>
              {t("settings.passkeys.regenerateCodes")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <RecoveryCodesDialog codes={recoveryCodes} onClose={() => setRecoveryCodes([])} />
    </div>
  )
}
