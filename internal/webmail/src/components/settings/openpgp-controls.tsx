import { useCallback, useEffect, useState } from "react"
import { KeyRound, Trash2 } from "lucide-react"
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
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import { useAuth } from "@/contexts/AuthContext"
import { useI18n } from "@/hooks/useI18n"
import api, { type AutocryptPeer, type OpenPGPKeyInfo, type OpenPGPKeyringEntry } from "@/utils/api"
import { formatDay } from "@/utils/date"
import { inspectOpenPGPPublicKey, isOpenPGPUnlocked, type OpenPGPAlgorithmOption } from "@/utils/openpgp"
import * as openpgpIdentity from "@/utils/openpgpIdentity"

type OpenPGPMode = "browser" | "server"

function downloadArmorFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: "application/pgp-keys" })
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}

async function fetchIdentityView(): Promise<{
  info: OpenPGPKeyInfo | null
  mode: OpenPGPMode | null
  open: boolean
  canUnlock: boolean
}> {
  const res = await api.getOpenPGPKey()
  if ("hasKeys" in res) return { info: null, mode: null, open: false, canUnlock: false }
  const mode: OpenPGPMode = res.mode === "server" ? "server" : "browser"
  if (mode === "server") return { info: res, mode, open: true, canUnlock: false }
  const canUnlock = res.hasVault && (await openpgpIdentity.hasBrowserOpenPGP())
  return { info: res, mode, open: canUnlock && isOpenPGPUnlocked(), canUnlock }
}

function useOpenPGP(userEmail: string) {
  const { t } = useI18n()
  const [keyInfo, setKeyInfo] = useState<OpenPGPKeyInfo | null>(null)
  const [mode, setMode] = useState<OpenPGPMode | null>(null)
  const [unlocked, setUnlocked] = useState(false)
  const [reachable, setReachable] = useState(false)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [revocationBanner, setRevocationBanner] = useState<string | null>(null)
  const [keyring, setKeyring] = useState<OpenPGPKeyringEntry[]>([])
  const [autocryptPeers, setAutocryptPeers] = useState<AutocryptPeer[]>([])

  const applyView = useCallback((info: OpenPGPKeyInfo | null, m: OpenPGPMode | null, open: boolean, canUnlock: boolean) => {
    setKeyInfo(info)
    setMode(info ? m : null)
    setUnlocked(open)
    setReachable(canUnlock)
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const view = await fetchIdentityView()
      applyView(view.info, view.mode, view.open, view.canUnlock)
    } catch {
      applyView(null, null, false, false)
    } finally {
      setLoading(false)
    }
  }, [applyView])

  useEffect(() => {
    void load()
  }, [load])

  const loadKeyring = useCallback(async () => {
    try {
      const res = await api.listOpenPGPKeyring()
      setKeyring(res.keys ?? [])
    } catch {
      setKeyring([])
    }
  }, [])

  const loadAutocryptPeers = useCallback(async () => {
    try {
      const res = await api.listAutocryptPeers()
      setAutocryptPeers(res.peers ?? [])
    } catch {
      setAutocryptPeers([])
    }
  }, [])

  const updateAutocrypt = async (params: { autocryptEnabled?: boolean; preferEncrypt?: "nopreference" | "mutual" }) => {
    setSaving(true)
    try {
      const updated = await api.updateAutocryptSettings(params)
      setKeyInfo(updated)
      toast.success(t("settings.privacy.autocryptSaved"))
    } catch {
      toast.error(t("settings.privacy.autocryptSaveFailed"))
    } finally {
      setSaving(false)
    }
  }

  const removeAutocryptPeer = async (address: string) => {
    try {
      await api.deleteAutocryptPeer(address)
      await loadAutocryptPeers()
      toast.success(t("settings.privacy.autocryptPeerRemoved"))
    } catch {
      toast.error(t("settings.privacy.openpgpDeleteFailed"))
    }
  }

  const generateKey = async (params: {
    algorithm: OpenPGPAlgorithmOption
    expiryDays: number
    target: OpenPGPMode
    passphrase: string
  }): Promise<boolean> => {
    setSaving(true)
    try {
      if (params.target === "server") {
        const res = await api.generateOpenPGPKey({
          name: userEmail.split("@")[0] || "Mail User",
          algorithm: params.algorithm,
          expiryDays: params.expiryDays,
        })
        applyView(res.key, "server", true, false)
        setRevocationBanner(res.revocationCertificate)
      } else {
        const res = await openpgpIdentity.generateBrowserOpenPGPIdentity({
          name: userEmail.split("@")[0] || "Mail User",
          email: userEmail,
          algorithm: params.algorithm,
          passphrase: params.passphrase,
          expiryDays: params.expiryDays,
        })
        applyView(res.info, "browser", true, true)
        setRevocationBanner(res.revocationCertificate)
      }
      toast.success(t("settings.privacy.openpgpGenerated"))
      return true
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.privacy.openpgpGenerateFailed"))
      return false
    } finally {
      setSaving(false)
    }
  }

  const importKey = async (armoredPrivateKey: string, passphrase: string, target: OpenPGPMode): Promise<boolean> => {
    setSaving(true)
    try {
      if (target === "server") {
        const info = await api.uploadServerOpenPGP(armoredPrivateKey, passphrase)
        applyView(info, "server", true, false)
      } else {
        const info = await openpgpIdentity.importBrowserOpenPGPIdentity(armoredPrivateKey, passphrase)
        applyView(info, "browser", true, true)
      }
      setRevocationBanner(null)
      toast.success(t("settings.privacy.openpgpImported"))
      return true
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.privacy.openpgpImportFailed"))
      return false
    } finally {
      setSaving(false)
    }
  }

  const unlock = async (passphrase: string): Promise<boolean> => {
    setSaving(true)
    try {
      await openpgpIdentity.unlockBrowserOpenPGP(passphrase)
      setUnlocked(true)
      toast.success(t("settings.privacy.openpgpUnlocked"))
      return true
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.privacy.openpgpUnlockFailed"))
      return false
    } finally {
      setSaving(false)
    }
  }

  const lock = () => {
    openpgpIdentity.forgetOpenPGPIdentity()
    setUnlocked(false)
  }

  const downloadRevocation = async () => {
    try {
      const res = await api.getOpenPGPRevocation()
      const suffix = keyInfo?.keyId ? keyInfo.keyId.toLowerCase() : "key"
      downloadArmorFile(`openpgp-revocation-${suffix}.asc`, res.revocation)
    } catch {
      toast.error(t("settings.privacy.openpgpGenerateFailed"))
    }
  }

  const downloadPublicKey = () => {
    if (!keyInfo?.publicKey) return
    const suffix = keyInfo.keyId ? keyInfo.keyId.toLowerCase() : "key"
    downloadArmorFile(`openpgp-public-${suffix}.asc`, keyInfo.publicKey)
  }

  const remove = async (): Promise<boolean> => {
    setDeleting(true)
    try {
      await openpgpIdentity.removeOpenPGPIdentity()
      applyView(null, null, false, false)
      setRevocationBanner(null)
      toast.success(t("settings.privacy.openpgpDeleted"))
      return true
    } catch {
      toast.error(t("settings.privacy.openpgpDeleteFailed"))
      return false
    } finally {
      setDeleting(false)
    }
  }

  const addKeyringEntry = async (address: string, armoredPub: string): Promise<boolean> => {
    setSaving(true)
    try {
      await inspectOpenPGPPublicKey(armoredPub)
      await api.putOpenPGPKeyring(address.trim(), armoredPub.trim())
      await loadKeyring()
      toast.success(t("settings.privacy.openpgpKeyringAdded"))
      return true
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.privacy.openpgpKeyringAddFailed"))
      return false
    } finally {
      setSaving(false)
    }
  }

  const removeKeyringEntry = async (address: string) => {
    try {
      await api.deleteOpenPGPKeyring(address)
      await loadKeyring()
      toast.success(t("settings.privacy.openpgpKeyringRemoved"))
    } catch {
      toast.error(t("settings.privacy.openpgpDeleteFailed"))
    }
  }

  return {
    keyInfo,
    mode,
    unlocked,
    reachable,
    loading,
    saving,
    deleting,
    revocationBanner,
    keyring,
    loadKeyring,
    autocryptPeers,
    loadAutocryptPeers,
    updateAutocrypt,
    removeAutocryptPeer,
    generateKey,
    importKey,
    unlock,
    lock,
    downloadPublicKey,
    downloadRevocation,
    remove,
    addKeyringEntry,
    removeKeyringEntry,
  }
}

type OpenPGPState = ReturnType<typeof useOpenPGP>

function openpgpBadgeKey(state: OpenPGPState): string {
  if (state.mode === "server") return "settings.privacy.smimeServerBadge"
  if (!state.reachable) return "settings.privacy.smimeElsewhereBadge"
  return state.unlocked ? "settings.privacy.smimeUnlockedBadge" : "settings.privacy.smimeLockedBadge"
}

function OpenPGPStatus({ state }: { state: OpenPGPState }) {
  const { t } = useI18n()
  if (state.loading) return <p className="text-xs text-muted-foreground mt-1">{t("common.loading")}</p>
  if (!state.keyInfo) return <p className="text-xs text-muted-foreground mt-1">{t("settings.privacy.smimeCertNone").replace("S/MIME", "OpenPGP")}</p>
  return (
    <p className="text-xs text-muted-foreground mt-1 truncate">
      {state.keyInfo.keyId} · {state.keyInfo.algorithm.toUpperCase()} {state.keyInfo.bits}-bit · {t(openpgpBadgeKey(state))}
    </p>
  )
}

function StorageModeChoice({ value, onChange }: { value: OpenPGPMode; onChange: (m: OpenPGPMode) => void }) {
  const { t } = useI18n()
  const choices: { mode: OpenPGPMode; label: string; hint: string }[] = [
    { mode: "browser", label: "settings.privacy.smimeStoreBrowser", hint: "settings.privacy.smimeStoreBrowserHint" },
    { mode: "server", label: "settings.privacy.smimeStoreServer", hint: "settings.privacy.smimeStoreServerHint" },
  ]
  return (
    <div className="space-y-1">
      <Label>{t("settings.privacy.smimeStorageLabel")}</Label>
      <div className="grid grid-cols-2 gap-2">
        {choices.map((c) => (
          <button
            key={c.mode}
            type="button"
            onClick={() => onChange(c.mode)}
            className={`rounded-md border p-2 text-left text-xs ${value === c.mode ? "border-primary bg-primary/5" : "border-input"}`}
          >
            <div className="font-medium">{t(c.label)}</div>
            <div className="text-muted-foreground">{t(c.hint)}</div>
          </button>
        ))}
      </div>
    </div>
  )
}

function KeyDetails({ info, onDownloadPub, onDownloadRev }: { info: OpenPGPKeyInfo; onDownloadPub: () => void; onDownloadRev: () => void }) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border bg-muted/50 p-4 space-y-3">
      <div className="grid grid-cols-[110px_1fr] gap-1 text-sm">
        <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpKeyId")}:</span>
        <span className="font-mono text-xs">{info.keyId}</span>
        <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpAlgorithm")}:</span>
        <span>{info.algorithm} ({info.bits}-bit)</span>
        <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpUserIds")}:</span>
        <span className="break-all">{info.userIds.join(", ")}</span>
        <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpExpiresAt")}:</span>
        <span>{info.expiresAt ? formatDay(info.expiresAt) : t("settings.privacy.openpgpNever")}</span>
        <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpFingerprint")}:</span>
        <span className="font-mono text-xs break-all">{info.fingerprint}</span>
        {info.wkdUrl && (
          <>
            <span className="text-muted-foreground font-medium">{t("settings.privacy.openpgpWkdUrl")}:</span>
            <span className="font-mono text-xs break-all">{info.wkdUrl}</span>
          </>
        )}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onDownloadPub}>{t("settings.privacy.openpgpDownloadPublic")}</Button>
        {info.hasRevocation && (
          <Button type="button" variant="outline" size="sm" onClick={onDownloadRev}>{t("settings.privacy.openpgpDownloadRevocation")}</Button>
        )}
      </div>
    </div>
  )
}

function GenerateDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  const [algorithm, setAlgorithm] = useState<OpenPGPAlgorithmOption>("curve25519")
  const [expiryDays, setExpiryDays] = useState("730")
  const [target, setTarget] = useState<OpenPGPMode>("browser")
  const [passphrase, setPassphrase] = useState("")

  const close = () => {
    onOpenChange(false)
    setPassphrase("")
  }
  const canSubmit = !state.saving && (target === "server" || passphrase.length >= 6)

  const submit = async () => {
    if (!canSubmit) return
    const days = Number.parseInt(expiryDays, 10)
    const ok = await state.generateKey({
      algorithm,
      expiryDays: Number.isFinite(days) && days >= 0 ? days : 0,
      target,
      passphrase,
    })
    if (ok) close()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.openpgpGenerateTitle")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.openpgpGenerateDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <StorageModeChoice value={target} onChange={setTarget} />
          <div className="space-y-1">
            <Label>{t("settings.privacy.openpgpAlgorithm")}</Label>
            <div className="grid grid-cols-2 gap-2">
              {(["curve25519", "rsa4096"] as OpenPGPAlgorithmOption[]).map((alg) => (
                <button
                  key={alg}
                  type="button"
                  onClick={() => setAlgorithm(alg)}
                  className={`rounded-md border p-2 text-left text-xs ${algorithm === alg ? "border-primary bg-primary/5" : "border-input"}`}
                >
                  {t(alg === "curve25519" ? "settings.privacy.openpgpCurve25519" : "settings.privacy.openpgpRSA4096")}
                </button>
              ))}
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="openpgp-expiry">{t("settings.privacy.openpgpExpiryDays")}</Label>
            <Input id="openpgp-expiry" type="number" min={0} max={36500} value={expiryDays} onChange={(e) => setExpiryDays(e.target.value)} />
          </div>
          {target === "browser" && (
            <div className="space-y-1">
              <Label htmlFor="openpgp-gen-pass">{t("settings.privacy.openpgpPassphrase")}</Label>
              <Input
                id="openpgp-gen-pass"
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder={t("settings.privacy.openpgpPassphrasePlaceholder")}
              />
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={close} disabled={state.saving}>{t("common.cancel")}</Button>
          <Button onClick={() => void submit()} disabled={!canSubmit}>
            {state.saving ? t("settings.privacy.openpgpGenerating") : t("settings.privacy.openpgpGenerate")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function ImportDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  const [target, setTarget] = useState<OpenPGPMode>("browser")
  const [armorText, setArmorText] = useState("")
  const [passphrase, setPassphrase] = useState("")

  const close = () => {
    onOpenChange(false)
    setArmorText("")
    setPassphrase("")
  }

  const onFilePick = async (file: File | null) => {
    if (!file) return
    setArmorText(await file.text())
  }

  const submit = async () => {
    if (!armorText.trim() || !passphrase) return
    if (await state.importKey(armorText, passphrase, target)) close()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.openpgpImportTitle")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.openpgpImportDesc")}</DialogDescription>
        </DialogHeader>
        {state.keyInfo && (
          <KeyDetails
            info={state.keyInfo}
            onDownloadPub={state.downloadPublicKey}
            onDownloadRev={() => void state.downloadRevocation()}
          />
        )}
        <div className="space-y-3">
          <StorageModeChoice value={target} onChange={setTarget} />
          <div className="space-y-1">
            <Label htmlFor="openpgp-asc-file">{t("settings.privacy.openpgpPrivateKeyFile")}</Label>
            <Input id="openpgp-asc-file" type="file" accept=".asc,.pgp,.gpg,.txt" onChange={(e) => void onFilePick(e.target.files?.[0] ?? null)} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="openpgp-asc-paste">{t("settings.privacy.openpgpPrivateKeyPaste")}</Label>
            <Textarea
              id="openpgp-asc-paste"
              rows={5}
              className="font-mono text-xs"
              value={armorText}
              onChange={(e) => setArmorText(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="openpgp-import-pass">{t("settings.privacy.openpgpPassphrase")}</Label>
            <Input
              id="openpgp-import-pass"
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={t("settings.privacy.openpgpImportPassphrasePlaceholder")}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={close} disabled={state.saving}>{t("common.cancel")}</Button>
          <Button onClick={() => void submit()} disabled={state.saving || !armorText.trim() || !passphrase}>
            {state.saving ? t("common.saving") : t("settings.privacy.openpgpImport")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function UnlockDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  const [passphrase, setPassphrase] = useState("")
  const close = () => {
    onOpenChange(false)
    setPassphrase("")
  }
  const submit = async () => {
    if (!passphrase) return
    if (await state.unlock(passphrase)) close()
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.openpgpUnlock")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.openpgpUnlockDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-1">
          <Label htmlFor="openpgp-unlock-pass">{t("settings.privacy.openpgpPassphrase")}</Label>
          <Input
            id="openpgp-unlock-pass"
            type="password"
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void submit() }}
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={close} disabled={state.saving}>{t("common.cancel")}</Button>
          <Button onClick={() => void submit()} disabled={state.saving || !passphrase}>{t("settings.privacy.openpgpUnlock")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function DeleteDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  const submit = async () => {
    if (await state.remove()) onOpenChange(false)
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.openpgpDelete")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.openpgpDeleteConfirm")}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={state.deleting}>{t("common.cancel")}</Button>
          <Button variant="destructive" onClick={() => void submit()} disabled={state.deleting}>
            {state.deleting ? t("common.deleting") : t("settings.privacy.openpgpDelete")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function KeyringDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  const [address, setAddress] = useState("")
  const [pubArmor, setPubArmor] = useState("")

  useEffect(() => {
    if (open) void state.loadKeyring()
  }, [open, state.loadKeyring])

  const submit = async () => {
    if (!address.trim() || !pubArmor.trim()) return
    if (await state.addKeyringEntry(address, pubArmor)) {
      setAddress("")
      setPubArmor("")
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.openpgpKeyringTitle")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.openpgpKeyringDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          {state.keyring.length === 0 ? (
            <p className="text-xs text-muted-foreground">{t("settings.privacy.openpgpKeyringEmpty")}</p>
          ) : (
            <div className="space-y-2 max-h-48 overflow-y-auto">
              {state.keyring.map((entry) => (
                <div key={entry.address} className="flex items-center justify-between rounded border px-3 py-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium truncate">{entry.address}</div>
                    <div className="font-mono text-[11px] text-muted-foreground truncate">{entry.info.fingerprint}</div>
                  </div>
                  <Button type="button" variant="ghost" size="icon" onClick={() => void state.removeKeyringEntry(entry.address)}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          )}
          <div className="space-y-1">
            <Label htmlFor="keyring-addr">{t("settings.privacy.openpgpKeyringAddress")}</Label>
            <Input id="keyring-addr" type="email" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="contact@example.com" />
          </div>
          <div className="space-y-1">
            <Label htmlFor="keyring-pub">{t("settings.privacy.openpgpKeyringArmor")}</Label>
            <Textarea id="keyring-pub" rows={4} className="font-mono text-xs" value={pubArmor} onChange={(e) => setPubArmor(e.target.value)} />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.close")}</Button>
          <Button onClick={() => void submit()} disabled={state.saving || !address.trim() || !pubArmor.trim()}>
            {t("settings.privacy.openpgpKeyringAdd")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type OpenPGPDialog = "generate" | "import" | "unlock" | "delete" | "keyring" | "autocrypt" | null

function AutocryptPeersDialog({ state, open, onOpenChange }: { state: OpenPGPState; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useI18n()
  useEffect(() => {
    if (open) void state.loadAutocryptPeers()
  }, [open, state.loadAutocryptPeers])

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("settings.privacy.autocryptPeersTitle")}</DialogTitle>
          <DialogDescription>{t("settings.privacy.autocryptPeersDesc")}</DialogDescription>
        </DialogHeader>
        {state.autocryptPeers.length === 0 ? (
          <p className="text-xs text-muted-foreground">{t("settings.privacy.autocryptPeersEmpty")}</p>
        ) : (
          <div className="space-y-2 max-h-64 overflow-y-auto">
            {state.autocryptPeers.map((peer) => (
              <div key={peer.addr} className="flex items-center justify-between rounded border px-3 py-2 text-xs">
                <div className="min-w-0">
                  <div className="font-medium truncate">{peer.addr}</div>
                  <div className="text-muted-foreground truncate">
                    {peer.preferEncrypt === "mutual" ? t("settings.privacy.autocryptMutual") : t("settings.privacy.autocryptNoPref")}
                    {peer.hasDirectKey ? " · direct" : ""}
                    {peer.hasGossipKey ? " · gossip" : ""}
                  </div>
                  {peer.fingerprint && <div className="font-mono text-[11px] text-muted-foreground truncate">{peer.fingerprint}</div>}
                </div>
                <Button type="button" variant="ghost" size="icon" onClick={() => void state.removeAutocryptPeer(peer.addr)}>
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.close")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function AutocryptSettingsRow({ state }: { state: OpenPGPState }) {
  const { t } = useI18n()
  if (!state.keyInfo) return null
  const enabled = state.keyInfo.autocryptEnabled !== false
  const pref = state.keyInfo.preferEncrypt === "mutual" ? "mutual" : "nopreference"
  return (
    <div className="mt-2 flex flex-wrap items-center gap-3 text-xs">
      <label className="flex items-center gap-1.5">
        <input
          type="checkbox"
          checked={enabled}
          disabled={state.saving}
          onChange={(e) => void state.updateAutocrypt({ autocryptEnabled: e.target.checked })}
        />
        <span>{t("settings.privacy.autocryptEnabled")}</span>
      </label>
      <label className="flex items-center gap-1.5">
        <span className="text-muted-foreground">{t("settings.privacy.autocryptPreferLabel")}</span>
        <select
          className="rounded border bg-background px-1.5 py-0.5 text-xs"
          value={pref}
          disabled={state.saving || !enabled}
          onChange={(e) => void state.updateAutocrypt({ preferEncrypt: e.target.value === "mutual" ? "mutual" : "nopreference" })}
        >
          <option value="nopreference">{t("settings.privacy.autocryptNoPref")}</option>
          <option value="mutual">{t("settings.privacy.autocryptMutual")}</option>
        </select>
      </label>
    </div>
  )
}

function OpenPGPActions({ state, onOpen }: { state: OpenPGPState; onOpen: (d: OpenPGPDialog) => void }) {
  const { t } = useI18n()
  const locked = state.keyInfo !== null && state.reachable && !state.unlocked
  return (
    <div className="flex flex-wrap items-center gap-2 ml-4">
      <Button variant="outline" size="sm" onClick={() => onOpen("autocrypt")}>{t("settings.privacy.autocryptPeersButton")}</Button>
      <Button variant="outline" size="sm" onClick={() => onOpen("keyring")}>{t("settings.privacy.openpgpKeyring")}</Button>
      {locked && <Button variant="outline" size="sm" onClick={() => onOpen("unlock")}>{t("settings.privacy.openpgpUnlock")}</Button>}
      {state.mode === "browser" && state.unlocked && (
        <Button variant="outline" size="sm" onClick={state.lock}>{t("settings.privacy.openpgpLock")}</Button>
      )}
      {state.keyInfo && <Button variant="outline" size="sm" onClick={() => onOpen("delete")}>{t("settings.privacy.openpgpDelete")}</Button>}
      <Button variant="outline" size="sm" onClick={() => onOpen("import")}>
        {state.keyInfo ? t("settings.privacy.openpgpView") : t("settings.privacy.openpgpImport")}
      </Button>
      <Button variant={state.keyInfo ? "outline" : "default"} size="sm" onClick={() => onOpen("generate")}>
        {t("settings.privacy.openpgpGenerate")}
      </Button>
    </div>
  )
}

export function OpenPGPControls() {
  const { t } = useI18n()
  const { user } = useAuth()
  const state = useOpenPGP(user?.email ?? "")
  const [dialog, setDialog] = useState<OpenPGPDialog>(null)
  const openChange = (d: OpenPGPDialog) => (open: boolean) => setDialog(open ? d : null)

  return (
    <>
      <div className="flex items-center justify-between py-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-muted-foreground shrink-0" />
            <span className="text-sm font-medium">{t("settings.privacy.openpgpTitle")}</span>
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">{t("settings.privacy.openpgpDescription")}</p>
          <OpenPGPStatus state={state} />
          <AutocryptSettingsRow state={state} />
          {state.revocationBanner && (
            <div className="mt-2 flex flex-wrap items-center gap-2 rounded border bg-amber-50 dark:bg-amber-950/30 px-2.5 py-1.5 text-xs">
              <span>{t("settings.privacy.openpgpRevocationReminder")}</span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => downloadArmorFile("openpgp-revocation.asc", state.revocationBanner ?? "")}
              >
                {t("settings.privacy.openpgpDownloadRevocation")}
              </Button>
            </div>
          )}
        </div>
        <OpenPGPActions state={state} onOpen={setDialog} />
      </div>
      <GenerateDialog state={state} open={dialog === "generate"} onOpenChange={openChange("generate")} />
      <ImportDialog state={state} open={dialog === "import"} onOpenChange={openChange("import")} />
      <UnlockDialog state={state} open={dialog === "unlock"} onOpenChange={openChange("unlock")} />
      <DeleteDialog state={state} open={dialog === "delete"} onOpenChange={openChange("delete")} />
      <KeyringDialog state={state} open={dialog === "keyring"} onOpenChange={openChange("keyring")} />
      <AutocryptPeersDialog state={state} open={dialog === "autocrypt"} onOpenChange={openChange("autocrypt")} />
    </>
  )
}
