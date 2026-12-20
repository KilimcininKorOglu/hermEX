import { useEffect, useState } from "react"
import { Coffee, Laptop, Plus, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type CateringCatalogItem, type Room } from "@/utils/api"

export interface PendingRoomService {
  requestType: "catering" | "equipment"
  cateringItemId?: number
  equipmentEmail?: string
  itemName: string
  quantity: number
  notes: string
}

export function RoomServicePicker({
  selectedRooms,
  items,
  onChange,
}: {
  selectedRooms: Room[]
  items: PendingRoomService[]
  onChange: (next: PendingRoomService[]) => void
}) {
  const { t } = useI18n()
  const [catalog, setCatalog] = useState<CateringCatalogItem[]>([])
  const [catEnabled, setCatEnabled] = useState(true)
  const [pickItem, setPickItem] = useState("")
  const [qty, setQty] = useState("1")
  const [notes, setNotes] = useState("")

  useEffect(() => {
    if (selectedRooms.length === 0) return
    let active = true
    api.getCateringCatalog()
      .then((res) => {
        if (!active) return
        setCatalog(res.items ?? [])
        setCatEnabled(res.enabled !== false)
      })
      .catch(() => {
        if (active) setCatalog([])
      })
    return () => { active = false }
  }, [selectedRooms.length])

  if (selectedRooms.length === 0) return null

  const linkedEquip = Array.from(
    new Set(selectedRooms.flatMap((r) => r.linkedEquipment ?? []))
  )
  const amenities = Array.from(
    new Set(selectedRooms.flatMap((r) => r.amenities ?? []))
  )

  const addCatering = () => {
    const found = catalog.find((c) => String(c.id) === pickItem)
    if (!found) return
    onChange([
      ...items,
      {
        requestType: "catering",
        cateringItemId: found.id,
        itemName: found.name,
        quantity: Math.max(1, Number.parseInt(qty, 10) || 1),
        notes: notes.trim(),
      },
    ])
    setPickItem("")
    setQty("1")
    setNotes("")
  }

  const toggleEquipment = (email: string) => {
    const exists = items.some((i) => i.requestType === "equipment" && i.equipmentEmail === email)
    if (exists) {
      onChange(items.filter((i) => !(i.requestType === "equipment" && i.equipmentEmail === email)))
      return
    }
    onChange([
      ...items,
      { requestType: "equipment", equipmentEmail: email, itemName: email, quantity: 1, notes: "" },
    ])
  }

  return (
    <div className="space-y-3 rounded-lg border bg-muted/30 p-3">
      {amenities.length > 0 && (
        <div className="text-xs text-muted-foreground">
          {t("roomKiosk.amenitiesLabel")}: {amenities.join(", ")}
        </div>
      )}

      {linkedEquip.length > 0 && (
        <div className="space-y-1.5">
          <Label className="flex items-center gap-1.5 text-xs">
            <Laptop className="h-3.5 w-3.5" />
            {t("roomKiosk.linkedEquipmentLabel")}
          </Label>
          <div className="flex flex-wrap gap-1.5">
            {linkedEquip.map((eq) => {
              const active = items.some((i) => i.requestType === "equipment" && i.equipmentEmail === eq)
              return (
                <Button key={eq} type="button" size="sm" variant={active ? "default" : "outline"} onClick={() => toggleEquipment(eq)}>
                  {eq}
                </Button>
              )
            })}
          </div>
        </div>
      )}

      {catEnabled && catalog.length > 0 && (
        <div className="space-y-2">
          <Label className="flex items-center gap-1.5 text-xs">
            <Coffee className="h-3.5 w-3.5" />
            {t("roomKiosk.cateringLabel")}
          </Label>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
            <select
              value={pickItem}
              onChange={(e) => setPickItem(e.target.value)}
              className="rounded-md border bg-background px-2 py-1.5 text-xs sm:col-span-2"
            >
              <option value="">{t("roomKiosk.selectCatering")}</option>
              {catalog.map((c) => (
                <option key={c.id} value={String(c.id)}>{c.name} ({c.unit})</option>
              ))}
            </select>
            <Input type="number" min={1} value={qty} onChange={(e) => setQty(e.target.value)} className="h-8 text-xs" />
            <Button type="button" size="sm" disabled={!pickItem} onClick={addCatering}>
              <Plus className="mr-1 h-3.5 w-3.5" />
              {t("roomKiosk.addService")}
            </Button>
          </div>
          <Input
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder={t("roomKiosk.notesPlaceholder")}
            className="h-8 text-xs"
          />
        </div>
      )}

      {items.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {items.map((it, idx) => (
            <span key={`${it.itemName}-${idx}`} className="inline-flex items-center gap-1 rounded-md bg-secondary px-2 py-0.5 text-xs">
              {it.itemName} x{it.quantity}
              <button
                type="button"
                aria-label={t("common.remove")}
                onClick={() => onChange(items.filter((_, i) => i !== idx))}
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
