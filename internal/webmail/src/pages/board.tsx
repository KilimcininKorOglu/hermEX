import { useState, useEffect, useCallback, type DragEvent } from "react"
import { useNavigate } from "react-router-dom"
import { Flag, Kanban, MoreHorizontal, RefreshCw } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Skeleton } from "@/components/ui/skeleton"
import { useI18n } from "@/hooks/useI18n"
import { useMailbox } from "@/contexts/MailboxContext"
import { useMailEvents } from "@/utils/mailEvents"
import { formatWhen } from "@/utils/date"
import api, { type KanbanBoard, type KanbanCard, type KanbanColumn } from "@/utils/api"

const COLUMNS: KanbanColumn[] = ["todo", "waiting", "done"]

function columnTitleKey(col: KanbanColumn): string {
  if (col === "waiting") return "board.colWaiting"
  if (col === "done") return "board.colDone"
  return "board.colTodo"
}

function moveCardLocal(board: KanbanBoard, cardId: string, target: KanbanColumn | "none"): KanbanBoard {
  const next: KanbanBoard = {
    ...board,
    columns: {
      todo: board.columns.todo.filter((c) => c.id !== cardId),
      waiting: board.columns.waiting.filter((c) => c.id !== cardId),
      done: board.columns.done.filter((c) => c.id !== cardId),
    },
  }
  if (target === "none") return next
  const all = [...board.columns.todo, ...board.columns.waiting, ...board.columns.done]
  const found = all.find((c) => c.id === cardId)
  if (!found) return next
  next.columns[target] = [{ ...found, column: target }, ...next.columns[target]]
  return next
}

function isDisabledError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message.toLowerCase() : ""
  return msg.includes("disabled")
}

export function FollowUpBoardPage() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const { currentMailbox } = useMailbox()
  const owner = currentMailbox.type === "shared" ? currentMailbox.owner : undefined

  const [board, setBoard] = useState<KanbanBoard | null>(null)
  const [loading, setLoading] = useState(true)
  const [disabled, setDisabled] = useState(false)
  const [draggingId, setDraggingId] = useState<string | null>(null)
  const [dragOverCol, setDragOverCol] = useState<KanbanColumn | null>(null)

  const loadBoard = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getKanbanBoard(owner)
      setBoard(res)
      setDisabled(false)
    } catch (err) {
      if (isDisabledError(err)) {
        setDisabled(true)
        setBoard(null)
      } else {
        toast.error(t("board.loadFailed"))
      }
    } finally {
      setLoading(false)
    }
  }, [owner, t])

  useEffect(() => {
    void loadBoard()
  }, [loadBoard])

  useMailEvents(() => {
    void loadBoard()
  })

  const moveCard = async (card: KanbanCard, target: KanbanColumn | "none") => {
    if (!board || card.column === target) return
    const prev = board
    setBoard(moveCardLocal(board, card.id, target))
    try {
      await api.moveKanbanCard(card.id, target, owner)
      toast.success(target === "none" ? t("board.removed") : t("board.moved"))
    } catch {
      setBoard(prev)
      toast.error(t("board.moveFailed"))
    }
  }

  const handleDrop = (col: KanbanColumn, e: DragEvent<HTMLDivElement>) => {
    e.preventDefault()
    const id = e.dataTransfer.getData("text/plain") || draggingId
    setDraggingId(null)
    setDragOverCol(null)
    if (!board || !id) return
    const all = [...board.columns.todo, ...board.columns.waiting, ...board.columns.done]
    const card = all.find((c) => c.id === id)
    if (card) void moveCard(card, col)
  }

  const totalCards = board
    ? board.columns.todo.length + board.columns.waiting.length + board.columns.done.length
    : 0

  return (
    <div className="flex h-full flex-col gap-4 overflow-y-auto p-4 md:p-6">
      <PageHeader
        title={t("board.title")}
        actions={
          <Button variant="outline" size="sm" onClick={() => void loadBoard()} disabled={loading}>
            <RefreshCw className="mr-1.5 h-4 w-4" />
            {t("board.refresh")}
          </Button>
        }
      />

      {disabled ? (
        <div className="rounded-lg bg-muted/40 p-6 text-sm text-muted-foreground">
          {t("board.disabledNotice")}
        </div>
      ) : loading && !board ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3" aria-busy="true">
          {COLUMNS.map((col) => (
            <div key={col} className="space-y-3 rounded-lg bg-muted/40 p-3">
              <Skeleton className="h-5 w-24" />
              <Skeleton className="h-20 w-full" />
              <Skeleton className="h-20 w-full" />
            </div>
          ))}
        </div>
      ) : board && totalCards === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-lg bg-muted/40 px-6 py-14 text-center">
          <Kanban className="h-8 w-8 text-muted-foreground" />
          <h2 className="mt-3 text-base font-semibold">{t("board.emptyTitle")}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("board.emptyDesc")}</p>
        </div>
      ) : board ? (
        <>
          {board.truncated && (
            <p className="text-xs text-muted-foreground">{t("board.truncatedNotice")}</p>
          )}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {COLUMNS.map((col) => (
              <BoardColumn
                key={col}
                column={col}
                cards={board.columns[col]}
                activeDrop={dragOverCol === col}
                onDragOver={(e) => {
                  e.preventDefault()
                  setDragOverCol(col)
                }}
                onDragLeave={() => setDragOverCol((cur) => (cur === col ? null : cur))}
                onDrop={(e) => handleDrop(col, e)}
                onDragStart={(id) => setDraggingId(id)}
                onDragEnd={() => {
                  setDraggingId(null)
                  setDragOverCol(null)
                }}
                onOpen={(card) => navigate(`/email/${encodeURIComponent(card.id)}`)}
                onMove={(card, target) => void moveCard(card, target)}
              />
            ))}
          </div>
        </>
      ) : null}
    </div>
  )
}

function BoardColumn({
  column,
  cards,
  activeDrop,
  onDragOver,
  onDragLeave,
  onDrop,
  onDragStart,
  onDragEnd,
  onOpen,
  onMove,
}: {
  column: KanbanColumn
  cards: KanbanCard[]
  activeDrop: boolean
  onDragOver: (e: DragEvent<HTMLDivElement>) => void
  onDragLeave: () => void
  onDrop: (e: DragEvent<HTMLDivElement>) => void
  onDragStart: (id: string) => void
  onDragEnd: () => void
  onOpen: (card: KanbanCard) => void
  onMove: (card: KanbanCard, target: KanbanColumn | "none") => void
}) {
  const { t } = useI18n()
  return (
    <section
      aria-label={t(columnTitleKey(column))}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
      className={`flex min-h-[16rem] flex-col gap-2.5 rounded-lg p-3 transition-colors ${
        activeDrop ? "bg-accent/60" : "bg-muted/40"
      }`}
    >
      <div className="flex items-center justify-between px-1">
        <h2 className="text-sm font-semibold">{t(columnTitleKey(column))}</h2>
        <span className="text-xs text-muted-foreground">{cards.length}</span>
      </div>
      {cards.length === 0 ? (
        <p className="px-1 py-4 text-xs text-muted-foreground">{t("board.emptyColumn")}</p>
      ) : (
        <div className="flex flex-col gap-2">
          {cards.map((card) => (
            <BoardCard
              key={card.id}
              card={card}
              currentColumn={column}
              onDragStart={onDragStart}
              onDragEnd={onDragEnd}
              onOpen={onOpen}
              onMove={onMove}
            />
          ))}
        </div>
      )}
    </section>
  )
}

function BoardCard({
  card,
  currentColumn,
  onDragStart,
  onDragEnd,
  onOpen,
  onMove,
}: {
  card: KanbanCard
  currentColumn: KanbanColumn
  onDragStart: (id: string) => void
  onDragEnd: () => void
  onOpen: (card: KanbanCard) => void
  onMove: (card: KanbanCard, target: KanbanColumn | "none") => void
}) {
  const { t } = useI18n()
  const others = COLUMNS.filter((c) => c !== currentColumn)
  return (
    <article
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData("text/plain", card.id)
        e.dataTransfer.effectAllowed = "move"
        onDragStart(card.id)
      }}
      onDragEnd={onDragEnd}
      className="rounded-lg border bg-card p-3 transition-colors hover:bg-accent/30"
    >
      <div className="flex items-start justify-between gap-2">
        <button
          type="button"
          onClick={() => onOpen(card)}
          className="min-w-0 flex-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <div className={`truncate text-sm ${card.read ? "font-normal" : "font-semibold"}`}>
            {card.subject || t("board.noSubject")}
          </div>
          <div className="mt-0.5 truncate text-xs text-muted-foreground">
            {card.from}
          </div>
        </button>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" className="h-7 w-7 shrink-0" aria-label={t("board.cardActions")}>
              <MoreHorizontal className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {others.map((target) => (
              <DropdownMenuItem key={target} onClick={() => onMove(card, target)}>
                {t(columnTitleKey(target))}
              </DropdownMenuItem>
            ))}
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => onMove(card, "none")}>
              {t("board.removeCard")}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
        {card.followupStatus === 2 && (
          <Flag className="h-3.5 w-3.5 fill-red-500 text-red-500" aria-label={t("board.flagged")} />
        )}
        <span>{formatWhen(card.date, t)}</span>
        {card.followupDue && (
          <Badge variant="secondary">{formatWhen(card.followupDue, t)}</Badge>
        )}
      </div>
    </article>
  )
}
