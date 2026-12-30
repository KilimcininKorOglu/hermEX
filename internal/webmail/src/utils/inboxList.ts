import { cn } from "@/lib/utils"
import { getShortcutMode, type ShortcutMode, type ShortcutProfile } from "@/utils/shortcutMode"

export type ViewMode = "list" | "compact"

// formatSize renders a message size as a compact human-readable string
// (reference the mail-list Size column). Bytes below 1 KB show as "< 1 KB".
export function formatSize(bytes: number): string {
  if (!bytes || bytes < 1024) return "< 1 KB"
  const kb = bytes / 1024
  // Compare the printed value: 1023.6 KB would print as "1024 KB".
  if (Math.round(kb) < 1024) return `${Math.round(kb)} KB`
  return `${(kb / 1024).toFixed(1)} MB`
}

// rowTone returns a message row's background classes. A follow-up flag tints the
// whole row, not just the small glyph in the flag column: that column can be
// switched off, and even with it on a flagged mail is easy to miss in a full
// list. The tint has to survive hover and selection, so the flagged row carries
// its own hover and selected shades rather than falling through to the accent
// ones, which would replace it on the first mouseover.
export function rowTone(opts: {
  read: boolean
  flagged: boolean
  viewMode: ViewMode
  selected: boolean
  previewed: boolean
}): string {
  const { read, flagged, viewMode, selected, previewed } = opts
  if (flagged) {
    return selected || previewed
      ? "bg-amber-200/70 hover:bg-amber-200 dark:bg-amber-900/50 dark:hover:bg-amber-900/70"
      : "bg-amber-100/70 hover:bg-amber-100 dark:bg-amber-950/40 dark:hover:bg-amber-950/60"
  }
  return cn(
    "hover:bg-accent/50",
    !read && viewMode === "list" && "bg-accent/5",
    selected && "bg-primary/5",
    previewed && "bg-primary/10"
  )
}

// listKeysActive reports whether a keydown may drive the message list: list
// shortcuts are on, the key is not typed into a field, and no modifier is held.
export function listKeysActive(e: KeyboardEvent): boolean {
  if (getShortcutMode() === "off") return false
  const el = e.target as HTMLElement | null
  if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)) return false
  return !(e.metaKey || e.ctrlKey || e.altKey)
}

export type ListShortcutAction =
  | { type: "next" | "prev" | "top" | "bottom" | "open" | "select" | "archive" | "delete" | "markRead" | "markUnread" | "star" | "senderCleanup" }
  | { type: "chord"; chord: "g" | "d" | "e" }

// nextListIndex returns the row a j/k (or arrow) key moves the selection to,
// or null for any other key. With no selection both keys pick the first row.
export function nextListIndex(key: string, idx: number, count: number): number | null {
  if (key === "j" || key === "ArrowDown") return idx < 0 ? 0 : Math.min(idx + 1, count - 1)
  if (key === "k" || key === "ArrowUp") return idx < 0 ? 0 : Math.max(idx - 1, 0)
  return null
}

function listChordAction(profile: ShortcutProfile, chord: string | null, key: string): ListShortcutAction | null {
  if (profile !== "vim" || !chord) return null
  if (chord === "g" && key === "g") return { type: "top" }
  if (chord === "d" && key === "d") return { type: "delete" }
  if (chord === "e" && key === "a") return { type: "archive" }
  return null
}

const EXTENDED_KEYS: Record<ShortcutProfile, Record<string, ListShortcutAction>> = {
  gmail: {
    e: { type: "archive" },
    "#": { type: "delete" },
    s: { type: "star" },
    x: { type: "select" },
    I: { type: "markRead" },
    U: { type: "markUnread" },
  },
  outlook: {
    e: { type: "archive" },
    Delete: { type: "delete" },
    Backspace: { type: "delete" },
    s: { type: "star" },
    x: { type: "select" },
    q: { type: "markRead" },
    u: { type: "markUnread" },
  },
  vim: {
    d: { type: "chord", chord: "d" },
    e: { type: "chord", chord: "e" },
    g: { type: "chord", chord: "g" },
    G: { type: "bottom" },
    E: { type: "archive" },
    x: { type: "delete" },
    m: { type: "star" },
    v: { type: "select" },
    " ": { type: "select" },
    I: { type: "markRead" },
    u: { type: "markUnread" },
  },
  hermex: {
    "#": { type: "delete" },
    u: { type: "markUnread" },
    U: { type: "markUnread" },
  },
}

function profileExtendedListAction(profile: ShortcutProfile, key: string): ListShortcutAction | null {
  if (key === "B") return { type: "senderCleanup" }
  return EXTENDED_KEYS[profile]?.[key] ?? null
}

function isOpenKey(profile: ShortcutProfile, key: string): boolean {
  if (key === "Enter") return true
  if (key === "o") return profile === "gmail" || profile === "vim"
  return key === "l" && profile === "vim"
}

function basicListAction(profile: ShortcutProfile, key: string): ListShortcutAction | null {
  if (key === "j" || key === "ArrowDown") return { type: "next" }
  if (key === "k" || key === "ArrowUp") return { type: "prev" }
  return isOpenKey(profile, key) ? { type: "open" } : null
}

// listShortcutAction maps a key press to a message-list action using mode,
// active profile, and any pending two-key chord.
export function listShortcutAction(
  key: string,
  mode: ShortcutMode,
  profile: ShortcutProfile = "hermex",
  chord: string | null = null,
): ListShortcutAction | null {
  if (mode === "off") return null
  if (mode === "extended") {
    const ch = listChordAction(profile, chord, key)
    if (ch) return ch
  }
  const basic = basicListAction(profile, key)
  if (basic) return basic
  if (mode !== "extended") return null
  return profileExtendedListAction(profile, key)
}

// emptyListKey is the i18n key of the notice an empty message list shows.
export function emptyListKey(folder: string, activeFilter: string): string {
  if (folder === "starred" || activeFilter === "starred") return "inbox.noStarredMessages"
  if (activeFilter === "unread") return "inbox.noUnreadMessages"
  return "inbox.inboxEmpty"
}

function unquoteName(raw: string): string {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    return raw.slice(1, -1).trim()
  }
  return raw
}

// formatSenderDisplay collapses redundant "addr <addr>" and bare "<addr>"
// sender strings produced when no separate display name is available.
export function formatSenderDisplay(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed.endsWith(">")) return trimmed
  const lt = trimmed.lastIndexOf("<")
  if (lt < 0) return trimmed
  const addr = trimmed.slice(lt + 1, -1).trim()
  if (!addr || addr.includes("<")) return trimmed
  const name = unquoteName(trimmed.slice(0, lt).trim())
  if (!name || name.toLowerCase() === addr.toLowerCase()) return addr
  return trimmed
}
