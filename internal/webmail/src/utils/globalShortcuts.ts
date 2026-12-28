import { basicEnabled, extendedEnabled, type ShortcutMode, type ShortcutProfile } from "@/utils/shortcutMode"

// ShortcutKey is the part of a keydown event the global shortcuts read.
export interface ShortcutKey {
  key: string
  ctrl: boolean
  shift: boolean
}

// ShortcutAction is what a matched shortcut does: open a route, dispatch a
// document event, or start a two-key chord.
export type ShortcutAction =
  | { navigate: string; preventDefault: true }
  | { event: string; preventDefault: boolean }
  | { chord: "g"; preventDefault: true }

export interface ShortcutItem {
  keys: string[]
  description: string
  level: "basic" | "extended"
}

export interface ShortcutSection {
  category: string
  items: ShortcutItem[]
}

const go = (path: string): ShortcutAction => ({ navigate: path, preventDefault: true })
const ctrlKey = (key: string) => (k: ShortcutKey) => k.ctrl && k.key === key

interface Rule {
  level: "basic" | "extended"
  matches: (k: ShortcutKey) => boolean
  action: ShortcutAction
}

// BASE_RULES fire across every profile when the corresponding mode level is on.
const BASE_RULES: Rule[] = [
  { level: "basic", matches: ctrlKey("n"), action: go("/compose") },
  { level: "basic", matches: (k) => k.ctrl && k.shift && k.key === "i", action: go("/inbox") },
  { level: "basic", matches: (k) => !k.ctrl && k.key === "/", action: go("/search") },
  { level: "basic", matches: ctrlKey("k"), action: go("/search") },
  { level: "basic", matches: (k) => k.shift && k.key === "?", action: { event: "toggle-shortcuts", preventDefault: true } },
  { level: "basic", matches: (k) => k.key === "escape", action: { event: "close-dialogs", preventDefault: false } },
]

const CTRL_FOLDERS: Rule[] = [
  { level: "extended", matches: ctrlKey("1"), action: go("/inbox") },
  { level: "extended", matches: ctrlKey("2"), action: go("/sent") },
  { level: "extended", matches: ctrlKey("3"), action: go("/drafts") },
  { level: "extended", matches: ctrlKey("4"), action: go("/trash") },
]

const COMPOSE_C: Rule = { level: "basic", matches: (k) => !k.ctrl && !k.shift && k.key === "c", action: go("/compose") }
const COMPOSE_N: Rule = { level: "basic", matches: (k) => !k.ctrl && !k.shift && k.key === "n", action: go("/compose") }
const CHORD_G: Rule = { level: "extended", matches: (k) => !k.ctrl && !k.shift && k.key === "g", action: { chord: "g", preventDefault: true } }

const GMAIL_CHORDS: Record<string, string> = {
  i: "/inbox",
  s: "/starred",
  t: "/sent",
  d: "/drafts",
  a: "/archive",
}

const VIM_CHORDS: Record<string, string> = {
  i: "/inbox",
  s: "/sent",
  t: "/trash",
  d: "/drafts",
  a: "/archive",
}

function rulesForProfile(profile: ShortcutProfile): Rule[] {
  switch (profile) {
    case "gmail":
      return [...BASE_RULES, COMPOSE_C, CHORD_G]
    case "outlook":
      return [...BASE_RULES, COMPOSE_N, ...CTRL_FOLDERS]
    case "vim":
      return [...BASE_RULES, COMPOSE_C, CHORD_G]
    default:
      return [...BASE_RULES, COMPOSE_C, ...CTRL_FOLDERS]
  }
}

function chordRoute(profile: ShortcutProfile, key: string): string | null {
  if (profile === "gmail") return GMAIL_CHORDS[key] ?? null
  if (profile === "vim") return VIM_CHORDS[key] ?? null
  return null
}

function levelEnabled(mode: ShortcutMode, level: Rule["level"]): boolean {
  return level === "basic" ? basicEnabled(mode) : extendedEnabled(mode)
}

// shortcutAction returns the action a key press triggers under mode and profile,
// or null. pendingChord carries a prior "g" prefix for Gmail and Vim navigation.
export function shortcutAction(
  mode: ShortcutMode,
  k: ShortcutKey,
  profile: ShortcutProfile = "hermex",
  pendingChord: string | null = null,
): ShortcutAction | null {
  if (mode === "off") return null
  const key = { ...k, key: k.key.toLowerCase() }
  if (pendingChord === "g" && extendedEnabled(mode) && !key.ctrl && !key.shift) {
    const dest = chordRoute(profile, key.key)
    if (dest) return go(dest)
  }
  const rule = rulesForProfile(profile).find((r) => levelEnabled(mode, r.level) && r.matches(key))
  return rule ? rule.action : null
}

const COMMON_NAV_END: ShortcutItem[] = [
  { keys: ["⌘", "K"], description: "shortcuts.desc.search", level: "basic" },
  { keys: ["/"], description: "shortcuts.desc.searchNotInput", level: "basic" },
  { keys: ["?"], description: "shortcuts.desc.showShortcuts", level: "basic" },
  { keys: ["Esc"], description: "shortcuts.desc.closeDialog", level: "basic" },
]

const CTRL_NAV_ITEMS: ShortcutItem[] = [
  { keys: ["⌘", "1"], description: "shortcuts.desc.goToInbox", level: "extended" },
  { keys: ["⌘", "2"], description: "shortcuts.desc.goToSent", level: "extended" },
  { keys: ["⌘", "3"], description: "shortcuts.desc.goToDrafts", level: "extended" },
  { keys: ["⌘", "4"], description: "shortcuts.desc.goToTrash", level: "extended" },
]

// profileShortcutSections returns the exact keybinding legend rendered by
// ShortcutsDialog for the active profile (no phantom rows).
export function profileShortcutSections(profile: ShortcutProfile): ShortcutSection[] {
  if (profile === "gmail") {
    return [
      { category: "shortcuts.cat.navigation", items: [
        { keys: ["G", "I"], description: "shortcuts.desc.goToInbox", level: "extended" },
        { keys: ["G", "S"], description: "shortcuts.desc.goToStarred", level: "extended" },
        { keys: ["G", "T"], description: "shortcuts.desc.goToSent", level: "extended" },
        { keys: ["G", "D"], description: "shortcuts.desc.goToDrafts", level: "extended" },
        { keys: ["G", "A"], description: "shortcuts.desc.goToArchive", level: "extended" },
        ...COMMON_NAV_END,
      ]},
      { category: "shortcuts.cat.actions", items: [
        { keys: ["C"], description: "shortcuts.desc.composeNew", level: "basic" },
        { keys: ["R"], description: "shortcuts.desc.replyEmail", level: "basic" },
        { keys: ["A"], description: "shortcuts.desc.replyAll", level: "basic" },
        { keys: ["F"], description: "shortcuts.desc.forwardEmail", level: "extended" },
        { keys: ["E"], description: "shortcuts.desc.archiveEmail", level: "extended" },
        { keys: ["#"], description: "shortcuts.desc.deleteEmail", level: "extended" },
        { keys: ["S"], description: "shortcuts.desc.toggleStar", level: "extended" },
        { keys: ["Shift", "I"], description: "shortcuts.desc.markRead", level: "extended" },
        { keys: ["Shift", "U"], description: "shortcuts.desc.markUnread", level: "extended" },
        { keys: ["Shift", "B"], description: "shortcuts.desc.senderCleanup", level: "extended" },
      ]},
      { category: "shortcuts.cat.navigationInList", items: [
        { keys: ["J"], description: "shortcuts.desc.nextEmail", level: "basic" },
        { keys: ["K"], description: "shortcuts.desc.prevEmail", level: "basic" },
        { keys: ["O", "Enter"], description: "shortcuts.desc.openEmail", level: "basic" },
        { keys: ["X"], description: "shortcuts.desc.selectEmail", level: "extended" },
      ]},
    ]
  }
  if (profile === "outlook") {
    return [
      { category: "shortcuts.cat.navigation", items: [...CTRL_NAV_ITEMS, ...COMMON_NAV_END] },
      { category: "shortcuts.cat.actions", items: [
        { keys: ["N"], description: "shortcuts.desc.composeNew", level: "basic" },
        { keys: ["R"], description: "shortcuts.desc.replyEmail", level: "basic" },
        { keys: ["A"], description: "shortcuts.desc.replyAll", level: "basic" },
        { keys: ["F"], description: "shortcuts.desc.forwardEmail", level: "extended" },
        { keys: ["E"], description: "shortcuts.desc.archiveEmail", level: "extended" },
        { keys: ["Delete"], description: "shortcuts.desc.deleteEmail", level: "extended" },
        { keys: ["S"], description: "shortcuts.desc.toggleStar", level: "extended" },
        { keys: ["Q"], description: "shortcuts.desc.markRead", level: "extended" },
        { keys: ["U"], description: "shortcuts.desc.markUnread", level: "extended" },
        { keys: ["Shift", "B"], description: "shortcuts.desc.senderCleanup", level: "extended" },
      ]},
      { category: "shortcuts.cat.navigationInList", items: [
        { keys: ["J", "↓"], description: "shortcuts.desc.nextEmail", level: "basic" },
        { keys: ["K", "↑"], description: "shortcuts.desc.prevEmail", level: "basic" },
        { keys: ["Enter"], description: "shortcuts.desc.openEmail", level: "basic" },
        { keys: ["X"], description: "shortcuts.desc.selectEmail", level: "extended" },
      ]},
    ]
  }
  if (profile === "vim") {
    return [
      { category: "shortcuts.cat.navigation", items: [
        { keys: ["G", "I"], description: "shortcuts.desc.goToInbox", level: "extended" },
        { keys: ["G", "S"], description: "shortcuts.desc.goToSent", level: "extended" },
        { keys: ["G", "T"], description: "shortcuts.desc.goToTrash", level: "extended" },
        { keys: ["G", "D"], description: "shortcuts.desc.goToDrafts", level: "extended" },
        { keys: ["G", "A"], description: "shortcuts.desc.goToArchive", level: "extended" },
        ...COMMON_NAV_END,
      ]},
      { category: "shortcuts.cat.actions", items: [
        { keys: ["C"], description: "shortcuts.desc.composeNew", level: "basic" },
        { keys: ["R"], description: "shortcuts.desc.replyEmail", level: "basic" },
        { keys: ["Shift", "R"], description: "shortcuts.desc.replyAll", level: "basic" },
        { keys: ["F"], description: "shortcuts.desc.forwardEmail", level: "extended" },
        { keys: ["D", "D"], description: "shortcuts.desc.deleteEmail", level: "extended" },
        { keys: ["E", "A"], description: "shortcuts.desc.archiveEmail", level: "extended" },
        { keys: ["M"], description: "shortcuts.desc.toggleStar", level: "extended" },
        { keys: ["U"], description: "shortcuts.desc.markUnread", level: "extended" },
        { keys: ["Shift", "I"], description: "shortcuts.desc.markRead", level: "extended" },
        { keys: ["Shift", "B"], description: "shortcuts.desc.senderCleanup", level: "extended" },
      ]},
      { category: "shortcuts.cat.navigationInList", items: [
        { keys: ["J"], description: "shortcuts.desc.nextEmail", level: "basic" },
        { keys: ["K"], description: "shortcuts.desc.prevEmail", level: "basic" },
        { keys: ["G", "G"], description: "shortcuts.desc.jumpTop", level: "extended" },
        { keys: ["Shift", "G"], description: "shortcuts.desc.jumpBottom", level: "extended" },
        { keys: ["O", "L", "Enter"], description: "shortcuts.desc.openEmail", level: "basic" },
        { keys: ["H"], description: "shortcuts.desc.goBack", level: "extended" },
        { keys: ["V", "Space"], description: "shortcuts.desc.selectEmail", level: "extended" },
      ]},
    ]
  }
  return [
    { category: "shortcuts.cat.navigation", items: [...CTRL_NAV_ITEMS, ...COMMON_NAV_END] },
    { category: "shortcuts.cat.actions", items: [
      { keys: ["⌘", "N"], description: "shortcuts.desc.composeNew", level: "basic" },
      { keys: ["C"], description: "shortcuts.desc.composeNew", level: "basic" },
      { keys: ["⌘", "Shift", "I"], description: "shortcuts.desc.goToInbox", level: "basic" },
      { keys: ["R"], description: "shortcuts.desc.replyEmail", level: "basic" },
      { keys: ["A"], description: "shortcuts.desc.replyAll", level: "basic" },
      { keys: ["F"], description: "shortcuts.desc.forwardEmail", level: "extended" },
      { keys: ["#"], description: "shortcuts.desc.deleteEmail", level: "extended" },
      { keys: ["U"], description: "shortcuts.desc.markUnread", level: "extended" },
      { keys: ["Shift", "B"], description: "shortcuts.desc.senderCleanup", level: "extended" },
    ]},
    { category: "shortcuts.cat.navigationInList", items: [
      { keys: ["J"], description: "shortcuts.desc.nextEmail", level: "basic" },
      { keys: ["K"], description: "shortcuts.desc.prevEmail", level: "basic" },
      { keys: ["Enter"], description: "shortcuts.desc.openEmail", level: "basic" },
    ]},
  ]
}
