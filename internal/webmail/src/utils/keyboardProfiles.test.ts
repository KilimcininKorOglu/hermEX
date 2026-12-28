import { describe, expect, it } from "vitest"
import { profileShortcutSections, shortcutAction } from "./globalShortcuts"
import { readerShortcut } from "./emailDetail"
import { listShortcutAction } from "./inboxList"

const keyEv = (key: string, patch: Partial<{ metaKey: boolean; ctrlKey: boolean; altKey: boolean; target: EventTarget | null }> = {}) => ({
  key,
  metaKey: false,
  ctrlKey: false,
  altKey: false,
  target: null,
  ...patch,
})

describe("keyboard shortcut profiles", () => {
  it("supports Gmail navigation chords and extended actions", () => {
    expect(shortcutAction("extended", { key: "g", ctrl: false, shift: false }, "gmail")).toEqual({ chord: "g", preventDefault: true })
    expect(shortcutAction("extended", { key: "i", ctrl: false, shift: false }, "gmail", "g")).toEqual({ navigate: "/inbox", preventDefault: true })
    expect(shortcutAction("extended", { key: "s", ctrl: false, shift: false }, "gmail", "g")).toEqual({ navigate: "/starred", preventDefault: true })
    expect(listShortcutAction("e", "extended", "gmail")).toEqual({ type: "archive" })
    expect(listShortcutAction("x", "extended", "gmail")).toEqual({ type: "select" })
    expect(listShortcutAction("I", "extended", "gmail")).toEqual({ type: "markRead" })
    expect(listShortcutAction("U", "extended", "gmail")).toEqual({ type: "markUnread" })
    expect(readerShortcut(keyEv("e"), "extended", "gmail")).toBe("archive")
    expect(readerShortcut(keyEv("s"), "extended", "gmail")).toBe("star")
  })

  it("supports Outlook delete, archive, read, and compose keys", () => {
    expect(shortcutAction("basic", { key: "n", ctrl: false, shift: false }, "outlook")).toEqual({ navigate: "/compose", preventDefault: true })
    expect(listShortcutAction("Delete", "extended", "outlook")).toEqual({ type: "delete" })
    expect(listShortcutAction("q", "extended", "outlook")).toEqual({ type: "markRead" })
    expect(readerShortcut(keyEv("Delete"), "extended", "outlook")).toBe("delete")
    expect(readerShortcut(keyEv("e"), "extended", "outlook")).toBe("archive")
  })

  it("supports Vim chords, jump keys, and reader back navigation", () => {
    expect(shortcutAction("extended", { key: "t", ctrl: false, shift: false }, "vim", "g")).toEqual({ navigate: "/trash", preventDefault: true })
    expect(listShortcutAction("g", "extended", "vim")).toEqual({ type: "chord", chord: "g" })
    expect(listShortcutAction("g", "extended", "vim", "g")).toEqual({ type: "top" })
    expect(listShortcutAction("G", "extended", "vim")).toEqual({ type: "bottom" })
    expect(listShortcutAction("d", "extended", "vim", "d")).toEqual({ type: "delete" })
    expect(listShortcutAction("a", "extended", "vim", "e")).toEqual({ type: "archive" })
    expect(listShortcutAction("v", "extended", "vim")).toEqual({ type: "select" })
    expect(listShortcutAction(" ", "extended", "vim")).toEqual({ type: "select" })
    expect(readerShortcut(keyEv("R"), "basic", "vim")).toBe("replyAll")
    expect(readerShortcut(keyEv("h"), "extended", "vim")).toBe("back")
    expect(readerShortcut(keyEv("m"), "extended", "vim")).toBe("star")
    expect(readerShortcut(keyEv("B"), "extended", "vim")).toBe("senderCleanup")
  })

  it("disables all shortcuts when mode is off and hides extended actions in basic mode", () => {
    expect(shortcutAction("off", { key: "c", ctrl: false, shift: false }, "gmail")).toBeNull()
    expect(listShortcutAction("e", "basic", "gmail")).toBeNull()
    expect(listShortcutAction("e", "off", "gmail")).toBeNull()
    expect(readerShortcut(keyEv("h"), "basic", "vim")).toBeNull()
    expect(readerShortcut(keyEv("B"), "basic", "hermex")).toBeNull()
  })

  it("exposes profile legend sections without empty categories", () => {
    for (const profile of ["hermex", "gmail", "outlook", "vim"] as const) {
      const sections = profileShortcutSections(profile)
      expect(sections.length).toBe(3)
      for (const sec of sections) {
        expect(sec.items.length).toBeGreaterThan(0)
      }
    }
  })
})
