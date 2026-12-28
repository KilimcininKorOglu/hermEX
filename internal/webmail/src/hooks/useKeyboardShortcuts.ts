import { useEffect, useCallback, useRef, useState } from "react"
import { useNavigate } from "react-router-dom"
import { getShortcutMode, getShortcutProfile, type ShortcutMode, type ShortcutProfile } from "@/utils/shortcutMode"
import { shortcutAction } from "@/utils/globalShortcuts"

const CHORD_TIMEOUT_MS = 1000

export function useKeyboardShortcuts() {
  const navigate = useNavigate()
  const [mode, setMode] = useState<ShortcutMode>(() => getShortcutMode())
  const [profile, setProfile] = useState<ShortcutProfile>(() => getShortcutProfile())
  const chordRef = useRef<string | null>(null)
  const timerRef = useRef<number | null>(null)

  const clearChord = useCallback(() => {
    chordRef.current = null
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }, [])

  useEffect(() => {
    const onChange = () => {
      setMode(getShortcutMode())
      setProfile(getShortcutProfile())
      clearChord()
    }
    document.addEventListener("shortcut-mode-changed", onChange)
    return () => {
      document.removeEventListener("shortcut-mode-changed", onChange)
      clearChord()
    }
  }, [clearChord])

  const handleKeyDown = useCallback((e: KeyboardEvent) => {
    const el = e.target as HTMLElement | null
    if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable)) return
    const action = shortcutAction(
      mode,
      { key: e.key, ctrl: e.ctrlKey || e.metaKey, shift: e.shiftKey },
      profile,
      chordRef.current,
    )
    if (!action) {
      clearChord()
      return
    }
    if ("chord" in action) {
      clearChord()
      chordRef.current = action.chord
      timerRef.current = window.setTimeout(clearChord, CHORD_TIMEOUT_MS)
      return
    }
    clearChord()
    if (action.preventDefault) e.preventDefault()
    if ("navigate" in action) navigate(action.navigate)
    else document.dispatchEvent(new CustomEvent(action.event))
  }, [navigate, mode, profile, clearChord])

  useEffect(() => {
    window.addEventListener("keydown", handleKeyDown)
    return () => window.removeEventListener("keydown", handleKeyDown)
  }, [handleKeyDown])
}
