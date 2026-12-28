import { getCookie, setCookie } from "@/utils/cookies"

// ShortcutMode is the keyboard-shortcut level the user picked: "off" binds
// nothing, "basic" binds the essential set, "extended" binds every shortcut.
export type ShortcutMode = "off" | "basic" | "extended"

// ShortcutProfile selects the keybinding family applied when shortcuts are on.
export type ShortcutProfile = "hermex" | "gmail" | "outlook" | "vim"

const MODE_COOKIE = "webmail-shortcut-mode"
const PROFILE_COOKIE = "webmail-shortcut-profile"

// getShortcutMode reads the cached mode synchronously so key handlers can gate
// without an async settings fetch; the DB stays the source of truth and is
// mirrored here on settings load/save. Defaults to "extended" (all shortcuts).
export function getShortcutMode(): ShortcutMode {
  const v = getCookie(MODE_COOKIE)
  return v === "off" || v === "basic" || v === "extended" ? v : "extended"
}

// setShortcutMode mirrors the chosen mode to the cookie and notifies listeners
// (the key hooks) so a change in Settings takes effect without a reload.
export function setShortcutMode(mode: ShortcutMode): void {
  setCookie(MODE_COOKIE, mode)
  document.dispatchEvent(new CustomEvent("shortcut-mode-changed"))
}

// getShortcutProfile reads the cached profile synchronously so key hooks and
// the help dialog switch live when Settings changes. Defaults to "hermex".
export function getShortcutProfile(): ShortcutProfile {
  const v = getCookie(PROFILE_COOKIE)
  return v === "hermex" || v === "gmail" || v === "outlook" || v === "vim" ? v : "hermex"
}

// setShortcutProfile mirrors the chosen profile to its cookie and notifies
// listeners without a full reload.
export function setShortcutProfile(profile: ShortcutProfile): void {
  setCookie(PROFILE_COOKIE, profile)
  document.dispatchEvent(new CustomEvent("shortcut-mode-changed"))
}

// basicEnabled / extendedEnabled answer whether a shortcut of that level is
// active under the current mode. Basic shortcuts fire in both basic and extended;
// extended shortcuts fire only in extended.
export function basicEnabled(mode: ShortcutMode): boolean {
  return mode !== "off"
}
export function extendedEnabled(mode: ShortcutMode): boolean {
  return mode === "extended"
}
