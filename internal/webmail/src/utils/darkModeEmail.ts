// Smart dark-mode HTML email color adaptation based on WCAG 2.2 relative luminance.
// Preserves brand images, SVG logos, charts, and media untouched (never applies
// CSS filter: invert) while remapping light backgrounds and dark text for >= 4.5:1
// readability on dark surfaces.

export interface RGB {
  r: number
  g: number
  b: number
  a: number
}

const NAMED_COLORS: Record<string, string> = {
  black: '#000000',
  white: '#ffffff',
  red: '#ff0000',
  green: '#008000',
  blue: '#0000ff',
  navy: '#000080',
  gray: '#808080',
  grey: '#808080',
  silver: '#c0c0c0',
  lightgray: '#d3d3d3',
  lightgrey: '#d3d3d3',
  darkgray: '#a9a9a9',
  darkgrey: '#a9a9a9',
  dimgray: '#696969',
  dimgrey: '#696969',
  whitesmoke: '#f5f5f5',
  ivory: '#fffff0',
  snow: '#fffafa',
  aliceblue: '#f0f8ff',
  azure: '#f0ffff',
  beige: '#f5f5dc',
  cornsilk: '#fff8dc',
  linen: '#faf0e6',
  oldlace: '#fdf5e6',
  seashell: '#fff5ee',
  yellow: '#ffff00',
  orange: '#ffa500',
  purple: '#800080',
  maroon: '#800000',
  teal: '#008080',
  darkblue: '#00008b',
  darkgreen: '#006400',
  darkred: '#8b0000',
  charcoal: '#333333',
}

const ROOT_DARK_BG: RGB = { r: 18, g: 18, b: 18, a: 1 }
const CARD_DARK_BG: RGB = { r: 28, g: 28, b: 28, a: 1 }
const SOFT_DARK_BORDER: RGB = { r: 64, g: 64, b: 64, a: 1 }
const LIGHT_TEXT: RGB = { r: 230, g: 230, b: 230, a: 1 }
const LOGO_HINT_RE = /\b(logo|brand|wordmark|badge|icon|chart|graph|diagram|signature)\b/i
const LOGO_SRC_RE = /(?:logo|wordmark|brand|icon|chart|graph)|\.(?:svg|png)(?:$|\?|#)/i

function clampByte(n: number): number {
  return Math.max(0, Math.min(255, Math.round(n)))
}

function parseHexColor(raw: string): RGB | null {
  const hex = raw.slice(1)
  if (hex.length === 3 || hex.length === 4) {
    const r = parseInt(hex[0] + hex[0], 16)
    const g = parseInt(hex[1] + hex[1], 16)
    const b = parseInt(hex[2] + hex[2], 16)
    const a = hex.length === 4 ? parseInt(hex[3] + hex[3], 16) / 255 : 1
    return { r, g, b, a }
  }
  if (hex.length === 6 || hex.length === 8) {
    const r = parseInt(hex.slice(0, 2), 16)
    const g = parseInt(hex.slice(2, 4), 16)
    const b = parseInt(hex.slice(4, 6), 16)
    const a = hex.length === 8 ? parseInt(hex.slice(6, 8), 16) / 255 : 1
    return { r, g, b, a }
  }
  return null
}

function parseRgbFunc(raw: string): RGB | null {
  const m = /^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/i.exec(raw)
  if (!m) return null
  const rawAlpha = m[4]
  let a = 1
  if (rawAlpha !== undefined) {
    a = rawAlpha.endsWith('%') ? parseFloat(rawAlpha) / 100 : parseFloat(rawAlpha)
  }
  return { r: clampByte(Number(m[1])), g: clampByte(Number(m[2])), b: clampByte(Number(m[3])), a: Math.max(0, Math.min(1, a)) }
}

/**
 * Parses common CSS color syntaxes used in HTML emails (hex, rgb/rgba, named).
 */
export function parseCSSColor(value: string): RGB | null {
  const clean = value.trim().toLowerCase().replace(/\s*!important\s*$/, '')
  if (!clean || clean === 'transparent' || clean === 'inherit' || clean === 'initial' || clean === 'currentcolor') {
    return null
  }
  if (clean.startsWith('#')) return parseHexColor(clean)
  if (clean.startsWith('rgb')) return parseRgbFunc(clean)
  const named = NAMED_COLORS[clean]
  return named ? parseHexColor(named) : null
}

/**
 * Formats an RGB color as a CSS hex or rgba string.
 */
function formatRGB(c: RGB): string {
  if (c.a < 0.999) {
    return `rgba(${clampByte(c.r)}, ${clampByte(c.g)}, ${clampByte(c.b)}, ${Number(c.a.toFixed(3))})`
  }
  const toHex = (v: number) => clampByte(v).toString(16).padStart(2, '0')
  return `#${toHex(c.r)}${toHex(c.g)}${toHex(c.b)}`
}

function channelToLinear(v: number): number {
  const s = clampByte(v) / 255
  return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4)
}

/**
 * Computes WCAG 2.2 relative luminance (0 = black, 1 = white).
 */
function relativeLuminance(c: RGB): number {
  return 0.2126 * channelToLinear(c.r) + 0.7152 * channelToLinear(c.g) + 0.0722 * channelToLinear(c.b)
}

/**
 * Computes WCAG 2.2 contrast ratio between two opaque colors (1 to 21).
 */
export function contrastRatio(a: RGB, b: RGB): number {
  const la = relativeLuminance(a)
  const lb = relativeLuminance(b)
  const bright = Math.max(la, lb)
  const dark = Math.min(la, lb)
  return (bright + 0.05) / (dark + 0.05)
}

function colorSaturation(c: RGB): number {
  const max = Math.max(c.r, c.g, c.b) / 255
  const min = Math.min(c.r, c.g, c.b) / 255
  if (max === min) return 0
  const l = (max + min) / 2
  const d = max - min
  return l > 0.5 ? d / (2 - max - min) : d / (max + min)
}

function lightenTowardWhite(c: RGB, bg: RGB, minRatio = 4.5): RGB {
  if (contrastRatio(c, bg) >= minRatio) return c
  let best = LIGHT_TEXT
  for (let step = 1; step <= 18; step++) {
    const t = step / 18
    const candidate: RGB = {
      r: clampByte(c.r + (255 - c.r) * t),
      g: clampByte(c.g + (255 - c.g) * t),
      b: clampByte(c.b + (255 - c.b) * t),
      a: 1,
    }
    if (contrastRatio(candidate, bg) >= minRatio) {
      best = candidate
      break
    }
  }
  return best
}

function mapLightBackground(c: RGB, depth: number): RGB | null {
  if (c.a < 0.15) return null
  const lum = relativeLuminance(c)
  const sat = colorSaturation(c)
  // Leave vivid brand buttons/banners and already-dark surfaces intact.
  if (lum <= 0.55 || sat > 0.45) return null
  return depth > 0 ? CARD_DARK_BG : ROOT_DARK_BG
}

function mapForegroundColor(c: RGB, bg: RGB): RGB | null {
  if (c.a < 0.15) return null
  if (contrastRatio(c, bg) >= 4.5) return null
  if (relativeLuminance(bg) >= 0.45) {
    // Light surface preserved (e.g., brand CTA button): ensure dark text reads cleanly.
    return contrastRatio({ r: 17, g: 17, b: 17, a: 1 }, bg) >= 4.5 ? { r: 17, g: 17, b: 17, a: 1 } : LIGHT_TEXT
  }
  return lightenTowardWhite(c, bg, 4.5)
}

function isMediaOrLogoTag(tag: string): boolean {
  return tag === 'IMG' || tag === 'SVG' || tag === 'PICTURE' || tag === 'VIDEO' || tag === 'CANVAS'
}

function looksLikeLogoOrChart(el: Element): boolean {
  if (el.tagName !== 'IMG') return false
  const alt = el.getAttribute('alt') || ''
  const cls = el.getAttribute('class') || ''
  const src = el.getAttribute('src') || ''
  return LOGO_HINT_RE.test(alt) || LOGO_HINT_RE.test(cls) || LOGO_SRC_RE.test(src)
}

function isPlainBgValue(val: string): boolean {
  return Boolean(val) && !val.includes('url(') && !val.includes('gradient(')
}

function rawElementBackground(el: HTMLElement, legacyBg: string): string {
  if (el.style.backgroundColor) return el.style.backgroundColor
  if (isPlainBgValue(el.style.background)) return el.style.background
  return legacyBg
}

function adaptElementBackground(el: HTMLElement, depth: number): { bg: RGB; changed: boolean } | null {
  const legacyBg = el.getAttribute('bgcolor') || ''
  const parsed = parseCSSColor(rawElementBackground(el, legacyBg))
  if (!parsed) return null
  const mapped = mapLightBackground(parsed, depth)
  if (!mapped) return { bg: parsed, changed: false }
  const formatted = formatRGB(mapped)
  el.style.backgroundColor = formatted
  if (isPlainBgValue(el.style.background)) el.style.background = formatted
  if (legacyBg) el.removeAttribute('bgcolor')
  return { bg: mapped, changed: true }
}

function adaptElementForeground(el: HTMLElement, effectiveBg: RGB): boolean {
  const legacyColor = el.tagName === 'FONT' || el.tagName === 'BODY' ? el.getAttribute('color') || el.getAttribute('text') || '' : ''
  const raw = el.style.color || legacyColor
  if (!raw) return false
  const parsed = parseCSSColor(raw)
  if (!parsed) return false
  const mapped = mapForegroundColor(parsed, effectiveBg)
  if (!mapped) return false
  el.style.color = formatRGB(mapped)
  if (legacyColor) {
    el.removeAttribute('color')
    el.removeAttribute('text')
  }
  return true
}

function adaptElementBorders(el: HTMLElement): boolean {
  let changed = false
  const props = ['borderColor', 'borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor'] as const
  for (const prop of props) {
    const raw = el.style[prop]
    if (!raw) continue
    const parsed = parseCSSColor(raw)
    if (!parsed || relativeLuminance(parsed) <= 0.65 || colorSaturation(parsed) > 0.4) continue
    el.style[prop] = formatRGB(SOFT_DARK_BORDER)
    changed = true
  }
  return changed
}

function visitEmailChildren(el: HTMLElement, effectiveBg: RGB, nextDepth: number): boolean {
  let changed = false
  for (const child of Array.from(el.children)) {
    if (child instanceof HTMLElement && visitEmailNode(child, effectiveBg, nextDepth)) {
      changed = true
    }
  }
  return changed
}

function markDarkMediaNode(el: HTMLElement, parentBg: RGB): void {
  el.setAttribute('data-hermex-dark-media', 'true')
  if (looksLikeLogoOrChart(el) && relativeLuminance(parentBg) < 0.25) {
    el.setAttribute('data-hermex-dark-plate', 'true')
  }
}

function visitEmailNode(el: HTMLElement, parentBg: RGB, depth: number): boolean {
  if (isMediaOrLogoTag(el.tagName.toUpperCase())) {
    markDarkMediaNode(el, parentBg)
    return false
  }
  const bgRes = adaptElementBackground(el, depth)
  const effectiveBg = bgRes ? bgRes.bg : parentBg
  const bgChanged = Boolean(bgRes?.changed)
  const fgChanged = adaptElementForeground(el, effectiveBg)
  const borderChanged = adaptElementBorders(el)
  const childChanged = visitEmailChildren(el, effectiveBg, bgChanged ? depth + 1 : depth)
  return bgChanged || fgChanged || borderChanged || childChanged
}

/**
 * Adapts sanitized HTML email markup for readable dark-mode display while
 * preserving logos, charts, photos, and vivid brand buttons untouched.
 */
export function transformEmailHTMLForDarkMode(sanitizedHTML: string): { html: string; transformed: boolean } {
  if (!sanitizedHTML || typeof DOMParser === 'undefined') {
    return { html: sanitizedHTML, transformed: false }
  }
  const parser = new DOMParser()
  const doc = parser.parseFromString(`<div id="hermex-dark-root">${sanitizedHTML}</div>`, 'text/html')
  const root = doc.getElementById('hermex-dark-root')
  if (!root) return { html: sanitizedHTML, transformed: false }
  let transformed = false
  for (const child of Array.from(root.children)) {
    if (child instanceof HTMLElement && visitEmailNode(child, ROOT_DARK_BG, 0)) {
      transformed = true
    }
  }
  return { html: root.innerHTML, transformed }
}
