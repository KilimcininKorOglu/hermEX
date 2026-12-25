import { describe, it, expect } from 'vitest'
import { contrastRatio, parseCSSColor, transformEmailHTMLForDarkMode } from './darkModeEmail'

describe('darkModeEmail', () => {
  it('computes WCAG 2.2 contrast ratios accurately', () => {
    const black = parseCSSColor('#000000')!
    const white = parseCSSColor('#ffffff')!
    expect(contrastRatio(black, white)).toBeCloseTo(21, 1)
    expect(contrastRatio(parseCSSColor('#1f1f1f')!, parseCSSColor('#f0f0f0')!)).toBeGreaterThanOrEqual(7)
  })

  it('adapts light backgrounds and dark text without inverting logos or charts', () => {
    const raw =
      '<div style="background-color: #ffffff; color: #111111;">' +
      '<img src="https://cdn.example.com/brand-logo.png" alt="Acme Logo" />' +
      '<p style="color: #222222;">Readable paragraph</p>' +
      '<a href="https://example.com" style="background-color: #0055cc; color: #ffffff;">CTA</a>' +
      '</div>'
    const res = transformEmailHTMLForDarkMode(raw)
    expect(res.transformed).toBe(true)
    expect(res.html).not.toContain('invert(')
    expect(res.html).toContain('data-hermex-dark-media="true"')
    expect(res.html).toContain('data-hermex-dark-plate="true"')

    const doc = new DOMParser().parseFromString(res.html, 'text/html')
    const wrapper = doc.querySelector('div') as HTMLElement
    const bg = parseCSSColor(wrapper.style.backgroundColor)!
    const p = doc.querySelector('p') as HTMLElement
    const fg = parseCSSColor(p.style.color)!
    expect(contrastRatio(fg, bg)).toBeGreaterThanOrEqual(4.5)

    // Vivid brand CTA button keeps its blue background.
    const cta = doc.querySelector('a') as HTMLElement
    expect(parseCSSColor(cta.style.backgroundColor)).toEqual(parseCSSColor('#0055cc'))
  })

  it('adapts legacy bgcolor and font color attributes', () => {
    const raw = '<table bgcolor="#fefefe"><tr><td><font color="#000000">Legacy text</font></td></tr></table>'
    const res = transformEmailHTMLForDarkMode(raw)
    expect(res.transformed).toBe(true)
    expect(res.html).not.toContain('bgcolor="#fefefe"')
    expect(res.html).not.toContain('color="#000000"')
  })
})
