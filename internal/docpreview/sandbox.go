package docpreview

import (
	"html"
	"strings"
)

const sandboxCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';"

const sandboxCSS = `
:root { color-scheme: light dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 14px; line-height: 1.55; }
body { margin: 0; padding: 20px; background: #ffffff; color: #0f172a; word-wrap: break-word; }
@media (prefers-color-scheme: dark) {
  body { background: #0a0a0a; color: #e2e8f0; }
  .card, .sheet, .slide, .code-wrap, table th, table td { border-color: #27272a; }
  .meta-head, .code-ln, th { background: #18181b; color: #a1a1aa; }
  .note { background: #18181b; border-left-color: #52525b; }
}
h1, h2, h3, h4 { margin: 1.1em 0 0.45em; line-height: 1.25; }
p { margin: 0.45em 0; }
ul, ol { margin: 0.45em 0; padding-left: 1.5em; }
a { color: #2563eb; text-decoration: underline; }
img { max-width: 100%; height: auto; border-radius: 6px; margin: 0.5em 0; }
.card, .slide { border: 1px solid #e2e8f0; border-radius: 10px; padding: 16px; margin-bottom: 14px; }
.meta-head { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; margin-bottom: 14px; font-size: 13px; }
.meta-row { display: flex; gap: 8px; margin: 2px 0; }
.meta-key { min-width: 72px; color: #64748b; font-weight: 600; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #e2e8f0; font-size: 12px; margin-right: 6px; }
.sheet { margin-bottom: 18px; overflow-x: auto; border: 1px solid #e2e8f0; border-radius: 8px; }
.sheet-title { padding: 8px 12px; font-weight: 600; border-bottom: 1px solid #e2e8f0; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f8fafc; font-weight: 600; }
.slide-num { font-size: 12px; color: #64748b; font-weight: 600; margin-bottom: 6px; }
.note { margin-top: 10px; padding: 8px 12px; background: #f8fafc; border-left: 3px solid #94a3b8; font-size: 13px; }
.code-wrap { border: 1px solid #e2e8f0; border-radius: 8px; overflow: auto; }
.code-table { width: 100%; border-collapse: collapse; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; line-height: 1.5; }
.code-table td { border: none; padding: 0 10px; vertical-align: top; }
.code-ln { width: 1%; text-align: right; color: #64748b; background: #f8fafc; user-select: none; white-space: nowrap; }
.code-src { white-space: pre; }
.tok-kw { color: #7c3aed; font-weight: 600; }
.tok-str { color: #059669; }
.tok-cmt { color: #64748b; font-style: italic; }
.tok-num { color: #d97706; }
.pdf-text { margin: 0; white-space: pre-wrap; font-family: inherit; }
.muted { color: #64748b; font-size: 13px; }
`

func writeStr(b *strings.Builder, s string) {
	if n, err := b.WriteString(s); err != nil || n != len(s) {
		return
	}
}

func writeByte(b *strings.Builder, c byte) {
	if err := b.WriteByte(c); err != nil {
		return
	}
}

func writeBytes(b *strings.Builder, data []byte) {
	if n, err := b.Write(data); err != nil || n != len(data) {
		return
	}
}

func wrapSandboxDocument(title, bodyHTML string) string {
	var b strings.Builder
	writeStr(&b, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">`)
	writeStr(&b, `<meta http-equiv="Content-Security-Policy" content="`)
	writeStr(&b, sandboxCSP)
	writeStr(&b, `"><title>`)
	writeStr(&b, html.EscapeString(title))
	writeStr(&b, `</title><style>`)
	writeStr(&b, sandboxCSS)
	writeStr(&b, `</style></head><body>`)
	writeStr(&b, bodyHTML)
	writeStr(&b, `</body></html>`)
	return b.String()
}
