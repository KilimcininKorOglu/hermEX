package docpreview

import (
	"html"
	"path/filepath"
	"regexp"
	"strings"
)

var reCodeToken = regexp.MustCompile(`("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\b(?:func|package|import|return|if|else|for|range|switch|case|default|type|struct|interface|var|const|defer|go|select|def|class|from|as|async|await|try|except|finally|with|lambda|yield|let|function|export|true|false|null|nil|None|SELECT|FROM|WHERE|INSERT|UPDATE|DELETE|CREATE|TABLE|JOIN|AND|OR|NOT)\b)|(\b\d+(?:\.\d+)?\b)`)

var codeExtLang = map[string]string{
	"go": "go", "js": "javascript", "mjs": "javascript", "cjs": "javascript",
	"jsx": "jsx", "ts": "typescript", "tsx": "tsx", "py": "python",
	"rs": "rust", "java": "java", "kt": "kotlin", "swift": "swift",
	"c": "c", "h": "c", "cc": "cpp", "cpp": "cpp", "hpp": "cpp",
	"cs": "csharp", "rb": "ruby", "php": "php", "sh": "shell", "bash": "shell",
	"zsh": "shell", "ps1": "powershell", "sql": "sql", "json": "json",
	"jsonl": "json", "yaml": "yaml", "yml": "yaml", "toml": "toml",
	"ini": "ini", "conf": "ini", "cfg": "ini", "env": "dotenv",
	"xml": "xml", "html": "html", "htm": "html", "css": "css", "scss": "scss",
	"md": "markdown", "markdown": "markdown", "txt": "text", "log": "text",
	"csv": "csv", "tsv": "tsv", "diff": "diff", "patch": "diff",
	"proto": "protobuf", "graphql": "graphql", "tf": "hcl",
}

func codeLanguageFor(ext, filename, ct string) string {
	if lang, ok := codeExtLang[ext]; ok {
		return lang
	}
	base := strings.ToLower(filepath.Base(filename))
	switch base {
	case "dockerfile", "makefile", "rakefile", "gemfile", "gitignore", "license", "readme":
		return "text"
	}
	if ct == "application/json" {
		return "json"
	}
	if ct == "application/xml" || ct == "text/xml" {
		return "xml"
	}
	if strings.HasPrefix(ct, "text/") && ct != "text/calendar" && ct != "text/vcard" {
		return "text"
	}
	return ""
}

func renderCodePreview(res Result, filename, declaredCT string, data []byte, maxLines int) Result {
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(filename), "."))
	lang := codeLanguageFor(ext, filename, normalizeMediaType(declaredCT))
	if lang == "" {
		lang = "text"
	}
	normalized := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	truncated := len(lines) > maxLines
	if truncated {
		lines = lines[:maxLines]
	}
	var b strings.Builder
	writeStr(&b, `<div class="code-wrap"><table class="code-table"><tbody>`)
	for i, line := range lines {
		writeStr(&b, `<tr><td class="code-ln">`)
		writeStr(&b, itoa(i+1))
		writeStr(&b, `</td><td class="code-src">`)
		writeStr(&b, highlightCodeLine(line, lang))
		writeStr(&b, `</td></tr>`)
	}
	writeStr(&b, `</tbody></table></div>`)
	if truncated {
		writeStr(&b, `<p class="muted">Output truncated to max code lines limit.</p>`)
	}
	res.Previewable = true
	res.Language = lang
	res.LineCount = len(lines)
	res.Truncated = truncated
	res.PlainText = strings.Join(lines, "\n")
	res.SandboxHTML = wrapSandboxDocument(filename, b.String())
	return res
}

func highlightCodeLine(line, lang string) string {
	if lang == "text" || lang == "csv" || lang == "tsv" {
		return html.EscapeString(line)
	}
	if isCommentLine(line, lang) {
		return `<span class="tok-cmt">` + html.EscapeString(line) + `</span>`
	}
	if lang == "xml" || lang == "html" || lang == "json" {
		return html.EscapeString(line)
	}
	idxs := reCodeToken.FindAllStringSubmatchIndex(line, -1)
	if len(idxs) == 0 {
		return html.EscapeString(line)
	}
	var b strings.Builder
	pos := 0
	for _, m := range idxs {
		writeStr(&b, html.EscapeString(line[pos:m[0]]))
		writeStr(&b, wrapCodeToken(line[m[0]:m[1]], m))
		pos = m[1]
	}
	writeStr(&b, html.EscapeString(line[pos:]))
	return b.String()
}

func wrapCodeToken(tok string, m []int) string {
	cls := "tok-num"
	if m[2] >= 0 {
		cls = "tok-str"
	} else if m[4] >= 0 {
		cls = "tok-kw"
	}
	return `<span class="` + cls + `">` + html.EscapeString(tok) + `</span>`
}

func isCommentLine(line, lang string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	switch lang {
	case "python", "shell", "yaml", "toml", "ini", "ruby", "dotenv":
		return strings.HasPrefix(trimmed, "#")
	case "sql":
		return strings.HasPrefix(trimmed, "--")
	default:
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
