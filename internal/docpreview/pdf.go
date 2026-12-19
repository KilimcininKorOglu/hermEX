package docpreview

import (
	"html"
	"strings"

	"hermex/internal/textextract"
)

func renderPDFPreview(res Result, filename, declaredCT string, data []byte) Result {
	extracted := strings.TrimSpace(textextract.ExtractAttachment(filename, declaredCT, data, nil))
	res.Previewable = true
	res.PlainText = extracted
	var b strings.Builder
	if extracted == "" {
		writeStr(&b, `<p class="muted">No extractable text found in this PDF. Use the native viewer or download the file.</p>`)
	} else {
		writeStr(&b, `<div class="card"><pre class="pdf-text">`)
		writeStr(&b, html.EscapeString(extracted))
		writeStr(&b, `</pre></div>`)
	}
	res.SandboxHTML = wrapSandboxDocument(filename, b.String())
	return res
}
