package docpreview

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
)

type zipBudget struct {
	remaining int
	entries   int
}

func readZipFile(files map[string]*zip.File, name string, budget *zipBudget) ([]byte, bool) {
	if budget.entries >= MaxZipEntries || budget.remaining <= 0 {
		return nil, false
	}
	f, ok := files[strings.ToLower(strings.TrimPrefix(name, "/"))]
	if !ok {
		return nil, false
	}
	rc, err := f.Open()
	if err != nil {
		return nil, false
	}
	budget.entries++
	limit := min(MaxZipEntryBytes, budget.remaining)
	data, rErr := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
	if cErr := rc.Close(); cErr != nil && len(data) == 0 {
		return nil, false
	}
	if rErr != nil || len(data) == 0 {
		return nil, false
	}
	if len(data) > limit {
		return nil, false
	}
	budget.remaining -= len(data)
	return data, true
}

func indexZipFiles(data []byte) (map[string]*zip.File, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	idx := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		idx[strings.ToLower(strings.TrimPrefix(f.Name, "/"))] = f
	}
	return idx, nil
}

func renderDocxPreview(res Result, data []byte) Result {
	files, err := indexZipFiles(data)
	if err != nil {
		res.Reason = "invalid docx archive"
		return res
	}
	budget := &zipBudget{remaining: MaxTotalDecompress}
	docXML, ok := readZipFile(files, "word/document.xml", budget)
	if !ok {
		res.Reason = "missing word/document.xml"
		return res
	}
	rels := parseOOXMLRels(files, "word/_rels/document.xml.rels", budget)
	media := loadDocxMedia(files, rels, budget)
	bodyHTML, plain := renderDocxXML(docXML, rels, media)
	res.Previewable = true
	res.PlainText = plain
	res.SandboxHTML = wrapSandboxDocument(res.Filename, bodyHTML)
	return res
}

type ooxmlRel struct {
	Target string
	Mode   string
}

func parseOOXMLRels(files map[string]*zip.File, relPath string, budget *zipBudget) map[string]ooxmlRel {
	out := make(map[string]ooxmlRel)
	raw, ok := readZipFile(files, relPath, budget)
	if !ok {
		return out
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Relationship" {
			continue
		}
		id := xmlAttr(se, "Id")
		target := xmlAttr(se, "Target")
		mode := xmlAttr(se, "TargetMode")
		if id != "" && target != "" {
			out[id] = ooxmlRel{Target: target, Mode: mode}
		}
	}
	return out
}

func loadDocxMedia(files map[string]*zip.File, rels map[string]ooxmlRel, budget *zipBudget) map[string]string {
	out := make(map[string]string)
	for id, rel := range rels {
		if strings.EqualFold(rel.Mode, "External") {
			continue
		}
		cleaned := path.Clean("word/" + strings.TrimPrefix(rel.Target, "/"))
		if !strings.HasPrefix(strings.ToLower(cleaned), "word/media/") {
			continue
		}
		raw, ok := readZipFile(files, cleaned, budget)
		if !ok || len(raw) > MaxDocxMediaBytes {
			continue
		}
		sniffed := stripMediaParams(http.DetectContentType(raw))
		if !strings.HasPrefix(sniffed, "image/") || sniffed == "image/svg+xml" {
			continue
		}
		out[id] = "data:" + sniffed + ";base64," + base64.StdEncoding.EncodeToString(raw)
	}
	return out
}

type docxState struct {
	html     strings.Builder
	plain    strings.Builder
	inPara   bool
	inList   bool
	paraBuf  strings.Builder
	paraTag  string
	inBold   bool
	inItalic bool
	inLink   string
	rels     map[string]ooxmlRel
	media    map[string]string
}

func renderDocxXML(raw []byte, rels map[string]ooxmlRel, media map[string]string) (string, string) {
	st := &docxState{rels: rels, media: media, paraTag: "p"}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		st.handleToken(tok)
	}
	st.closeList()
	return st.html.String(), strings.TrimSpace(st.plain.String())
}

func (s *docxState) handleToken(tok xml.Token) {
	switch t := tok.(type) {
	case xml.StartElement:
		s.handleStart(t)
	case xml.EndElement:
		s.handleEnd(t)
	case xml.CharData:
		if s.inPara {
			s.appendText(string(t))
		}
	}
}

func (s *docxState) handleStart(se xml.StartElement) {
	if s.handleBlockStart(se) {
		return
	}
	s.handleInlineStart(se)
}

func (s *docxState) handleBlockStart(se xml.StartElement) bool {
	switch se.Name.Local {
	case "tbl":
		s.closeList()
		writeStr(&s.html, "<table><tbody>")
	case "tr":
		writeStr(&s.html, "<tr>")
	case "tc":
		writeStr(&s.html, "<td>")
	case "p":
		s.inPara = true
		s.paraTag = "p"
		s.paraBuf.Reset()
	case "pStyle":
		s.applyParaStyle(xmlAttr(se, "val"))
	case "numPr":
		s.paraTag = "li"
	default:
		return false
	}
	return true
}

func (s *docxState) handleInlineStart(se xml.StartElement) {
	switch se.Name.Local {
	case "b":
		s.inBold = xmlAttr(se, "val") != "0" && xmlAttr(se, "val") != "false"
	case "i":
		s.inItalic = xmlAttr(se, "val") != "0" && xmlAttr(se, "val") != "false"
	case "hyperlink":
		s.openLink(xmlAttr(se, "id"))
	case "blip":
		s.embedMedia(xmlAttr(se, "embed"))
	case "br":
		writeStr(&s.paraBuf, "<br>")
	case "tab":
		writeStr(&s.paraBuf, "&#9;")
	}
}

func (s *docxState) handleEnd(ee xml.EndElement) {
	switch ee.Name.Local {
	case "tbl":
		writeStr(&s.html, "</tbody></table>")
	case "tr":
		writeStr(&s.html, "</tr>")
	case "tc":
		writeStr(&s.html, "</td>")
	case "p":
		s.flushPara()
	case "r":
		s.inBold = false
		s.inItalic = false
	case "hyperlink":
		if s.inLink != "" {
			writeStr(&s.paraBuf, "</a>")
			s.inLink = ""
		}
	}
}

func (s *docxState) applyParaStyle(val string) {
	lv := strings.ToLower(val)
	switch {
	case strings.HasPrefix(lv, "heading1") || lv == "title":
		s.paraTag = "h1"
	case strings.HasPrefix(lv, "heading2") || lv == "subtitle":
		s.paraTag = "h2"
	case strings.HasPrefix(lv, "heading3"):
		s.paraTag = "h3"
	}
}

func (s *docxState) openLink(relID string) {
	rel, ok := s.rels[relID]
	if !ok || !isSafePreviewURL(rel.Target) {
		return
	}
	s.inLink = rel.Target
	writeStr(&s.paraBuf, `<a href="`)
	writeStr(&s.paraBuf, html.EscapeString(rel.Target))
	writeStr(&s.paraBuf, `" rel="noopener noreferrer">`)
}

func (s *docxState) embedMedia(relID string) {
	uri, ok := s.media[relID]
	if !ok {
		return
	}
	writeStr(&s.paraBuf, `<img src="`)
	writeStr(&s.paraBuf, uri)
	writeStr(&s.paraBuf, `" alt="">`)
}

func (s *docxState) appendText(raw string) {
	if raw == "" {
		return
	}
	writeStr(&s.plain, raw)
	esc := html.EscapeString(raw)
	if s.inBold {
		esc = "<strong>" + esc + "</strong>"
	}
	if s.inItalic {
		esc = "<em>" + esc + "</em>"
	}
	writeStr(&s.paraBuf, esc)
}

func (s *docxState) flushPara() {
	s.inPara = false
	content := s.paraBuf.String()
	if s.paraTag == "li" {
		if !s.inList {
			writeStr(&s.html, "<ul>")
			s.inList = true
		}
		writeStr(&s.html, "<li>"+content+"</li>")
	} else {
		s.closeList()
		writeStr(&s.html, "<"+s.paraTag+">"+content+"</"+s.paraTag+">")
	}
	writeByte(&s.plain, '\n')
	s.paraTag = "p"
}

func (s *docxState) closeList() {
	if s.inList {
		writeStr(&s.html, "</ul>")
		s.inList = false
	}
}

func renderXlsxPreview(res Result, data []byte) Result {
	files, err := indexZipFiles(data)
	if err != nil {
		res.Reason = "invalid xlsx archive"
		return res
	}
	budget := &zipBudget{remaining: MaxTotalDecompress}
	shared := parseXlsxSharedStrings(files, budget)
	sheetNames := parseXlsxSheetNames(files, budget)
	sheetPaths := collectNumberedEntries(files, "xl/worksheets/sheet", ".xml")
	if len(sheetPaths) == 0 {
		res.Reason = "no worksheets found"
		return res
	}
	if len(sheetPaths) > MaxXlsxSheets {
		sheetPaths = sheetPaths[:MaxXlsxSheets]
		res.Truncated = true
	}
	bodyHTML, plain, labels := renderAllSheets(files, sheetPaths, sheetNames, shared, budget)
	res.Previewable = true
	res.Sheets = labels
	res.PlainText = plain
	res.SandboxHTML = wrapSandboxDocument(res.Filename, bodyHTML)
	return res
}

func renderAllSheets(files map[string]*zip.File, paths, names, shared []string, budget *zipBudget) (string, string, []string) {
	var b strings.Builder
	var plain strings.Builder
	labels := make([]string, 0, len(paths))
	for i, sp := range paths {
		raw, ok := readZipFile(files, sp, budget)
		if !ok {
			continue
		}
		label := "Sheet " + itoa(i+1)
		if i < len(names) && strings.TrimSpace(names[i]) != "" {
			label = names[i]
		}
		labels = append(labels, label)
		tableHTML, sheetText := renderOneSheet(raw, shared)
		writeStr(&b, `<div class="sheet"><div class="sheet-title">`)
		writeStr(&b, html.EscapeString(label))
		writeStr(&b, `</div>`)
		writeStr(&b, tableHTML)
		writeStr(&b, `</div>`)
		writeStr(&plain, "=== "+label+" ===\n"+sheetText+"\n")
	}
	return b.String(), strings.TrimSpace(plain.String()), labels
}

func parseXlsxSharedStrings(files map[string]*zip.File, budget *zipBudget) []string {
	raw, ok := readZipFile(files, "xl/sharedStrings.xml", budget)
	if !ok {
		return nil
	}
	var out []string
	var cur strings.Builder
	inSI, inT := false, false
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		inSI, inT = stepSharedString(tok, inSI, inT, &cur, &out)
	}
	return out
}

func stepSharedString(tok xml.Token, inSI, inT bool, cur *strings.Builder, out *[]string) (bool, bool) {
	switch t := tok.(type) {
	case xml.StartElement:
		return stepSharedStart(t, inSI, inT, cur)
	case xml.EndElement:
		return stepSharedEnd(t, inSI, inT, cur, out)
	case xml.CharData:
		if inSI && inT {
			writeBytes(cur, t)
		}
	}
	return inSI, inT
}

func stepSharedStart(t xml.StartElement, inSI, inT bool, cur *strings.Builder) (bool, bool) {
	if t.Name.Local == "si" {
		cur.Reset()
		return true, false
	}
	if inSI && t.Name.Local == "t" {
		return true, true
	}
	return inSI, inT
}

func stepSharedEnd(t xml.EndElement, inSI, inT bool, cur *strings.Builder, out *[]string) (bool, bool) {
	if t.Name.Local == "t" {
		return inSI, false
	}
	if t.Name.Local == "si" && inSI {
		*out = append(*out, cur.String())
		return false, false
	}
	return inSI, inT
}

func parseXlsxSheetNames(files map[string]*zip.File, budget *zipBudget) []string {
	raw, ok := readZipFile(files, "xl/workbook.xml", budget)
	if !ok {
		return nil
	}
	var names []string
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if ok && se.Name.Local == "sheet" {
			if n := xmlAttr(se, "name"); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

func renderOneSheet(raw []byte, shared []string) (string, string) {
	var b strings.Builder
	var plain strings.Builder
	writeStr(&b, "<table><tbody>")
	dec := xml.NewDecoder(bytes.NewReader(raw))
	rowCount, colCount := 0, 0
	cellType := ""
	inRow, inVal := false, false
	var valBuf strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			inRow, inVal, cellType, rowCount, colCount = startSheetElem(t, inRow, inVal, cellType, rowCount, colCount, &b, &valBuf)
		case xml.CharData:
			if inVal {
				writeBytes(&valBuf, t)
			}
		case xml.EndElement:
			inRow, inVal = endSheetElem(t, inRow, inVal, cellType, shared, &valBuf, &b, &plain)
		}
		if rowCount > MaxXlsxRows {
			break
		}
	}
	writeStr(&b, "</tbody></table>")
	return b.String(), plain.String()
}

func startSheetElem(se xml.StartElement, inRow, inVal bool, cellType string, rowCount, colCount int, b *strings.Builder, valBuf *strings.Builder) (bool, bool, string, int, int) {
	switch se.Name.Local {
	case "row":
		rowCount++
		if rowCount <= MaxXlsxRows {
			writeStr(b, "<tr>")
			return true, false, "", rowCount, 0
		}
		return false, false, "", rowCount, 0
	case "c":
		if inRow && colCount < MaxXlsxCols {
			valBuf.Reset()
			return true, false, xmlAttr(se, "t"), rowCount, colCount + 1
		}
	case "v", "t":
		if inRow {
			return true, true, cellType, rowCount, colCount
		}
	}
	return inRow, inVal, cellType, rowCount, colCount
}

func endSheetElem(ee xml.EndElement, inRow, inVal bool, cellType string, shared []string, valBuf, b, plain *strings.Builder) (bool, bool) {
	switch ee.Name.Local {
	case "v", "t":
		return inRow, false
	case "c":
		if inRow {
			txt := resolveCellValue(valBuf.String(), cellType, shared)
			writeStr(b, "<td>"+html.EscapeString(txt)+"</td>")
			writeStr(plain, txt+"\t")
		}
	case "row":
		if inRow {
			writeStr(b, "</tr>")
			writeByte(plain, '\n')
			return false, false
		}
	}
	return inRow, inVal
}

func resolveCellValue(raw, cellType string, shared []string) string {
	val := strings.TrimSpace(raw)
	if cellType != "s" {
		return val
	}
	idx, err := strconv.Atoi(val)
	if err != nil || idx < 0 || idx >= len(shared) {
		return val
	}
	return shared[idx]
}

func renderPptxPreview(res Result, data []byte) Result {
	files, err := indexZipFiles(data)
	if err != nil {
		res.Reason = "invalid pptx archive"
		return res
	}
	budget := &zipBudget{remaining: MaxTotalDecompress}
	slides := collectNumberedEntries(files, "ppt/slides/slide", ".xml")
	if len(slides) == 0 {
		res.Reason = "no slides found"
		return res
	}
	var b strings.Builder
	var plain strings.Builder
	for i, sp := range slides {
		raw, ok := readZipFile(files, sp, budget)
		if !ok {
			continue
		}
		lines := extractPPTXLines(raw)
		notes := extractPPTXNotes(files, i+1, budget)
		writeStr(&b, `<div class="slide"><div class="slide-num">Slide `)
		writeStr(&b, itoa(i+1))
		writeStr(&b, `</div>`)
		writeStr(&plain, "--- Slide "+itoa(i+1)+" ---\n")
		for _, ln := range lines {
			writeStr(&b, "<p>"+html.EscapeString(ln)+"</p>")
			writeStr(&plain, ln+"\n")
		}
		if len(notes) > 0 {
			writeStr(&b, `<div class="note">`+html.EscapeString(strings.Join(notes, " "))+`</div>`)
		}
		writeStr(&b, `</div>`)
	}
	res.Previewable = true
	res.SlideCount = len(slides)
	res.PlainText = strings.TrimSpace(plain.String())
	res.SandboxHTML = wrapSandboxDocument(res.Filename, b.String())
	return res
}

func extractPPTXNotes(files map[string]*zip.File, slideNum int, budget *zipBudget) []string {
	raw, ok := readZipFile(files, "ppt/notesslides/notesslide"+itoa(slideNum)+".xml", budget)
	if !ok {
		return nil
	}
	return extractPPTXLines(raw)
}

func extractPPTXLines(raw []byte) []string {
	st := pptxTextState{}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		st.step(tok)
	}
	return st.out
}

type pptxTextState struct {
	out []string
	cur strings.Builder
	inP bool
	inT bool
}

func (st *pptxTextState) step(tok xml.Token) {
	switch t := tok.(type) {
	case xml.StartElement:
		st.stepStart(t.Name.Local)
	case xml.CharData:
		if st.inP && st.inT {
			writeBytes(&st.cur, t)
		}
	case xml.EndElement:
		st.stepEnd(t.Name.Local)
	}
}

func (st *pptxTextState) stepStart(local string) {
	if local == "p" {
		st.cur.Reset()
		st.inP = true
	} else if st.inP && local == "t" {
		st.inT = true
	}
}

func (st *pptxTextState) stepEnd(local string) {
	if local == "t" {
		st.inT = false
		return
	}
	if local == "p" && st.inP {
		st.inP = false
		if s := strings.TrimSpace(st.cur.String()); s != "" {
			st.out = append(st.out, s)
		}
	}
}

func collectNumberedEntries(files map[string]*zip.File, prefix, suffix string) []string {
	type numbered struct {
		num  int
		name string
	}
	var items []numbered
	for name := range files {
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
		n, err := strconv.Atoi(mid)
		if err != nil {
			continue
		}
		items = append(items, numbered{num: n, name: name})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].num < items[j].num })
	out := make([]string, len(items))
	for i := range items {
		out[i] = items[i].name
	}
	return out
}

func xmlAttr(se xml.StartElement, local string) string {
	for _, a := range se.Attr {
		if strings.EqualFold(a.Name.Local, local) {
			return a.Value
		}
	}
	return ""
}

func isSafePreviewURL(raw string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "mailto:")
}
