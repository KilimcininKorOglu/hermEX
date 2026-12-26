package sieve

import (
	"bytes"
	"fmt"
	"io"
	stdmime "mime"
	"mime/multipart"
	"strings"
	"unicode/utf8"
)

type mimeNode struct {
	headers   []headerField
	body      []byte
	hasBody   bool
	hasCRLF   bool
	mediaType string
	params    map[string]string
	boundary  string
	preamble  []byte
	epilogue  []byte
	children  []*mimeNode
	parent    *mimeNode
}

func parseMIMETree(raw []byte) *mimeNode {
	hdrBytes, bodyBytes, hasBody, hasCRLF := splitHeaderAndBody(raw)
	fields := parseHeaderFields(string(hdrBytes))
	return buildMIMENode(fields, bodyBytes, hasBody, hasCRLF, 0, nil)
}

func buildMIMENode(fields []headerField, body []byte, hasBody, hasCRLF bool, depth int, parent *mimeNode) *mimeNode {
	n := &mimeNode{
		headers: fields,
		body:    body,
		hasBody: hasBody,
		hasCRLF: hasCRLF,
		parent:  parent,
	}
	n.refreshContentType()
	if depth >= maxBodyDepth || !strings.HasPrefix(n.mediaType, "multipart/") || n.boundary == "" {
		return n
	}
	pre, epi := splitMultipartFrame(body, n.boundary)
	n.preamble = pre
	n.epilogue = epi
	n.children = parseMIMEChildren(body, n.boundary, hasCRLF, depth+1, n)
	return n
}

func (n *mimeNode) refreshContentType() {
	rawCT := nodeHeaderFirst(n.headers, "Content-Type")
	mt, params, err := stdmime.ParseMediaType(rawCT)
	if err != nil || mt == "" {
		n.mediaType = "text/plain"
		n.params = map[string]string{}
		n.boundary = ""
		return
	}
	n.mediaType = strings.ToLower(mt)
	n.params = params
	n.boundary = params["boundary"]
}

func nodeHeaderFirst(headers []headerField, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.name, name) {
			return h.val
		}
	}
	return ""
}

func parseMIMEChildren(body []byte, boundary string, hasCRLF bool, depth int, parent *mimeNode) []*mimeNode {
	mr := multipart.NewReader(bytes.NewReader(capBodyBytes(body)), boundary)
	var out []*mimeNode
	for range 128 {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		data, rerr := readLimited(part, DefaultBodyScanLimit)
		cerr := part.Close()
		if (rerr != nil && rerr != io.EOF) || cerr != nil {
			break
		}
		var fields []headerField
		for k, vals := range part.Header {
			for _, v := range vals {
				fields = append(fields, headerField{name: k, val: v})
			}
		}
		out = append(out, buildMIMENode(fields, data, len(data) > 0, hasCRLF, depth, parent))
	}
	return out
}

func serializeMIMENode(n *mimeNode) []byte {
	eol := "\r\n"
	if !n.hasCRLF {
		eol = "\n"
	}
	var out []byte
	for _, h := range n.headers {
		out = append(out, h.name...)
		out = append(out, ':', ' ')
		out = append(out, h.val...)
		out = append(out, eol...)
	}
	out = append(out, eol...)
	if len(n.children) > 0 && n.boundary != "" {
		return writeSerializedMultipart(out, n, eol)
	}
	return append(out, n.body...)
}

func writeSerializedMultipart(out []byte, n *mimeNode, eol string) []byte {
	if len(n.preamble) > 0 {
		out = append(out, n.preamble...)
		if !bytes.HasSuffix(n.preamble, []byte(eol)) {
			out = append(out, eol...)
		}
	}
	for _, child := range n.children {
		out = append(out, '-', '-')
		out = append(out, n.boundary...)
		out = append(out, eol...)
		out = append(out, serializeMIMENode(child)...)
		out = append(out, eol...)
	}
	out = append(out, '-', '-')
	out = append(out, n.boundary...)
	out = append(out, '-', '-')
	out = append(out, eol...)
	return append(out, n.epilogue...)
}

func (n *mimeNode) walkDescendants(fn func(*mimeNode)) {
	fn(n)
	for _, child := range n.children {
		child.walkDescendants(fn)
	}
}

func (n *mimeNode) replaceWith(headers []headerField, body []byte) {
	n.headers = headers
	n.body = body
	n.hasBody = len(body) > 0
	n.children = nil
	n.preamble = nil
	n.epilogue = nil
	n.refreshContentType()
}

func (sc *Script) validateForEveryPart(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "foreverypart"); err != nil {
		return err
	}
	name := ""
	if len(cmd.Args) == 2 && cmd.Args[0].Kind == ArgTag && cmd.Args[0].Text == "name" && cmd.Args[1].Kind == ArgString && cmd.Args[1].IsConst {
		name = cmd.Args[1].Text
	} else if len(cmd.Args) != 0 {
		return &CompileError{Line: cmd.Line, Message: "foreverypart accepts optional :name <const-string>"}
	}
	if sc.loopDepth >= DefaultMaxForEveryDepth {
		return &CompileError{Line: cmd.Line, Message: "foreverypart nesting depth exceeded"}
	}
	sc.loopDepth++
	sc.loopNames = append(sc.loopNames, name)
	defer func() {
		sc.loopDepth--
		sc.loopNames = sc.loopNames[:len(sc.loopNames)-1]
	}()
	return sc.validateBlock(cmd.Block)
}

func (sc *Script) validateBreak(cmd Command) error {
	if err := sc.requireCap(cmd.Line, "foreverypart"); err != nil {
		return err
	}
	if sc.loopDepth == 0 {
		return &CompileError{Line: cmd.Line, Message: "break requires enclosing foreverypart"}
	}
	if len(cmd.Args) == 0 {
		return nil
	}
	want, err := parseBreakNameArg(cmd)
	if err != nil {
		return err
	}
	for i := len(sc.loopNames) - 1; i >= 0; i-- {
		if sc.loopNames[i] == want {
			return nil
		}
	}
	return &CompileError{Line: cmd.Line, Message: fmt.Sprintf("break :name %q has no matching foreverypart", want)}
}

func parseBreakNameArg(cmd Command) (string, error) {
	if len(cmd.Args) != 2 || cmd.Args[0].Kind != ArgTag || cmd.Args[0].Text != "name" || cmd.Args[1].Kind != ArgString || !cmd.Args[1].IsConst {
		return "", &CompileError{Line: cmd.Line, Message: "break accepts optional :name <const-string>"}
	}
	return cmd.Args[1].Text, nil
}

func (st *evalState) ensureMIMETree() *mimeNode {
	if st.mimeRoot == nil {
		st.mimeRoot = parseMIMETree(st.msg.serialize())
	}
	return st.mimeRoot
}

func (st *evalState) currentMIMENode() *mimeNode {
	if st.curPart != nil {
		return st.curPart
	}
	return st.ensureMIMETree()
}

func (st *evalState) execForEveryPart(cmd Command) error {
	name := ""
	if len(cmd.Args) == 2 && cmd.Args[0].Kind == ArgTag && cmd.Args[0].Text == "name" {
		name = cmd.Args[1].Text
	}
	root := st.currentMIMENode()
	prevPart := st.curPart
	defer func() { st.curPart = prevPart }()
	return st.visitMIMEPart(name, root, cmd.Block)
}

func (st *evalState) visitMIMEPart(loopName string, node *mimeNode, block []Command) error {
	if st.stopped || st.returning {
		return nil
	}
	st.curPart = node
	if err := st.execBlock(block); err != nil {
		return err
	}
	if st.breakPending {
		if st.breakTarget == "" || st.breakTarget == loopName {
			st.breakPending = false
			st.breakTarget = ""
		}
		return nil
	}
	children := append([]*mimeNode(nil), node.children...)
	for _, child := range children {
		if err := st.visitMIMEPart(loopName, child, block); err != nil {
			return err
		}
		if st.breakPending {
			return nil
		}
	}
	return nil
}

func (st *evalState) execBreak(cmd Command) error {
	st.breakPending = true
	st.breakTarget = ""
	if len(cmd.Args) == 2 && cmd.Args[0].Kind == ArgTag && cmd.Args[0].Text == "name" {
		st.breakTarget = cmd.Args[1].Text
	}
	return nil
}

func (st *evalState) execExtractText(cmd Command) error {
	i, mods, first, err := st.parseExtractTextArgs(cmd.Args)
	if err != nil {
		return err
	}
	varName := cmd.Args[i].Text
	if st.curPart == nil {
		return st.writeNamedVar(varName, "")
	}
	n := st.curPart
	cte := nodeHeaderFirst(n.headers, "Content-Transfer-Encoding")
	text := decodeBodyContent(n.body, cte, n.params["charset"], true)
	if first >= 0 && utf8.RuneCountInString(text) > first {
		runes := []rune(text)
		text = string(runes[:first])
	}
	return st.writeNamedVar(varName, applySetModifiers(text, mods))
}

func (st *evalState) parseExtractTextArgs(args []Arg) (int, setModifiers, int, error) {
	var m setModifiers
	first := -1
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		tag := args[i].Text
		if tag == "first" {
			first = int(args[i+1].Num)
			i += 2
			continue
		}
		if err := applyModTag(&m, tag, args[i].Line); err != nil {
			return 0, m, -1, err
		}
		i++
	}
	return i, m, first, nil
}
