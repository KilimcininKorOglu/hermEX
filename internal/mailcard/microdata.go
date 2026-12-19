package mailcard

import (
	"strings"

	"golang.org/x/net/html"
)

func extractMicrodata(doc *html.Node) []rawEntity {
	var out []rawEntity
	walkMicrodata(doc, 0, &out)
	return out
}

func walkMicrodata(n *html.Node, depth int, out *[]rawEntity) {
	if n == nil || depth > maxParseDepth*4 {
		return
	}
	if n.Type == html.ElementNode && hasAttr(n, "itemscope") {
		if t := microdataItemType(n); t != "" {
			node := parseMicrodataScope(n, t, 0)
			*out = append(*out, rawEntity{source: "microdata", node: node})
			return
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkMicrodata(c, depth+1, out)
	}
}

func parseMicrodataScope(root *html.Node, itemType string, depth int) map[string]any {
	obj := map[string]any{"@type": itemType}
	if depth >= maxParseDepth {
		return obj
	}
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		collectMicrodataProps(c, obj, depth+1)
	}
	return obj
}

func collectMicrodataProps(n *html.Node, obj map[string]any, depth int) {
	if n == nil || n.Type != html.ElementNode || depth > maxParseDepth*4 {
		return
	}
	prop := strings.TrimSpace(attrVal(n, "itemprop"))
	isScope := hasAttr(n, "itemscope")
	if prop != "" {
		val := microdataPropValue(n, isScope, depth)
		appendMicrodataProp(obj, prop, val)
		if isScope {
			return
		}
	}
	if isScope {
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectMicrodataProps(c, obj, depth+1)
	}
}

func microdataPropValue(n *html.Node, isScope bool, depth int) any {
	if isScope {
		return parseMicrodataScope(n, microdataItemType(n), depth)
	}
	for _, key := range []string{"content", "datetime", "href", "src"} {
		if v := strings.TrimSpace(attrVal(n, key)); v != "" {
			return v
		}
	}
	return strings.TrimSpace(nodeText(n))
}

func appendMicrodataProp(obj map[string]any, prop string, val any) {
	if val == nil {
		return
	}
	for _, name := range strings.Fields(prop) {
		if existing, exists := obj[name]; exists {
			if list, ok := existing.([]any); ok {
				obj[name] = append(list, val)
			} else {
				obj[name] = []any{existing, val}
			}
			continue
		}
		obj[name] = val
	}
}

func microdataItemType(n *html.Node) string {
	raw := strings.TrimSpace(attrVal(n, "itemtype"))
	for _, tok := range strings.Fields(raw) {
		if name := stripSchemaPrefix(tok); name != "" {
			return name
		}
	}
	return ""
}

func hasAttr(n *html.Node, key string) bool {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			return true
		}
	}
	return false
}

func attrVal(n *html.Node, key string) string {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			return n.Attr[i].Val
		}
	}
	return ""
}
