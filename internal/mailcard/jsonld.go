package mailcard

import (
	"encoding/json"
	"strings"

	"golang.org/x/net/html"
)

func extractJSONLD(doc *html.Node) []rawEntity {
	var blocks []string
	collectJSONLDBlocks(doc, &blocks)
	var out []rawEntity
	for i := range blocks {
		out = append(out, decodeJSONLDBlock(blocks[i])...)
	}
	return out
}

func collectJSONLDBlocks(n *html.Node, blocks *[]string) {
	if n == nil || len(*blocks) >= maxJSONLDBlocks {
		return
	}
	if n.Type == html.ElementNode && strings.EqualFold(n.Data, "script") && isJSONLDScript(n) {
		txt := strings.TrimSpace(nodeText(n))
		if txt != "" {
			*blocks = append(*blocks, txt)
		}
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectJSONLDBlocks(c, blocks)
		if len(*blocks) >= maxJSONLDBlocks {
			return
		}
	}
}

func isJSONLDScript(n *html.Node) bool {
	for i := range n.Attr {
		if !strings.EqualFold(n.Attr[i].Key, "type") {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(n.Attr[i].Val))
		if semi := strings.IndexByte(val, ';'); semi >= 0 {
			val = strings.TrimSpace(val[:semi])
		}
		return val == "application/ld+json"
	}
	return false
}

func decodeJSONLDBlock(raw string) []rawEntity {
	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return nil
	}
	var out []rawEntity
	flattenJSONLDValue(decoded, 0, &out)
	return out
}

func flattenJSONLDValue(val any, depth int, out *[]rawEntity) {
	if depth > maxParseDepth || val == nil {
		return
	}
	switch v := val.(type) {
	case []any:
		for i := range v {
			flattenJSONLDValue(v[i], depth+1, out)
		}
	case map[string]any:
		if graph, ok := v["@graph"]; ok {
			flattenJSONLDValue(graph, depth+1, out)
		}
		if schemaTypeOf(v) != "" {
			*out = append(*out, rawEntity{source: "jsonld", node: v})
		}
	}
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	collectNodeText(n, &b, 0)
	return b.String()
}

func collectNodeText(n *html.Node, b *strings.Builder, depth int) {
	if n == nil || depth > maxParseDepth*4 || b.Len() > defaultMaxBytes {
		return
	}
	if n.Type == html.TextNode {
		if _, err := b.WriteString(n.Data); err != nil {
			return
		}
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectNodeText(c, b, depth+1)
	}
}
