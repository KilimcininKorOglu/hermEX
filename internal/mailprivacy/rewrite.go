package mailprivacy

import (
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Options configures RewriteHTML behavior for one email render.
type Options struct {
	ProxyEnabled        bool
	BlockTrackers       bool
	StripTrackingParams bool
	Matcher             DomainMatcher
	ProxyURL            func(targetURL string) string
}

// BlockedTracker summarizes one neutralized tracking image or CSS resource.
type BlockedTracker struct {
	Domain string `json:"domain,omitempty"`
	Reason string `json:"reason"`
}

// Report captures privacy-protection metrics produced by RewriteHTML.
type Report struct {
	ProxiedImages   int              `json:"proxiedImages"`
	BlockedTrackers int              `json:"blockedTrackers"`
	BlockedDomains  []string         `json:"blockedDomains,omitempty"`
	Trackers        []BlockedTracker `json:"trackers,omitempty"`
	StrippedParams  int              `json:"strippedParams"`
	CleanedLinks    int              `json:"cleanedLinks"`
}

var cssURLPattern = regexp.MustCompile(`(?i)url\(\s*(['"]?)([^'")]+)['"]?\s*\)`)

// RewriteHTML parses rawHTML safely, blocks tracking pixels and CSS trackers,
// strips tracking query parameters, and rewrites legitimate remote image URLs
// through opts.ProxyURL when enabled.
func RewriteHTML(rawHTML string, opts Options) (string, Report) {
	if strings.TrimSpace(rawHTML) == "" {
		return rawHTML, Report{}
	}
	ctxNode := &html.Node{Type: html.ElementNode, DataAtom: atom.Body, Data: "body"}
	nodes, err := html.ParseFragment(strings.NewReader(rawHTML), ctxNode)
	if err != nil {
		return rawHTML, Report{}
	}
	rw := &htmlRewriter{opts: opts, domains: make(map[string]bool)}
	for i := range nodes {
		rw.walk(nodes[i])
	}
	out, rErr := renderFragmentNodes(nodes)
	if rErr != nil {
		return rawHTML, Report{}
	}
	rw.report.BlockedDomains = sortedKeys(rw.domains)
	return out, rw.report
}

type htmlRewriter struct {
	opts    Options
	report  Report
	domains map[string]bool
}

func (rw *htmlRewriter) recordBlocked(domain, reason string) {
	rw.report.BlockedTrackers++
	clean := normalizeDomain(domain)
	if clean != "" {
		rw.domains[clean] = true
	}
	rw.report.Trackers = append(rw.report.Trackers, BlockedTracker{Domain: clean, Reason: reason})
}

func (rw *htmlRewriter) walk(n *html.Node) {
	if n == nil {
		return
	}
	if n.Type == html.ElementNode {
		rw.rewriteElement(n)
	}
	for ch := n.FirstChild; ch != nil; ch = ch.NextSibling {
		rw.walk(ch)
	}
}

func (rw *htmlRewriter) rewriteElement(n *html.Node) {
	switch strings.ToLower(n.Data) {
	case "img":
		rw.rewriteImg(n)
	case "a":
		rw.rewriteAnchor(n)
	}
	rw.rewriteBackgroundAttr(n)
	rw.rewriteStyleAttr(n)
}

func (rw *htmlRewriter) rewriteImg(n *html.Node) {
	src, hasSrc := attrValue(n, "src")
	if hasSrc {
		rw.rewriteImgSrc(n, src)
	}
	if srcset, hasSet := attrValue(n, "srcset"); hasSet {
		next := rw.rewriteSrcset(n, srcset)
		setAttr(n, "srcset", next)
	}
}

func (rw *htmlRewriter) rewriteImgSrc(n *html.Node, rawSrc string) {
	src := strings.TrimSpace(rawSrc)
	if !isRemoteURL(src) {
		return
	}
	u := parseRemoteURL(src)
	if u == nil {
		return
	}
	if reason, blocked := rw.imageBlockReason(n, u); blocked {
		removeAttr(n, "src")
		removeAttr(n, "srcset")
		rw.recordBlocked(u.Hostname(), reason)
		return
	}
	next := rw.cleanAndProxy(u.String())
	setAttr(n, "src", next)
}

func (rw *htmlRewriter) rewriteSrcset(n *html.Node, raw string) string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if entry, keep := rw.rewriteSrcsetCandidate(n, parts[i]); keep {
			out = append(out, entry)
		}
	}
	return strings.Join(out, ", ")
}

func (rw *htmlRewriter) rewriteSrcsetCandidate(n *html.Node, raw string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return "", false
	}
	if !isRemoteURL(fields[0]) {
		return strings.Join(fields, " "), true
	}
	u := parseRemoteURL(fields[0])
	if u == nil {
		return "", false
	}
	if reason, blocked := rw.imageBlockReason(n, u); blocked {
		rw.recordBlocked(u.Hostname(), reason)
		return "", false
	}
	fields[0] = rw.cleanAndProxy(u.String())
	return strings.Join(fields, " "), true
}

func (rw *htmlRewriter) imageBlockReason(n *html.Node, u *url.URL) (string, bool) {
	if !rw.opts.BlockTrackers {
		return "", false
	}
	if reason, blocked := MatchTrackerURL(u, rw.opts.Matcher); blocked {
		return reason, true
	}
	if isPixelElement(n) {
		return ReasonPixelSize, true
	}
	if hasHiddenStyle(n) {
		return ReasonHiddenStyle, true
	}
	return "", false
}

func (rw *htmlRewriter) rewriteAnchor(n *html.Node) {
	if !rw.opts.StripTrackingParams {
		return
	}
	href, ok := attrValue(n, "href")
	if !ok || !isRemoteURL(href) {
		return
	}
	cleaned, count := StripTrackingParams(strings.TrimSpace(href))
	if count > 0 {
		setAttr(n, "href", cleaned)
		rw.report.StrippedParams += count
		rw.report.CleanedLinks++
	}
}

func (rw *htmlRewriter) rewriteBackgroundAttr(n *html.Node) {
	bg, ok := attrValue(n, "background")
	if !ok || !isRemoteURL(bg) {
		return
	}
	u := parseRemoteURL(bg)
	if u == nil {
		return
	}
	if rw.opts.BlockTrackers {
		if reason, blocked := MatchTrackerURL(u, rw.opts.Matcher); blocked {
			removeAttr(n, "background")
			rw.recordBlocked(u.Hostname(), reason)
			return
		}
	}
	setAttr(n, "background", rw.cleanAndProxy(u.String()))
}

func (rw *htmlRewriter) rewriteStyleAttr(n *html.Node) {
	style, ok := attrValue(n, "style")
	if !ok || !strings.Contains(strings.ToLower(style), "url(") {
		return
	}
	next := cssURLPattern.ReplaceAllStringFunc(style, func(match string) string {
		return rw.rewriteCSSURLMatch(match)
	})
	setAttr(n, "style", next)
}

func (rw *htmlRewriter) rewriteCSSURLMatch(match string) string {
	sub := cssURLPattern.FindStringSubmatch(match)
	if len(sub) < 3 {
		return match
	}
	raw := strings.TrimSpace(sub[2])
	if !isRemoteURL(raw) {
		return match
	}
	u := parseRemoteURL(raw)
	if u == nil {
		return "none"
	}
	if rw.opts.BlockTrackers {
		if reason, blocked := MatchTrackerURL(u, rw.opts.Matcher); blocked {
			rw.recordBlocked(u.Hostname(), reason)
			return "none"
		}
	}
	proxied := rw.cleanAndProxy(u.String())
	return "url('" + proxied + "')"
}

func (rw *htmlRewriter) cleanAndProxy(raw string) string {
	target := raw
	if rw.opts.StripTrackingParams {
		cleaned, count := StripTrackingParams(raw)
		target = cleaned
		rw.report.StrippedParams += count
	}
	if rw.opts.ProxyEnabled && rw.opts.ProxyURL != nil {
		if p := rw.opts.ProxyURL(target); p != "" {
			rw.report.ProxiedImages++
			return p
		}
	}
	return target
}

func isRemoteURL(raw string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(trimmed, "https://") ||
		strings.HasPrefix(trimmed, "http://") ||
		strings.HasPrefix(trimmed, "//")
}

func parseRemoteURL(raw string) *url.URL {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "//") {
		trimmed = "https:" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil
	}
	return u
}

func isPixelElement(n *html.Node) bool {
	w, hasW := parseDimAttr(n, "width")
	h, hasH := parseDimAttr(n, "height")
	if hasW && hasH && w <= 1 && h <= 1 {
		return true
	}
	sw, hasSW := parseStyleDim(n, "width")
	sh, hasSH := parseStyleDim(n, "height")
	return hasSW && hasSH && sw <= 1 && sh <= 1
}

func parseDimAttr(n *html.Node, name string) (float64, bool) {
	val, ok := attrValue(n, name)
	if !ok {
		return 0, false
	}
	return parseCSSNumber(val)
}

func parseStyleDim(n *html.Node, prop string) (float64, bool) {
	val, ok := styleProp(n, prop)
	if !ok {
		return 0, false
	}
	return parseCSSNumber(val)
}

func parseCSSNumber(raw string) (float64, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, "px")
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func hasHiddenStyle(n *html.Node) bool {
	if val, ok := styleProp(n, "display"); ok && strings.EqualFold(strings.TrimSpace(val), "none") {
		return true
	}
	if val, ok := styleProp(n, "visibility"); ok && strings.EqualFold(strings.TrimSpace(val), "hidden") {
		return true
	}
	if val, ok := styleProp(n, "opacity"); ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil && f == 0 {
			return true
		}
	}
	return false
}

func styleProp(n *html.Node, target string) (string, bool) {
	style, ok := attrValue(n, "style")
	if !ok {
		return "", false
	}
	decls := strings.Split(style, ";")
	for i := range decls {
		k, v, found := strings.Cut(decls[i], ":")
		if found && strings.EqualFold(strings.TrimSpace(k), target) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func attrValue(n *html.Node, key string) (string, bool) {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			return n.Attr[i].Val, true
		}
	}
	return "", false
}

func setAttr(n *html.Node, key, val string) {
	for i := range n.Attr {
		if strings.EqualFold(n.Attr[i].Key, key) {
			n.Attr[i].Val = val
			return
		}
	}
	n.Attr = append(n.Attr, html.Attribute{Key: key, Val: val})
}

func removeAttr(n *html.Node, key string) {
	out := n.Attr[:0]
	for i := range n.Attr {
		if !strings.EqualFold(n.Attr[i].Key, key) {
			out = append(out, n.Attr[i])
		}
	}
	n.Attr = out
}

func renderFragmentNodes(nodes []*html.Node) (string, error) {
	var buf bytes.Buffer
	for i := range nodes {
		if err := html.Render(&buf, nodes[i]); err != nil {
			return "", err
		}
	}
	return buf.String(), nil
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
