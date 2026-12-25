package admin

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	reCSSClass    = regexp.MustCompile(`\.([a-zA-Z][a-zA-Z0-9_-]*)`)
	reCSSComment  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reSVGIconID   = regexp.MustCompile(`id="([^"]+)"`)
	reTemplateAct = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	reStyleBlock  = regexp.MustCompile(`(?s)<style>.*?</style>`)
	reClassAttr   = regexp.MustCompile(`class="([^"]*)"`)
	reTableTag    = regexp.MustCompile(`<table([^>]*)>`)
	rePageHeadH1  = regexp.MustCompile(`<header class="page-head">\s*<h1`)
	reIconRef     = regexp.MustCompile(`(?:icon\s+"([^"]+)"|"Icon"\s+"([^"]+)")`)
	reInlineStyle = regexp.MustCompile(`(?i)\sstyle="`)
)

func loadAdminCSSClasses(t *testing.T) map[string]bool {
	t.Helper()
	classes := make(map[string]bool)
	for _, asset := range []string{"static/style.css", "static/badge.css"} {
		raw, err := fs.ReadFile(staticFS, asset)
		if err != nil {
			t.Fatalf("read %s: %v", asset, err)
		}
		stripped := reCSSComment.ReplaceAllString(string(raw), "")
		for _, m := range reCSSClass.FindAllStringSubmatch(stripped, -1) {
			classes[m[1]] = true
		}
	}
	return classes
}

func loadAdminSVGIcons(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := fs.ReadFile(staticFS, "static/icons.svg")
	if err != nil {
		t.Fatalf("read static/icons.svg: %v", err)
	}
	icons := make(map[string]bool)
	for _, m := range reSVGIconID.FindAllStringSubmatch(string(raw), -1) {
		icons[m[1]] = true
	}
	return icons
}

func checkPageShellRules(t *testing.T, name, raw string) {
	t.Helper()
	if !strings.Contains(raw, `template "sidebar"`) {
		return
	}
	if !strings.Contains(raw, `class="layout"`) {
		t.Errorf("%s: sidebar page missing <div class=\"layout\">", name)
	}
	if strings.Contains(raw, `<main class="content">`) {
		t.Errorf("%s: uses undefined <main class=\"content\"> instead of <main>", name)
	}
	if rePageHeadH1.MatchString(raw) {
		t.Errorf("%s: <header class=\"page-head\"> must wrap <h1> and description in <div>", name)
	}
	cards := strings.Count(raw, `<section class="card"`)
	hasGroup := strings.Contains(raw, `class="stack"`) || strings.Contains(raw, `class="card-grid`) || strings.Contains(raw, `class="tabs"`)
	if cards >= 2 && !hasGroup {
		t.Errorf("%s: has %d <section class=\"card\"> blocks without .stack, .card-grid, or .tabs", name, cards)
	}
}

func checkTableGridRules(t *testing.T, name, cleaned string) {
	t.Helper()
	for _, m := range reTableTag.FindAllStringSubmatch(cleaned, -1) {
		attrs := m[1]
		if !hasGridClass(attrs) {
			t.Errorf("%s: <table> missing grid class (attrs=%q)", name, strings.TrimSpace(attrs))
		}
	}
}

func hasGridClass(attrs string) bool {
	m := reClassAttr.FindStringSubmatch(attrs)
	if len(m) < 2 {
		return false
	}
	for _, tok := range strings.Fields(m[1]) {
		if tok == "grid" {
			return true
		}
	}
	return false
}

func checkCSSClassTokens(t *testing.T, name, cleaned string, cssClasses map[string]bool) {
	t.Helper()
	seen := make(map[string]bool)
	for _, m := range reClassAttr.FindAllStringSubmatch(cleaned, -1) {
		for _, tok := range strings.Fields(m[1]) {
			if seen[tok] || cssClasses[tok] {
				continue
			}
			seen[tok] = true
			t.Errorf("%s: undefined CSS class %q", name, tok)
		}
	}
}

func checkIconReferences(t *testing.T, name, raw string, icons map[string]bool) {
	t.Helper()
	for _, m := range reIconRef.FindAllStringSubmatch(raw, -1) {
		id := m[1]
		if id == "" {
			id = m[2]
		}
		if name == "base.html" && (id == "Title" || id == "Label") {
			continue
		}
		if !icons[id] {
			t.Errorf("%s: missing SVG icon %q in static/icons.svg", name, id)
		}
	}
}

// TestAdminTemplatesConformToLayoutAndCSS verifies every embedded admin panel
// template uses the shared shell layout, styled table.grid markup, defined CSS
// classes, zero inline styles, and defined SVG sprite symbols.
func TestAdminTemplatesConformToLayoutAndCSS(t *testing.T) {
	cssClasses := loadAdminCSSClasses(t)
	icons := loadAdminSVGIcons(t)
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatalf("glob templates: %v", err)
	}
	for _, file := range files {
		rawBytes, readErr := fs.ReadFile(templateFS, file)
		if readErr != nil {
			t.Fatalf("read %s: %v", file, readErr)
		}
		name := filepath.Base(file)
		raw := string(rawBytes)
		noStyle := reStyleBlock.ReplaceAllString(raw, "")
		cleaned := reTemplateAct.ReplaceAllString(noStyle, " ")
		if reInlineStyle.MatchString(cleaned) {
			t.Errorf("%s: contains inline style=\"...\" attribute", name)
		}
		checkPageShellRules(t, name, raw)
		checkTableGridRules(t, name, cleaned)
		checkCSSClassTokens(t, name, cleaned, mergeTemplateStyleClasses(cssClasses, raw))
		checkIconReferences(t, name, raw, icons)
	}
}

func mergeTemplateStyleClasses(base map[string]bool, raw string) map[string]bool {
	styles := reStyleBlock.FindAllString(raw, -1)
	if len(styles) == 0 {
		return base
	}
	merged := make(map[string]bool, len(base)+16)
	for k, v := range base {
		merged[k] = v
	}
	for _, blk := range styles {
		for _, m := range reCSSClass.FindAllStringSubmatch(blk, -1) {
			merged[m[1]] = true
		}
	}
	return merged
}
