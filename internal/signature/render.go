package signature

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/oxcmail"
)

var profilePlaceholderKeys = []string{
	"name", "givenname", "surname", "title", "company",
	"department", "office", "phone", "office_phone",
	"mobile_phone", "email", "domain",
}

// RenderedBlock holds one rendered signature or banner block with its
// sender-scoped deduplication marker.
type RenderedBlock struct {
	Kind     string `json:"kind"`
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Position string `json:"position,omitempty"`
	Marker   string `json:"marker"`
	HTML     string `json:"html"`
	Text     string `json:"text"`
}

// PreviewResult contains rendered HTML/text output for Admin and Webmail live previews.
type PreviewResult struct {
	Matched          bool            `json:"matched"`
	Direction        string          `json:"direction"`
	TemplateID       int64           `json:"template_id,omitempty"`
	TemplateName     string          `json:"template_name,omitempty"`
	SuppressPersonal bool            `json:"suppress_personal,omitempty"`
	SignatureHTML    string          `json:"signature_html,omitempty"`
	SignatureText    string          `json:"signature_text,omitempty"`
	CombinedHTML     string          `json:"combined_html,omitempty"`
	CombinedText     string          `json:"combined_text,omitempty"`
	Banners          []RenderedBlock `json:"banners,omitempty"`
	HasPhoto         bool            `json:"has_photo"`
}

type photoRef struct {
	data      []byte
	mediaType string
	ext       string
	cid       string
	imgTag    string
	used      bool
}

// Preview resolves and renders the matching central signature and banners using
// data URIs for {photo} so browsers can display the preview safely without external requests.
func Preview(dir Directory, sender, direction string, now time.Time, photo []byte) (PreviewResult, error) {
	match, err := Resolve(dir, sender, direction, now)
	if err != nil {
		return PreviewResult{}, err
	}
	res := PreviewResult{
		Direction:        match.Direction,
		SuppressPersonal: match.SuppressPersonal,
	}
	if match.Template == nil && len(match.Banners) == 0 {
		return res, nil
	}
	res.Matched = true
	pRef := buildPhotoRef(photo, sender, true)
	res.HasPhoto = pRef.imgTag != ""
	var sigBlock *RenderedBlock
	if match.Template != nil {
		b := renderSignatureBlock(*match.Template, sender, match.Profile, &pRef)
		sigBlock = &b
		res.TemplateID = match.Template.ID
		res.TemplateName = match.Template.Name
		res.SignatureHTML = b.HTML
		res.SignatureText = b.Text
	}
	res.Banners = renderBannerBlocks(match.Banners, sender, match.Profile, &pRef)
	res.CombinedHTML = joinPreviewHTML(sigBlock, res.Banners)
	res.CombinedText = joinPreviewText(sigBlock, res.Banners)
	return res, nil
}

func senderHash8(sender string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(sender))))
	return hex.EncodeToString(sum[:4])
}

func sigMarker(id int64, sender string) string {
	return `data-hermex-signature="` + strconv.FormatInt(id, 10) + `:` + senderHash8(sender) + `"`
}

func bannerMarker(id int64, sender string) string {
	return `data-hermex-banner="` + strconv.FormatInt(id, 10) + `:` + senderHash8(sender) + `"`
}

func buildPhotoRef(raw []byte, sender string, previewMode bool) photoRef {
	mimeType, ext, ok := sniffSupportedImage(raw)
	if !ok {
		return photoRef{}
	}
	cid := "hermex-sig-photo-" + senderHash8(sender) + "@hermex.local"
	src := "cid:" + cid
	if previewMode {
		src = "data:" + mimeType + ";base64," + base64.StdEncoding.EncodeToString(raw)
	}
	img := `<img src="` + html.EscapeString(src) + `" alt="Photo" style="max-width:96px;max-height:96px;border-radius:50%;vertical-align:middle;" />`
	return photoRef{data: raw, mediaType: mimeType, ext: ext, cid: cid, imgTag: img}
}

func sniffSupportedImage(raw []byte) (mediaType, ext string, ok bool) {
	if len(raw) == 0 {
		return "", "", false
	}
	detected := http.DetectContentType(raw)
	switch detected {
	case "image/jpeg":
		return detected, "jpg", true
	case "image/png":
		return detected, "png", true
	case "image/gif":
		return detected, "gif", true
	case "image/webp":
		return detected, "webp", true
	default:
		return "", "", false
	}
}

func substituteProfile(tpl string, profile map[string]string, escapeHTML bool, pRef *photoRef) string {
	out := tpl
	for i := range profilePlaceholderKeys {
		k := profilePlaceholderKeys[i]
		val := profile[k]
		if escapeHTML {
			val = html.EscapeString(val)
		}
		out = strings.ReplaceAll(out, "{"+k+"}", val)
	}
	if strings.Contains(out, "{photo}") {
		if escapeHTML && pRef != nil && pRef.imgTag != "" {
			pRef.used = true
			out = strings.ReplaceAll(out, "{photo}", pRef.imgTag)
		} else {
			out = strings.ReplaceAll(out, "{photo}", "")
		}
	}
	return out
}

func renderSignatureBlock(tpl directory.CentralSignatureTemplate, sender string, profile map[string]string, pRef *photoRef) RenderedBlock {
	marker := sigMarker(tpl.ID, sender)
	rawHTML := strings.TrimSpace(tpl.HTMLTemplate)
	subHTML := ""
	if rawHTML != "" {
		subHTML = substituteProfile(rawHTML, profile, true, pRef)
	} else {
		subHTML = "<p>" + strings.ReplaceAll(html.EscapeString(substituteProfile(tpl.TextTemplate, profile, false, nil)), "\n", "<br>") + "</p>"
	}
	plain := strings.TrimSpace(tpl.TextTemplate)
	if plain != "" {
		plain = substituteProfile(plain, profile, false, nil)
	} else {
		plain = oxcmail.HTMLText(subHTML)
	}
	return RenderedBlock{
		Kind:   "signature",
		ID:     tpl.ID,
		Name:   tpl.Name,
		Marker: marker,
		HTML:   `<div ` + marker + `>` + subHTML + `</div>`,
		Text:   strings.TrimSpace(plain),
	}
}

func renderBannerBlocks(banners []directory.CampaignBanner, sender string, profile map[string]string, pRef *photoRef) []RenderedBlock {
	if len(banners) == 0 {
		return nil
	}
	out := make([]RenderedBlock, 0, len(banners))
	for i := range banners {
		out = append(out, renderOneBanner(banners[i], sender, profile, pRef))
	}
	return out
}

func renderOneBanner(b directory.CampaignBanner, sender string, profile map[string]string, pRef *photoRef) RenderedBlock {
	marker := bannerMarker(b.ID, sender)
	inner := bannerInnerHTML(b, profile, pRef)
	plain := bannerPlainText(b, profile, inner)
	return RenderedBlock{
		Kind:     "banner",
		ID:       b.ID,
		Name:     b.Name,
		Position: b.Position,
		Marker:   marker,
		HTML:     `<div ` + marker + `>` + inner + `</div>`,
		Text:     strings.TrimSpace(plain),
	}
}

func bannerInnerHTML(b directory.CampaignBanner, profile map[string]string, pRef *photoRef) string {
	if strings.TrimSpace(b.HTMLTemplate) != "" {
		return substituteProfile(b.HTMLTemplate, profile, true, pRef)
	}
	alt := html.EscapeString(defaultAltText(b))
	content := alt
	if b.ImageURL != "" {
		content = `<img src="` + html.EscapeString(b.ImageURL) + `" alt="` + alt + `" style="max-width:100%;height:auto;border:0;" />`
	}
	if b.LinkURL != "" {
		return `<a href="` + html.EscapeString(b.LinkURL) + `" target="_blank" rel="noopener noreferrer">` + content + `</a>`
	}
	return content
}

func defaultAltText(b directory.CampaignBanner) string {
	if strings.TrimSpace(b.AltText) != "" {
		return b.AltText
	}
	return b.Name
}

func bannerPlainText(b directory.CampaignBanner, profile map[string]string, innerHTML string) string {
	if strings.TrimSpace(b.TextTemplate) != "" {
		return substituteProfile(b.TextTemplate, profile, false, nil)
	}
	txt := strings.TrimSpace(oxcmail.HTMLText(innerHTML))
	if txt == "" {
		txt = defaultAltText(b)
	}
	if b.LinkURL != "" && !strings.Contains(txt, b.LinkURL) {
		return strings.TrimSpace(txt + " " + b.LinkURL)
	}
	return txt
}

func partitionBanners(banners []RenderedBlock) (top, above, below []RenderedBlock) {
	for i := range banners {
		switch banners[i].Position {
		case directory.BannerPosTopOfMessage:
			top = append(top, banners[i])
		case directory.BannerPosAboveSignature:
			above = append(above, banners[i])
		default:
			below = append(below, banners[i])
		}
	}
	return top, above, below
}

func joinPreviewHTML(sig *RenderedBlock, banners []RenderedBlock) string {
	top, above, below := partitionBanners(banners)
	var parts []string
	for i := range top {
		parts = append(parts, top[i].HTML)
	}
	for i := range above {
		parts = append(parts, above[i].HTML)
	}
	if sig != nil {
		parts = append(parts, sig.HTML)
	}
	for i := range below {
		parts = append(parts, below[i].HTML)
	}
	return strings.Join(parts, "\n")
}

func joinPreviewText(sig *RenderedBlock, banners []RenderedBlock) string {
	top, above, below := partitionBanners(banners)
	var parts []string
	appendNonEmptyText := func(list []RenderedBlock) {
		for i := range list {
			if list[i].Text != "" {
				parts = append(parts, list[i].Text)
			}
		}
	}
	appendNonEmptyText(top)
	appendNonEmptyText(above)
	if sig != nil && sig.Text != "" {
		parts = append(parts, sig.Text)
	}
	appendNonEmptyText(below)
	return strings.Join(parts, "\n\n")
}
