// Package rss parses RSS 2.0, RSS 1.0 (RDF), and Atom 1.0 feeds safely,
// fetches remote feeds behind ssrfguard, and formats entries as MIME messages.
package rss

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/url"
	"strings"
	"time"
)

// MaxFeedItemsParse bounds the number of entries returned from a single document.
const MaxFeedItemsParse = 200

// Feed is the normalized representation of an RSS or Atom document.
type Feed struct {
	Title string
	Link  string
	Items []Entry
}

// Entry is one normalized article inside an RSS or Atom feed.
type Entry struct {
	Key       string
	Title     string
	Link      string
	Author    string
	Summary   string
	Content   string
	Published time.Time
}

type rss2Doc struct {
	Channel rss2Channel `xml:"channel"`
}

type rss2Channel struct {
	Title string     `xml:"title"`
	Link  string     `xml:"link"`
	Items []rss2Item `xml:"item"`
}

type rss2Item struct {
	GUID        string `xml:"guid"`
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Author      string `xml:"author"`
	Creator     string `xml:"creator"`
	Description string `xml:"description"`
	Content     string `xml:"encoded"`
	PubDate     string `xml:"pubDate"`
}

type rdfDoc struct {
	Channel rss2Channel `xml:"channel"`
	Items   []rdfItem   `xml:"item"`
}

type rdfItem struct {
	About       string `xml:"about,attr"`
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Creator     string `xml:"creator"`
	Description string `xml:"description"`
	Content     string `xml:"encoded"`
	Date        string `xml:"date"`
}

type atomDoc struct {
	Title   string      `xml:"title"`
	Links   []atomLink  `xml:"link"`
	Entries []atomEntry `xml:"entry"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type atomEntry struct {
	ID        string     `xml:"id"`
	Title     string     `xml:"title"`
	Links     []atomLink `xml:"link"`
	Author    string     `xml:"author>name"`
	Summary   string     `xml:"summary"`
	Content   string     `xml:"content"`
	Published string     `xml:"published"`
	Updated   string     `xml:"updated"`
}

// Parse parses an RSS 2.0, RSS 1.0 (RDF), or Atom 1.0 XML document.
// Custom DTD entity declarations are refused to prevent entity expansion attacks.
func Parse(raw []byte) (Feed, error) {
	if bytes.Contains(bytes.ToUpper(raw), []byte("<!ENTITY")) {
		return Feed{}, errors.New("rss: XML entity declarations are not allowed")
	}
	rootName, err := detectRootElement(raw)
	if err != nil {
		return Feed{}, err
	}
	switch strings.ToLower(rootName) {
	case "rss":
		return parseRSS2(raw)
	case "rdf":
		return parseRDF(raw)
	case "feed":
		return parseAtom(raw)
	default:
		return Feed{}, fmt.Errorf("rss: unsupported root element %q", rootName)
	}
}

func newFeedDecoder(raw []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Entity = xml.HTMLEntity
	dec.Strict = false
	return dec
}

func detectRootElement(raw []byte) (string, error) {
	dec := newFeedDecoder(raw)
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", errors.New("rss: empty XML document")
			}
			return "", fmt.Errorf("rss: invalid XML: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local, nil
		}
	}
}

func parseRSS2(raw []byte) (Feed, error) {
	var doc rss2Doc
	if err := newFeedDecoder(raw).Decode(&doc); err != nil {
		return Feed{}, fmt.Errorf("rss: decode RSS 2.0: %w", err)
	}
	out := Feed{
		Title: strings.TrimSpace(doc.Channel.Title),
		Link:  sanitizeHTTPURL(doc.Channel.Link),
		Items: make([]Entry, 0, min(len(doc.Channel.Items), MaxFeedItemsParse)),
	}
	for i := range doc.Channel.Items {
		if len(out.Items) >= MaxFeedItemsParse {
			break
		}
		it := doc.Channel.Items[i]
		out.Items = append(out.Items, buildEntry(
			it.GUID, it.Title, it.Link, firstNonEmpty(it.Creator, it.Author),
			it.Description, it.Content, parseFeedTime(it.PubDate),
		))
	}
	return out, nil
}

func parseRDF(raw []byte) (Feed, error) {
	var doc rdfDoc
	if err := newFeedDecoder(raw).Decode(&doc); err != nil {
		return Feed{}, fmt.Errorf("rss: decode RSS 1.0: %w", err)
	}
	out := Feed{
		Title: strings.TrimSpace(doc.Channel.Title),
		Link:  sanitizeHTTPURL(doc.Channel.Link),
		Items: make([]Entry, 0, min(len(doc.Items), MaxFeedItemsParse)),
	}
	for i := range doc.Items {
		if len(out.Items) >= MaxFeedItemsParse {
			break
		}
		it := doc.Items[i]
		out.Items = append(out.Items, buildEntry(
			firstNonEmpty(it.About, it.Link), it.Title, it.Link, it.Creator,
			it.Description, it.Content, parseFeedTime(it.Date),
		))
	}
	return out, nil
}

func parseAtom(raw []byte) (Feed, error) {
	var doc atomDoc
	if err := newFeedDecoder(raw).Decode(&doc); err != nil {
		return Feed{}, fmt.Errorf("rss: decode Atom 1.0: %w", err)
	}
	out := Feed{
		Title: strings.TrimSpace(doc.Title),
		Link:  pickAtomLink(doc.Links),
		Items: make([]Entry, 0, min(len(doc.Entries), MaxFeedItemsParse)),
	}
	for i := range doc.Entries {
		if len(out.Items) >= MaxFeedItemsParse {
			break
		}
		en := doc.Entries[i]
		pub := parseFeedTime(firstNonEmpty(en.Published, en.Updated))
		out.Items = append(out.Items, buildEntry(
			en.ID, en.Title, pickAtomLink(en.Links), en.Author,
			en.Summary, en.Content, pub,
		))
	}
	return out, nil
}

func buildEntry(id, title, link, author, summary, content string, pub time.Time) Entry {
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "(Untitled)"
	}
	cleanLink := sanitizeHTTPURL(link)
	if pub.IsZero() {
		pub = time.Now().UTC()
	}
	keySource := firstNonEmpty(strings.TrimSpace(id), cleanLink, cleanTitle+"|"+pub.UTC().Format(time.RFC3339))
	sum := sha256.Sum256([]byte(keySource))
	return Entry{
		Key:       hex.EncodeToString(sum[:]),
		Title:     cleanTitle,
		Link:      cleanLink,
		Author:    strings.TrimSpace(author),
		Summary:   strings.TrimSpace(summary),
		Content:   strings.TrimSpace(content),
		Published: pub.UTC(),
	}
}

func pickAtomLink(links []atomLink) string {
	fallback := ""
	for i := range links {
		clean := sanitizeHTTPURL(links[i].Href)
		if clean == "" {
			continue
		}
		if links[i].Rel == "" || strings.EqualFold(links[i].Rel, "alternate") {
			return clean
		}
		if fallback == "" {
			fallback = clean
		}
	}
	return fallback
}

func sanitizeHTTPURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return u.String()
}

var feedTimeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	time.RFC1123Z,
	time.RFC1123,
	time.RFC822Z,
	time.RFC822,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02",
}

func parseFeedTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for i := range feedTimeLayouts {
		if t, err := time.Parse(feedTimeLayouts[i], s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if s := strings.TrimSpace(vals[i]); s != "" {
			return s
		}
	}
	return ""
}

func cleanHeaderValue(raw string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	return strings.TrimSpace(r.Replace(raw))
}

// BuildMIME encodes an Entry as a read-only HTML RFC 5322 message suitable for
// storage in a mailbox RSS folder. Webmail sanitizes HTML bodies before rendering.
func BuildMIME(feedName, feedURL string, entry Entry) []byte {
	safeFeed := cleanHeaderValue(feedName)
	if safeFeed == "" {
		safeFeed = "RSS Feed"
	}
	fromName := mime.QEncoding.Encode("utf-8", safeFeed)
	subj := mime.QEncoding.Encode("utf-8", cleanHeaderValue(entry.Title))
	msgID := fmt.Sprintf("<rss-%s@hermex.local>", entry.Key[:24])
	body := firstNonEmpty(entry.Content, entry.Summary)
	if body == "" {
		body = html.EscapeString(entry.Title)
	}
	lines := []string{
		"From: " + fromName + " <rss@feeds.invalid>\r\n",
		"Subject: " + subj + "\r\n",
		"Date: " + entry.Published.UTC().Format(time.RFC1123Z) + "\r\n",
		"Message-ID: " + msgID + "\r\n",
	}
	if entry.Link != "" {
		lines = append(lines, "X-RSS-Link: "+cleanHeaderValue(entry.Link)+"\r\n")
	}
	if safeURL := sanitizeHTTPURL(feedURL); safeURL != "" {
		lines = append(lines, "X-RSS-Feed: "+cleanHeaderValue(safeURL)+"\r\n")
	}
	lines = append(lines,
		"MIME-Version: 1.0\r\n",
		"Content-Type: text/html; charset=utf-8\r\n\r\n",
		wrapHTMLBody(body, entry.Link, entry.Author, safeFeed),
	)
	return []byte(strings.Join(lines, ""))
}

func wrapHTMLBody(body, link, author, feedName string) string {
	var parts []string
	parts = append(parts, body)
	meta := html.EscapeString(feedName)
	if author != "" {
		meta += " - " + html.EscapeString(author)
	}
	if link != "" {
		escLink := html.EscapeString(link)
		parts = append(parts, `<hr><p><a href="`+escLink+`" target="_blank" rel="noopener noreferrer">`+escLink+`</a> (`+meta+`)</p>`)
	} else {
		parts = append(parts, `<hr><p>`+meta+`</p>`)
	}
	return strings.Join(parts, "\n")
}
