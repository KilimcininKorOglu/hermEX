package imap

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	stdmime "mime"
	"strings"

	"golang.org/x/text/cases"
)

const (
	defaultIMAPLang       = "i-default"
	defaultIMAPComparator = "i;unicode-casemap"
)

var supportedIMAPLangs = []string{"EN", "TR", "i-default"}

var supportedIMAPComparators = []string{
	"i;unicode-casemap",
	"i;ascii-casemap",
	"i;octet",
}

// turkishResponses maps common server status response suffixes to Turkish
// (RFC 5255 section 3). Leading [RESP-CODE] tokens are preserved verbatim.
// #nosec G101 -- localized IMAP status strings, not credentials
var turkishResponses = map[string]string{
	"CAPABILITY completed":                         "CAPABILITY tamamlandı",
	"NOOP completed":                               "NOOP tamamlandı",
	"LOGOUT completed":                             "LOGOUT tamamlandı",
	"CHECK completed":                              "CHECK tamamlandı",
	"ID completed":                                 "ID tamamlandı",
	"ENABLE completed":                             "ENABLE tamamlandı",
	"NAMESPACE completed":                          "NAMESPACE tamamlandı",
	"STATUS completed":                             "STATUS tamamlandı",
	"LIST completed":                               "LIST tamamlandı",
	"LSUB completed":                               "LSUB tamamlandı",
	"SELECT completed":                             "SELECT tamamlandı",
	"EXAMINE completed":                            "EXAMINE tamamlandı",
	"CREATE completed":                             "CREATE tamamlandı",
	"DELETE completed":                             "DELETE tamamlandı",
	"RENAME completed":                             "RENAME tamamlandı",
	"FETCH completed":                              "FETCH tamamlandı",
	"UID FETCH completed":                          "UID FETCH tamamlandı",
	"STORE completed":                              "STORE tamamlandı",
	"UID STORE completed":                          "UID STORE tamamlandı",
	"SEARCH completed":                             "SEARCH tamamlandı",
	"UID SEARCH completed":                         "UID SEARCH tamamlandı",
	"SORT completed":                               "SORT tamamlandı",
	"UID SORT completed":                           "UID SORT tamamlandı",
	"THREAD completed":                             "THREAD tamamlandı",
	"UID THREAD completed":                         "UID THREAD tamamlandı",
	"COPY completed":                               "COPY tamamlandı",
	"UID COPY completed":                           "UID COPY tamamlandı",
	"MOVE completed":                               "MOVE tamamlandı",
	"UID MOVE completed":                           "UID MOVE tamamlandı",
	"APPEND completed":                             "APPEND tamamlandı",
	"EXPUNGE completed":                            "EXPUNGE tamamlandı",
	"UID EXPUNGE completed":                        "UID EXPUNGE tamamlandı",
	"CLOSE completed":                              "CLOSE tamamlandı",
	"UNSELECT completed":                           "UNSELECT tamamlandı",
	"CONVERSIONS completed":                        "CONVERSIONS tamamlandı",
	"CONVERT completed":                            "CONVERT tamamlandı",
	"UID CONVERT completed":                        "UID CONVERT tamamlandı",
	"COMPARATOR completed":                         "COMPARATOR tamamlandı",
	"must authenticate first":                      "önce kimlik doğrulaması gerekli",
	"no mailbox selected":                          "seçili posta kutusu yok",
	"no such mailbox":                              "posta kutusu bulunamadı",
	"mailbox is read-only":                         "posta kutusu salt okunur",
	"invalid credentials":                          "geçersiz kimlik bilgileri",
	"unknown or unimplemented command":             "bilinmeyen veya desteklenmeyen komut",
	"invalid mailbox name":                         "geçersiz posta kutusu adı",
	"no matching comparator":                       "eşleşen comparator bulunamadı",
	"Supported languages have been enumerated":     "Desteklenen diller listelendi",
	"Now speaking Turkish":                         "Dil Türkçe olarak ayarlandı",
	"Now speaking English":                         "Now speaking English",
	"All conversions failed":                       "Tüm dönüşümler başarısız oldu",
	"Some conversions failed":                      "Bazı dönüşümler başarısız oldu",
	"Too many messages to copy, try a smaller set": "Kopyalanacak ileti sayısı sınırı aşıldı, daha küçük bir aralık deneyin",
	"Message numbers are not allowed once UIDONLY is enabled": "UIDONLY etkinken ileti sıra numaraları kullanılamaz",
}

func (c *conn) effectiveLang() string {
	if c == nil || c.lang == "" {
		return defaultIMAPLang
	}
	return c.lang
}

func (c *conn) effectiveComparator() string {
	if c == nil || c.comparator == "" {
		return defaultIMAPComparator
	}
	return c.comparator
}

// cmdLanguage handles RFC 5255 section 3.2 LANGUAGE in all connection states.
func (c *conn) cmdLanguage(tag string, args []token) {
	if len(args) == 0 {
		c.untagged("LANGUAGE (%s)", strings.Join(supportedIMAPLangs, " "))
		c.ok(tag, "Supported languages have been enumerated")
		return
	}
	ranges, ok := parseArgStrings(args)
	if !ok {
		c.bad(tag, "invalid LANGUAGE argument")
		return
	}
	selected := negotiateLanguage(ranges)
	if selected == "" {
		c.no(tag, unsupportedLangText(c.effectiveLang(), ranges[0]))
		return
	}
	c.lang = selected
	c.untagged("LANGUAGE (%s)", selected)
	if c.state != stateNotAuth {
		c.emitNamespaceUntagged()
	}
	c.ok(tag, languageSelectedText(selected))
}

func parseArgStrings(args []token) ([]string, bool) {
	out := make([]string, 0, len(args))
	for _, t := range args {
		s, ok := t.str()
		if !ok || s == "" {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// negotiateLanguage matches RFC 4647 basic language ranges against supported tags.
func negotiateLanguage(ranges []string) string {
	for _, r := range ranges {
		norm := strings.ToLower(strings.TrimSpace(r))
		if norm == "default" || norm == "i-default" {
			return defaultIMAPLang
		}
		if norm == "en" || strings.HasPrefix(norm, "en-") {
			return "EN"
		}
		if norm == "tr" || strings.HasPrefix(norm, "tr-") {
			return "TR"
		}
	}
	return ""
}

func unsupportedLangText(active, requested string) string {
	if active == "TR" {
		return "Desteklenmeyen dil " + requested
	}
	return "Unsupported language " + requested
}

func languageSelectedText(selected string) string {
	if selected == "TR" {
		return "Dil Türkçe olarak ayarlandı"
	}
	return "Now speaking English"
}

func (c *conn) localizeResp(text string) string {
	if c.effectiveLang() != "TR" {
		return text
	}
	if strings.HasPrefix(text, "[") {
		if end := strings.IndexByte(text, ']'); end > 0 && end+1 < len(text) && text[end+1] == ' ' {
			prefix := text[:end+2]
			suffix := text[end+2:]
			if tr, ok := turkishResponses[suffix]; ok {
				return prefix + tr
			}
			return text
		}
	}
	if tr, ok := turkishResponses[text]; ok {
		return tr
	}
	return text
}

// formatNamespaceEntry renders a NAMESPACE entry, adding RFC 5255 section 3.4
// TRANSLATION when the connection selected a localized language.
func (c *conn) formatNamespaceEntry(prefix, trLabel string) string {
	wire := c.encodeMailboxName(prefix)
	if c.effectiveLang() == "TR" && trLabel != "" {
		trWire := encodeMUTF7(trLabel)
		if c.utf8Mode() {
			trWire = trLabel
		}
		return fmt.Sprintf(`(%s %s "TRANSLATION" (%s))`, quoteString(wire), quoteString(hierarchySep), c.wireQuoted(trWire))
	}
	return fmt.Sprintf(`(%s %s)`, quoteString(wire), quoteString(hierarchySep))
}

// cmdComparator handles RFC 5255 section 4.7 COMPARATOR (I18NLEVEL=2).
func (c *conn) cmdComparator(tag string, args []token) {
	if c.state == stateNotAuth {
		c.no(tag, "must authenticate first")
		return
	}
	if len(args) == 0 {
		c.untagged("COMPARATOR %s", c.effectiveComparator())
		c.ok(tag, "COMPARATOR completed")
		return
	}
	patterns, ok := parseArgStrings(args)
	if !ok {
		c.bad(tag, "invalid COMPARATOR argument")
		return
	}
	matches := matchComparators(patterns)
	if len(matches) == 0 {
		c.no(tag, "[BADCOMPARATOR] no matching comparator")
		return
	}
	c.comparator = matches[0]
	if len(matches) > 1 {
		c.untagged("COMPARATOR %s (%s)", matches[0], strings.Join(matches, " "))
	} else {
		c.untagged("COMPARATOR %s", matches[0])
	}
	c.ok(tag, "COMPARATOR completed")
}

func matchComparators(patterns []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, pat := range patterns {
		for _, cand := range matchingComparatorsForPattern(pat) {
			if !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
			}
		}
	}
	return out
}

func matchingComparatorsForPattern(pat string) []string {
	norm := strings.ToLower(strings.TrimSpace(pat))
	if norm == "default" {
		return []string{defaultIMAPComparator}
	}
	var out []string
	for _, comp := range supportedIMAPComparators {
		if comparatorWildMatch(norm, comp) {
			out = append(out, comp)
		}
	}
	return out
}

func comparatorWildMatch(pattern, name string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return pattern == name
}

// decodeMIMEHeaderWords decodes RFC 2047 encoded words per RFC 5255 section 4.6(a).
func decodeMIMEHeaderWords(s string) string {
	if !strings.Contains(s, "=?") {
		return s
	}
	dec := stdmime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			b, err := io.ReadAll(input)
			if err != nil {
				return nil, err
			}
			txt, ok := decodeBytesStrict(b, charset)
			if !ok {
				return nil, errProtocol
			}
			return bytes.NewReader([]byte(txt)), nil
		},
	}
	out, err := dec.DecodeHeader(s)
	if err != nil {
		return s
	}
	return out
}

// foldForComparator normalizes text according to the active RFC 4790 comparator.
func foldForComparator(comparator, s string) string {
	switch comparator {
	case "i;octet":
		return s
	case "i;ascii-casemap":
		return foldASCIIOnly(s)
	default:
		return cases.Fold().String(s)
	}
}

func foldASCIIOnly(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b[i] = ch
	}
	return string(b)
}

func compContains(comparator, haystack, needle string) bool {
	if comparator == "" {
		comparator = defaultIMAPComparator
	}
	return strings.Contains(foldForComparator(comparator, haystack), foldForComparator(comparator, needle))
}

func compCompare(comparator, a, b string) int {
	if comparator == "" {
		comparator = defaultIMAPComparator
	}
	return cmp.Compare(foldForComparator(comparator, a), foldForComparator(comparator, b))
}
