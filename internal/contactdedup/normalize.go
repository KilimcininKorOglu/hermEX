package contactdedup

import (
	"net/mail"
	"sort"
	"strings"
	"unicode"
)

var turkishFoldReplacer = strings.NewReplacer(
	"İ", "i",
	"I", "i",
	"ı", "i",
	"Ş", "s",
	"ş", "s",
	"Ğ", "g",
	"ğ", "g",
	"Ü", "u",
	"ü", "u",
	"Ö", "o",
	"ö", "o",
	"Ç", "c",
	"ç", "c",
	"â", "a",
	"Â", "a",
	"î", "i",
	"Î", "i",
	"û", "u",
	"Û", "u",
	"é", "e",
	"è", "e",
	"ê", "e",
	"ë", "e",
	"á", "a",
	"à", "a",
	"ä", "a",
	"ó", "o",
	"ò", "o",
	"ß", "ss",
)

// NormalizeEmail lowers and extracts the bare addr-spec from raw email text.
func NormalizeEmail(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "<>" {
		return ""
	}
	if addr, err := mail.ParseAddress(s); err == nil {
		return strings.ToLower(strings.TrimSpace(addr.Address))
	}
	return strings.ToLower(strings.Trim(s, "<>"))
}

// CanonicalEmail strips any RFC 5233 +subaddress tag from the local part.
func CanonicalEmail(raw string) string {
	em := NormalizeEmail(raw)
	local, domain, ok := strings.Cut(em, "@")
	if !ok || local == "" || domain == "" {
		return ""
	}
	if plus := strings.IndexByte(local, '+'); plus > 0 {
		local = local[:plus]
	}
	return local + "@" + domain
}

// NormalizePhone extracts ASCII digits and the trailing 10-digit suffix when present.
func NormalizePhone(raw string) (fullDigits string, tail10 string) {
	b := make([]byte, 0, len(raw))
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b = append(b, byte(r))
		}
	}
	fullDigits = string(b)
	if len(fullDigits) >= 10 {
		tail10 = fullDigits[len(fullDigits)-10:]
	}
	return fullDigits, tail10
}

// FoldText normalizes Turkish and accented characters, strips punctuation, and collapses whitespace.
func FoldText(raw string) string {
	folded := strings.ToLower(turkishFoldReplacer.Replace(strings.TrimSpace(raw)))
	var b strings.Builder
	prevSpace := true
	for _, r := range folded {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if _, err := b.WriteRune(r); err != nil {
				return ""
			}
			prevSpace = false
			continue
		}
		if !prevSpace {
			if err := b.WriteByte(' '); err != nil {
				return ""
			}
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

// NameSimilarity computes a [0,1] similarity score combining Jaro-Winkler and token-sorted forms.
func NameSimilarity(a, b string) float64 {
	fa := FoldText(a)
	fb := FoldText(b)
	if len([]rune(fa)) < 3 || len([]rune(fb)) < 3 {
		return 0
	}
	if fa == fb {
		return 1.0
	}
	sa := sortedTokens(fa)
	sb := sortedTokens(fb)
	if sa == sb {
		return 1.0
	}
	jwDirect := jaroWinkler(fa, fb)
	jwSorted := jaroWinkler(sa, sb)
	jac := tokenJaccard(fa, fb)
	best := jwDirect
	if jwSorted > best {
		best = jwSorted
	}
	if jac > best {
		best = jac
	}
	return best
}

func sortedTokens(folded string) string {
	toks := strings.Fields(folded)
	sort.Strings(toks)
	return strings.Join(toks, " ")
}

func tokenJaccard(a, b string) float64 {
	sa := map[string]bool{}
	for _, tok := range strings.Fields(a) {
		sa[tok] = true
	}
	sb := map[string]bool{}
	for _, tok := range strings.Fields(b) {
		sb[tok] = true
	}
	if len(sa) == 0 || len(sb) == 0 {
		return 0
	}
	inter := 0
	for tok := range sa {
		if sb[tok] {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func jaroWinkler(a, b string) float64 {
	j := jaroSimilarity([]rune(a), []rune(b))
	if j <= 0 {
		return 0
	}
	ra := []rune(a)
	rb := []rune(b)
	prefix := 0
	maxP := min(4, len(ra), len(rb))
	for prefix < maxP && ra[prefix] == rb[prefix] {
		prefix++
	}
	return j + float64(prefix)*0.1*(1.0-j)
}

func jaroSimilarity(ra, rb []rune) float64 {
	la, lb := len(ra), len(rb)
	if la == 0 || lb == 0 {
		return 0
	}
	matchDist := max(la, lb)/2 - 1
	if matchDist < 0 {
		matchDist = 0
	}
	aMatch, bMatch, matches := markJaroMatches(ra, rb, matchDist)
	if matches == 0 {
		return 0
	}
	trans := countJaroTranspositions(ra, rb, aMatch, bMatch)
	fm := float64(matches)
	return (fm/float64(la) + fm/float64(lb) + (fm-float64(trans)/2.0)/fm) / 3.0
}

func markJaroMatches(ra, rb []rune, dist int) ([]bool, []bool, int) {
	aMatch := make([]bool, len(ra))
	bMatch := make([]bool, len(rb))
	matches := 0
	for i := range ra {
		start := max(0, i-dist)
		end := min(len(rb)-1, i+dist)
		for j := start; j <= end; j++ {
			if bMatch[j] || ra[i] != rb[j] {
				continue
			}
			aMatch[i] = true
			bMatch[j] = true
			matches++
			break
		}
	}
	return aMatch, bMatch, matches
}

func countJaroTranspositions(ra, rb []rune, aMatch, bMatch []bool) int {
	k := 0
	trans := 0
	for i := range ra {
		if !aMatch[i] {
			continue
		}
		for !bMatch[k] {
			k++
		}
		if ra[i] != rb[k] {
			trans++
		}
		k++
	}
	return trans
}
