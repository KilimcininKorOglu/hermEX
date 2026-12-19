package recurring

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// RenderTemplate expands {date}, {week}, {month}, {year}, and {run_number}
// using the rule timezone. Subject newlines are stripped to prevent header
// injection, and placeholder values are HTML-escaped when isHTML is true.
func RenderTemplate(subjectTpl, bodyTpl string, isHTML bool, fireTime time.Time, tz string, runNumber int) (string, string) {
	loc := loadLocationOrUTC(tz)
	local := fireTime.In(loc)
	isoYear, isoWeek := local.ISOWeek()
	vals := map[string]string{
		"{date}":       local.Format("2006-01-02"),
		"{week}":       fmt.Sprintf("%04d-W%02d", isoYear, isoWeek),
		"{month}":      local.Format("2006-01"),
		"{year}":       fmt.Sprintf("%04d", local.Year()),
		"{run_number}": fmt.Sprintf("%d", runNumber),
	}
	subj := replacePlaceholders(subjectTpl, vals, false)
	subj = strings.ReplaceAll(strings.ReplaceAll(subj, "\r", " "), "\n", " ")
	body := replacePlaceholders(bodyTpl, vals, isHTML)
	return strings.TrimSpace(subj), body
}

func replacePlaceholders(tpl string, vals map[string]string, escape bool) string {
	out := tpl
	for key, val := range vals {
		rep := val
		if escape {
			rep = html.EscapeString(val)
		}
		out = strings.ReplaceAll(out, key, rep)
	}
	return out
}

func loadLocationOrUTC(tz string) *time.Location {
	name := strings.TrimSpace(tz)
	if name == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}
