package docpreview

import (
	"html"
	"strings"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcical"
	"hermex/internal/oxvcard"
)

func renderICSPreview(res Result, data []byte) Result {
	stream, err := oxcical.ParseCalendarStream(data)
	if err != nil {
		res.Reason = "invalid iCalendar payload"
		return res
	}
	events := make([]ICSEventPreview, 0, len(stream.Series))
	var b strings.Builder
	var plain strings.Builder
	for _, s := range stream.Series {
		ev := ICSEventPreview{
			UID:      s.UID,
			Summary:  s.Summary,
			Location: s.Location,
			Start:    formatPreviewTime(s.Start, s.AllDay),
			End:      formatPreviewTime(s.End, s.AllDay),
			AllDay:   s.AllDay,
		}
		events = append(events, ev)
		writeICSCard(&b, &plain, ev)
	}
	res.Previewable = true
	res.Events = events
	res.PlainText = strings.TrimSpace(plain.String())
	res.SandboxHTML = wrapSandboxDocument(res.Filename, b.String())
	return res
}

func writeICSCard(b, plain *strings.Builder, ev ICSEventPreview) {
	writeStr(b, `<div class="card"><h3>`)
	writeStr(b, html.EscapeString(nonEmpty(ev.Summary, "(Untitled event)")))
	writeStr(b, `</h3>`)
	if ev.Start != "" {
		writeStr(b, `<div class="meta-row"><span class="meta-key">Start</span><span>`+html.EscapeString(ev.Start)+`</span></div>`)
	}
	if ev.End != "" {
		writeStr(b, `<div class="meta-row"><span class="meta-key">End</span><span>`+html.EscapeString(ev.End)+`</span></div>`)
	}
	if ev.Location != "" {
		writeStr(b, `<div class="meta-row"><span class="meta-key">Location</span><span>`+html.EscapeString(ev.Location)+`</span></div>`)
	}
	writeStr(b, `</div>`)
	writeStr(plain, ev.Summary+" | "+ev.Start+" - "+ev.End+" | "+ev.Location+"\n")
}

func formatPreviewTime(t time.Time, allDay bool) string {
	if t.IsZero() {
		return ""
	}
	if allDay {
		return t.Format("2006-01-02")
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

type memPropAllocator struct {
	next uint16
	ids  map[mapi.PropertyName]uint16
}

func newMemPropAllocator() *memPropAllocator {
	return &memPropAllocator{next: 0x8000, ids: map[mapi.PropertyName]uint16{}}
}

func (a *memPropAllocator) resolve(create bool, names []mapi.PropertyName) ([]uint16, error) {
	out := make([]uint16, len(names))
	for i, n := range names {
		id, ok := a.ids[n]
		if !ok && create {
			id = a.next
			a.next++
			a.ids[n] = id
		}
		out[i] = id
	}
	return out, nil
}

func (a *memPropAllocator) tag(name mapi.PropertyName) mapi.PropTag {
	id, ok := a.ids[name]
	if !ok || id == 0 {
		return 0
	}
	return mapi.MakeTag(id, mapi.PtUnicode)
}

func renderVCFPreview(res Result, data []byte) Result {
	alloc := newMemPropAllocator()
	items, err := oxvcard.ImportAll(data, oxvcard.Options{Resolver: alloc.resolve})
	if err != nil {
		res.Reason = "invalid vCard payload"
		return res
	}
	cards := make([]VCFCardPreview, 0, len(items))
	var b strings.Builder
	var plain strings.Builder
	for _, it := range items {
		if it.Error != "" {
			continue
		}
		card := vcfCardFromItem(it, alloc)
		cards = append(cards, card)
		writeVCFCard(&b, &plain, card)
	}
	if len(cards) == 0 {
		res.Reason = "no valid vCard entries"
		return res
	}
	res.Previewable = true
	res.Contacts = cards
	res.PlainText = strings.TrimSpace(plain.String())
	res.SandboxHTML = wrapSandboxDocument(res.Filename, b.String())
	return res
}

func vcfCardFromItem(it oxvcard.ImportedItem, alloc *memPropAllocator) VCFCardPreview {
	if it.IsGroup {
		return VCFCardPreview{Name: it.GroupName, Emails: it.Members, IsGroup: true}
	}
	props := it.Message.Props
	card := VCFCardPreview{
		Name:  propStr(props, mapi.PrDisplayName),
		Org:   propStr(props, mapi.PrCompanyName),
		Title: propStr(props, mapi.PrTitle),
	}
	emailTags := []mapi.PropTag{
		mapi.PrEmailAddress,
		alloc.tag(mapi.NameEmail1Address),
		alloc.tag(mapi.NameEmail2Address),
		alloc.tag(mapi.NameEmail3Address),
	}
	for _, tag := range emailTags {
		if tag != 0 {
			if v := propStr(props, tag); v != "" {
				card.Emails = append(card.Emails, v)
			}
		}
	}
	for _, tag := range []mapi.PropTag{mapi.PrBusinessTelephoneNumber, mapi.PrMobileTelephoneNumber, mapi.PrHomeTelephoneNumber} {
		if v := propStr(props, tag); v != "" {
			card.Phones = append(card.Phones, v)
		}
	}
	return card
}

func writeVCFCard(b, plain *strings.Builder, c VCFCardPreview) {
	writeStr(b, `<div class="card"><h3>`)
	writeStr(b, html.EscapeString(nonEmpty(c.Name, "(Unnamed contact)")))
	if c.IsGroup {
		writeStr(b, ` <span class="badge">Group</span>`)
	}
	writeStr(b, `</h3>`)
	if c.Title != "" || c.Org != "" {
		writeStr(b, `<p class="muted">`+html.EscapeString(strings.Trim(c.Title+" - "+c.Org, " -"))+`</p>`)
	}
	if len(c.Emails) > 0 {
		writeStr(b, `<div class="meta-row"><span class="meta-key">Email</span><span>`+html.EscapeString(strings.Join(c.Emails, ", "))+`</span></div>`)
	}
	if len(c.Phones) > 0 {
		writeStr(b, `<div class="meta-row"><span class="meta-key">Phone</span><span>`+html.EscapeString(strings.Join(c.Phones, ", "))+`</span></div>`)
	}
	writeStr(b, `</div>`)
	writeStr(plain, c.Name+" "+strings.Join(c.Emails, ", ")+" "+strings.Join(c.Phones, ", ")+"\n")
}

func propStr(props mapi.PropertyValues, tag mapi.PropTag) string {
	v, ok := props.Get(tag)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
