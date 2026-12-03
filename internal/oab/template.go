package oab

const (
	tmplHeaderBytes     = 12
	tmplEntryBytes      = 32
	tmplSlotCount       = 7
	tmplNamesStructLen  = 16
	tmplOOTCountLen     = 4
	tmplFixedTableBytes = tmplHeaderBytes + tmplSlotCount*tmplEntryBytes + tmplNamesStructLen + tmplOOTCountLen
	tmplRowBytes        = 36
	tmplVersion         = uint32(7)
)

type tmplControlRow struct {
	xPos, deltaX, yPos, deltaY uint32
	ctrlType, ctrlFlags        uint32
	dwType, ulSize             uint32
	text                       string
}

type tmplEntrySpec struct {
	slot     int
	dn       string
	dispName string
	rows     []tmplControlRow
}

// BuildDisplayTemplate produces an uncompressed [MS-OXOAB] §2.2 Display Template
// file (ulVersion = 7) containing [MS-OXOABKT] §2.2.2.1 TRowSet dialog layouts
// for Mail User, Distribution List, Forum, Agent, and Remote MailUser entries.
func BuildDisplayTemplate(orgName string) []byte {
	org := sanitizeTemplateToken(orgName)
	if org == "" {
		org = "hermex"
	}
	specs := defaultTemplateSpecs(org)
	buf := make([]byte, tmplFixedTableBytes)
	putU32(buf[0:4], tmplVersion)
	putU32(buf[4:8], 0)
	putU32(buf[8:12], 0)

	for i := range specs {
		spec := specs[i]
		entryOff := tmplHeaderBytes + spec.slot*tmplEntryBytes
		dnOff := len(buf)
		buf = append(buf, spec.dn...)
		buf = append(buf, 0)
		putU32(buf[entryOff:entryOff+4], safeU32(dnOff))
		putU32(buf[entryOff+4:entryOff+8], safeU32(len(spec.dn)+1))

		tOff := len(buf)
		tBlob := encodeTemplateTRowSet(spec.rows)
		buf = append(buf, tBlob...)
		putU32(buf[entryOff+8:entryOff+12], safeU32(tOff))
		putU32(buf[entryOff+12:entryOff+16], safeU32(len(tBlob)))

		dispOff := len(buf)
		buf = append(buf, spec.dispName...)
		buf = append(buf, 0)
		putU32(buf[entryOff+24:entryOff+28], safeU32(dispOff))
		putU32(buf[entryOff+28:entryOff+32], safeU32(len(spec.dispName)+1))
	}
	return buf
}

func safeU32(v int) uint32 {
	if v < 0 {
		return 0
	}
	// #nosec G115 -- display template byte offsets are within a few kilobytes
	return uint32(v)
}

func defaultTemplateSpecs(org string) []tmplEntrySpec {
	baseRows := func(kindLabel string) []tmplControlRow {
		return []tmplControlRow{
			{ctrlType: 8, text: kindLabel},
			{xPos: 10, deltaX: 80, yPos: 12, deltaY: 12, ctrlType: 0, text: "&Display name:"},
			{xPos: 95, deltaX: 200, yPos: 10, deltaY: 14, ctrlType: 1, ctrlFlags: 2, dwType: 0x3001001F, ulSize: 256, text: "*"},
			{xPos: 10, deltaX: 80, yPos: 32, deltaY: 12, ctrlType: 0, text: "&E-mail:"},
			{xPos: 95, deltaX: 200, yPos: 30, deltaY: 14, ctrlType: 1, ctrlFlags: 2, dwType: 0x39FE001F, ulSize: 256, text: "*"},
		}
	}
	dn := func(cn string) string {
		return "/o=" + org + "/cn=Display-Templates/cn=409/cn=" + cn
	}
	return []tmplEntrySpec{
		{slot: 0, dn: dn("Mail-User"), dispName: "User", rows: baseRows("General")},
		{slot: 1, dn: dn("Distribution-List"), dispName: "Distribution List", rows: baseRows("General")},
		{slot: 2, dn: dn("Forum"), dispName: "Public Folder", rows: baseRows("General")},
		{slot: 3, dn: dn("Agent"), dispName: "Mail Agent", rows: baseRows("General")},
		{slot: 6, dn: dn("Remote-Mail-User"), dispName: "Contact", rows: baseRows("General")},
	}
}

func encodeTemplateTRowSet(rows []tmplControlRow) []byte {
	hdrBytes := 8 + len(rows)*tmplRowBytes
	out := make([]byte, hdrBytes)
	putU32(out[0:4], 1) // TRowSet Type = 1 ([MS-OXOABKT] §2.2.2.1.1)
	putU32(out[4:8], safeU32(len(rows)))
	for i := range rows {
		r := rows[i]
		off := 8 + i*tmplRowBytes
		putU32(out[off:off+4], r.xPos)
		putU32(out[off+4:off+8], r.deltaX)
		putU32(out[off+8:off+12], r.yPos)
		putU32(out[off+12:off+16], r.deltaY)
		putU32(out[off+16:off+20], r.ctrlType)
		putU32(out[off+20:off+24], r.ctrlFlags)
		putU32(out[off+24:off+28], r.dwType)
		putU32(out[off+28:off+32], r.ulSize)
		strOff := len(out)
		out = append(out, r.text...)
		out = append(out, 0)
		putU32(out[off+32:off+36], safeU32(strOff))
	}
	return out
}

func sanitizeTemplateToken(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b = append(b, c)
		}
	}
	return string(b)
}
