package oab

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

// ManifestFileRef describes one downloadable OAB file inside an <OAL> entry.
type ManifestFileRef struct {
	Seq              int
	Ver              int
	Size             int64
	UncompressedSize int64
	SHA              string
	LangID           string
	Type             string
	File             string
}

// ManifestOAL represents one <OAL> address list published inside oab.xml ([MS-OXWOAB] §3.1.5.1).
type ManifestOAL struct {
	ID        string
	DN        string
	Name      string
	Full      ManifestFileRef
	Templates []ManifestFileRef
	Diffs     []ManifestFileRef
}

type xmlOABDoc struct {
	XMLName xml.Name    `xml:"OAB"`
	OALs    []xmlOALDoc `xml:"OAL"`
}

type xmlOALDoc struct {
	ID        string       `xml:"id,attr"`
	DN        string       `xml:"dn,attr"`
	Name      string       `xml:"name,attr"`
	Full      xmlFileDoc   `xml:"Full"`
	Templates []xmlTmplDoc `xml:"Template"`
	Diffs     []xmlFileDoc `xml:"Diff"`
}

type xmlFileDoc struct {
	Seq              string `xml:"seq,attr"`
	Ver              string `xml:"ver,attr"`
	Size             string `xml:"size,attr"`
	UncompressedSize string `xml:"uncompressedsize,attr"`
	SHA              string `xml:"SHA,attr"`
	Value            string `xml:",chardata"`
}

type xmlTmplDoc struct {
	Seq              string `xml:"seq,attr"`
	Ver              string `xml:"ver,attr"`
	Size             string `xml:"size,attr"`
	UncompressedSize string `xml:"uncompressedsize,attr"`
	SHA              string `xml:"SHA,attr"`
	LangID           string `xml:"langid,attr"`
	Type             string `xml:"type,attr"`
	Value            string `xml:",chardata"`
}

// BuildManifest encodes an [MS-OXWOAB] §3.1.5.1 compliant UTF-8 oab.xml manifest.
func BuildManifest(oals []ManifestOAL) ([]byte, error) {
	if len(oals) == 0 {
		return nil, fmt.Errorf("oab: manifest requires at least one OAL")
	}
	doc := xmlOABDoc{OALs: make([]xmlOALDoc, len(oals))}
	for i := range oals {
		oalDoc, err := toXMLOAL(oals[i])
		if err != nil {
			return nil, err
		}
		doc.OALs[i] = oalDoc
	}
	var buf bytes.Buffer
	if _, err := buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n"); err != nil {
		return nil, err
	}
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "\t")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := buf.WriteByte('\n'); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func toXMLOAL(o ManifestOAL) (xmlOALDoc, error) {
	if len(o.Templates) == 0 {
		return xmlOALDoc{}, fmt.Errorf("oab: OAL %q requires at least one display template", o.Name)
	}
	doc := xmlOALDoc{
		ID:        o.ID,
		DN:        o.DN,
		Name:      o.Name,
		Full:      toXMLFileDoc(o.Full),
		Templates: make([]xmlTmplDoc, len(o.Templates)),
		Diffs:     make([]xmlFileDoc, len(o.Diffs)),
	}
	for i := range o.Templates {
		doc.Templates[i] = toXMLTmplDoc(o.Templates[i])
	}
	for i := range o.Diffs {
		doc.Diffs[i] = toXMLFileDoc(o.Diffs[i])
	}
	return doc, nil
}

func toXMLFileDoc(f ManifestFileRef) xmlFileDoc {
	return xmlFileDoc{
		Seq:              strconv.Itoa(f.Seq),
		Ver:              strconv.Itoa(f.Ver),
		Size:             strconv.FormatInt(f.Size, 10),
		UncompressedSize: strconv.FormatInt(f.UncompressedSize, 10),
		SHA:              f.SHA,
		Value:            f.File,
	}
}

func toXMLTmplDoc(f ManifestFileRef) xmlTmplDoc {
	return xmlTmplDoc{
		Seq:              strconv.Itoa(f.Seq),
		Ver:              strconv.Itoa(f.Ver),
		Size:             strconv.FormatInt(f.Size, 10),
		UncompressedSize: strconv.FormatInt(f.UncompressedSize, 10),
		SHA:              f.SHA,
		LangID:           f.LangID,
		Type:             f.Type,
		Value:            f.File,
	}
}

// ParseManifest decodes an oab.xml manifest into ManifestOAL structs.
func ParseManifest(xmlBytes []byte) ([]ManifestOAL, error) {
	var doc xmlOABDoc
	if err := xml.Unmarshal(xmlBytes, &doc); err != nil {
		return nil, err
	}
	out := make([]ManifestOAL, len(doc.OALs))
	for i := range doc.OALs {
		oal, err := fromXMLOAL(doc.OALs[i])
		if err != nil {
			return nil, err
		}
		out[i] = oal
	}
	return out, nil
}

func fromXMLOAL(d xmlOALDoc) (ManifestOAL, error) {
	full, err := fromXMLFileDoc(d.Full)
	if err != nil {
		return ManifestOAL{}, err
	}
	tmpls := make([]ManifestFileRef, len(d.Templates))
	for i := range d.Templates {
		tRef, err := fromXMLTmplDoc(d.Templates[i])
		if err != nil {
			return ManifestOAL{}, err
		}
		tmpls[i] = tRef
	}
	diffs := make([]ManifestFileRef, len(d.Diffs))
	for i := range d.Diffs {
		df, err := fromXMLFileDoc(d.Diffs[i])
		if err != nil {
			return ManifestOAL{}, err
		}
		diffs[i] = df
	}
	return ManifestOAL{ID: d.ID, DN: d.DN, Name: d.Name, Full: full, Templates: tmpls, Diffs: diffs}, nil
}

func fromXMLFileDoc(d xmlFileDoc) (ManifestFileRef, error) {
	seq, err := strconv.Atoi(strings.TrimSpace(d.Seq))
	if err != nil {
		return ManifestFileRef{}, err
	}
	ver, err := strconv.Atoi(strings.TrimSpace(d.Ver))
	if err != nil {
		return ManifestFileRef{}, err
	}
	sz, err := strconv.ParseInt(strings.TrimSpace(d.Size), 10, 64)
	if err != nil {
		return ManifestFileRef{}, err
	}
	usz, err := strconv.ParseInt(strings.TrimSpace(d.UncompressedSize), 10, 64)
	if err != nil {
		return ManifestFileRef{}, err
	}
	return ManifestFileRef{
		Seq: seq, Ver: ver, Size: sz, UncompressedSize: usz,
		SHA: strings.TrimSpace(d.SHA), File: strings.TrimSpace(d.Value),
	}, nil
}

func fromXMLTmplDoc(d xmlTmplDoc) (ManifestFileRef, error) {
	base, err := fromXMLFileDoc(xmlFileDoc{
		Seq: d.Seq, Ver: d.Ver, Size: d.Size,
		UncompressedSize: d.UncompressedSize, SHA: d.SHA, Value: d.Value,
	})
	if err != nil {
		return ManifestFileRef{}, err
	}
	base.LangID = strings.TrimSpace(d.LangID)
	base.Type = strings.TrimSpace(d.Type)
	return base, nil
}
