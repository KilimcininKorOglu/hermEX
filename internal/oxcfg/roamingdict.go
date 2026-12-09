package oxcfg

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
)

// RoamingDictEntry holds one typed key/value pair of an [MS-OXOCFG] 2.2.5.1
// PidTagRoamingDictionary stream, preserving EWS UserConfiguration types.
type RoamingDictEntry struct {
	KeyType   string
	KeyValues []string
	ValType   string
	ValValues []string
}

type xmlUserConfigDoc struct {
	XMLName xml.Name       `xml:"UserConfiguration"`
	Info    xmlUCInfo      `xml:"Info"`
	Data    xmlUCDataBlock `xml:"Data"`
}

type xmlUCInfo struct {
	Version string `xml:"version,attr"`
}

type xmlUCDataBlock struct {
	Entries []xmlUCEntry `xml:"e"`
}

type xmlUCEntry struct {
	K string `xml:"k,attr"`
	V string `xml:"v,attr"`
}

var dictTypeToCode = map[string]string{
	"Boolean":           "3",
	"Integer32":         "9",
	"UnsignedInteger32": "10",
	"Integer64":         "11",
	"UnsignedInteger64": "12",
	"DateTime":          "16",
	"String":            "18",
	"StringArray":       "19",
	"ByteArray":         "20",
	"Byte":              "21",
}

var codeToDictType = map[string]string{
	"3":  "Boolean",
	"9":  "Integer32",
	"10": "UnsignedInteger32",
	"11": "Integer64",
	"12": "UnsignedInteger64",
	"16": "DateTime",
	"18": "String",
	"19": "StringArray",
	"20": "ByteArray",
	"21": "Byte",
}

func encodeDictValue(typ string, vals []string) (string, error) {
	code, ok := dictTypeToCode[typ]
	if !ok {
		code = "18"
	}
	if typ == "StringArray" || len(vals) > 1 {
		b, err := json.Marshal(vals)
		if err != nil {
			return "", err
		}
		return code + "-" + string(b), nil
	}
	val := ""
	if len(vals) == 1 {
		val = vals[0]
	}
	return code + "-" + val, nil
}

func decodeDictPart(raw string) (typ string, vals []string) {
	code, rest, ok := strings.Cut(raw, "-")
	if !ok {
		return "String", []string{raw}
	}
	mapped, known := codeToDictType[code]
	if !known {
		return "String", []string{raw}
	}
	if mapped == "StringArray" {
		var arr []string
		if err := json.Unmarshal([]byte(rest), &arr); err == nil {
			return mapped, arr
		}
	}
	return mapped, []string{rest}
}

// EncodeRoamingDictionary serializes entries into the [MS-OXOCFG] 2.2.5.1
// XML document carried by PidTagRoamingDictionary (0x7C070102).
func EncodeRoamingDictionary(entries []RoamingDictEntry) ([]byte, error) {
	doc := xmlUserConfigDoc{
		Info: xmlUCInfo{Version: "Exchange.12"},
	}
	doc.Data.Entries = make([]xmlUCEntry, 0, len(entries))
	for i := range entries {
		e := entries[i]
		k, err := encodeDictValue(e.KeyType, e.KeyValues)
		if err != nil {
			return nil, fmt.Errorf("oxcfg: encode dictionary key: %w", err)
		}
		v, err := encodeDictValue(e.ValType, e.ValValues)
		if err != nil {
			return nil, fmt.Errorf("oxcfg: encode dictionary value: %w", err)
		}
		doc.Data.Entries = append(doc.Data.Entries, xmlUCEntry{K: k, V: v})
	}
	raw, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("oxcfg: marshal roaming dictionary: %w", err)
	}
	return append([]byte(xml.Header), raw...), nil
}

// DecodeRoamingDictionary parses an [MS-OXOCFG] 2.2.5.1 XML dictionary document.
func DecodeRoamingDictionary(raw []byte) ([]RoamingDictEntry, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var doc xmlUserConfigDoc
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("oxcfg: decode roaming dictionary: %w", err)
	}
	if doc.XMLName.Local != "UserConfiguration" {
		return nil, fmt.Errorf("oxcfg: unexpected root element %q", doc.XMLName.Local)
	}
	out := make([]RoamingDictEntry, 0, len(doc.Data.Entries))
	for i := range doc.Data.Entries {
		kt, kv := decodeDictPart(doc.Data.Entries[i].K)
		vt, vv := decodeDictPart(doc.Data.Entries[i].V)
		out = append(out, RoamingDictEntry{KeyType: kt, KeyValues: kv, ValType: vt, ValValues: vv})
	}
	return out, nil
}
