package oxcfg

import (
	"encoding/xml"
	"fmt"
)

// MRMConfigClass is the message class of the Inbox FAI item carrying Messaging
// Records Management policy metadata ([MS-OXOCFG] §2.2.5.2.3).
const MRMConfigClass = "IPM.Configuration.MRM"

// MRMTagEntry is one tag descriptor serialized into IPM.Configuration.MRM.
type MRMTagEntry struct {
	GUID          string
	Name          string
	Type          string
	Category      string
	RetentionDays int
	Action        string
	IsVisible     bool
}

type xmlMRMRoot struct {
	XMLName xml.Name   `xml:"UserConfiguration"`
	Info    xmlMRMInfo `xml:"Info"`
}

type xmlMRMInfo struct {
	Version string     `xml:"version,attr"`
	Data    xmlMRMData `xml:"Data"`
}

type xmlMRMData struct {
	PolicyName  string          `xml:"policyName,attr,omitempty"`
	Hold        xmlMRMHold      `xml:"RetentionHold"`
	DefaultTags []xmlMRMTagsRow `xml:"PolicyTag"`
	ArchiveTags []xmlMRMTagsRow `xml:"ArchiveTag"`
}

type xmlMRMHold struct {
	Enabled bool   `xml:"enabled,attr"`
	Comment string `xml:"comment,attr,omitempty"`
}

type xmlMRMTagsRow struct {
	GUID          string `xml:"guid,attr"`
	Name          string `xml:"name,attr"`
	Type          string `xml:"type,attr"`
	Category      string `xml:"category,attr,omitempty"`
	RetentionDays int    `xml:"retentionPeriod,attr"`
	Action        string `xml:"retentionAction,attr"`
	IsVisible     bool   `xml:"isVisible,attr"`
}

// BuildMRMConfigXML renders an [MS-OXOCFG] §2.2.5.2.3 XML payload for the
// mailbox's Inbox IPM.Configuration.MRM FAI message.
func BuildMRMConfigXML(policyName string, hold bool, holdComment string, tags []MRMTagEntry) ([]byte, error) {
	data := xmlMRMData{
		PolicyName: policyName,
		Hold:       xmlMRMHold{Enabled: hold, Comment: holdComment},
	}
	for _, t := range tags {
		row := xmlMRMTagsRow(t)
		if t.Action == "MoveToArchive" {
			data.ArchiveTags = append(data.ArchiveTags, row)
		} else {
			data.DefaultTags = append(data.DefaultTags, row)
		}
	}
	doc := xmlMRMRoot{
		Info: xmlMRMInfo{Version: "Exchange.15", Data: data},
	}
	out, err := xml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("oxcfg: mrm config: %w", err)
	}
	return append([]byte(xml.Header), out...), nil
}
