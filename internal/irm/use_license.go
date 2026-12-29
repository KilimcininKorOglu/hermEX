package irm

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
)

type useLicenseXML struct {
	XMLName                   xml.Name `xml:"UseLicense"`
	TemplateID                string   `xml:"TemplateId"`
	TemplateName              string   `xml:"TemplateName"`
	ContentOwner              string   `xml:"ContentOwner"`
	ContentExpiryDate         string   `xml:"ContentExpiryDate,omitempty"`
	IsOwner                   bool     `xml:"IsOwner"`
	Expired                   bool     `xml:"Expired"`
	EditAllowed               bool     `xml:"EditAllowed"`
	ReplyAllowed              bool     `xml:"ReplyAllowed"`
	ReplyAllAllowed           bool     `xml:"ReplyAllAllowed"`
	ForwardAllowed            bool     `xml:"ForwardAllowed"`
	ModifyRecipientsAllowed   bool     `xml:"ModifyRecipientsAllowed"`
	ExtractAllowed            bool     `xml:"ExtractAllowed"`
	PrintAllowed              bool     `xml:"PrintAllowed"`
	ExportAllowed             bool     `xml:"ExportAllowed"`
	ProgrammaticAccessAllowed bool     `xml:"ProgrammaticAccessAllowed"`
}

// EncodeUseLicenseProperty builds the PtypMultipleBinary value for
// PidNameRightsManagementLicense per [MS-OXORMMS] section 2.2.1.1: RFC 1950 zlib
// stream wrapping a 4-byte little-endian WCHAR length prefix followed by UTF-16LE XML.
func EncodeUseLicenseProperty(lic License) ([][]byte, error) {
	payload := useLicenseXML{
		TemplateID:                lic.TemplateID,
		TemplateName:              lic.TemplateName,
		ContentOwner:              lic.ContentOwner,
		ContentExpiryDate:         lic.ContentExpiryDate,
		IsOwner:                   lic.IsOwner,
		Expired:                   lic.Expired,
		EditAllowed:               lic.EditAllowed,
		ReplyAllowed:              lic.ReplyAllowed,
		ReplyAllAllowed:           lic.ReplyAllAllowed,
		ForwardAllowed:            lic.ForwardAllowed,
		ModifyRecipientsAllowed:   lic.ModifyRecipientsAllowed,
		ExtractAllowed:            lic.ExtractAllowed,
		PrintAllowed:              lic.PrintAllowed,
		ExportAllowed:             lic.ExportAllowed,
		ProgrammaticAccessAllowed: lic.ProgrammaticAccessAllowed,
	}
	rawXML, err := xml.Marshal(payload)
	if err != nil {
		return nil, err
	}
	units := utf16.Encode([]rune(string(rawXML)))
	buf := make([]byte, 4+len(units)*2)
	// #nosec G115 -- XML payload is bounded to a few hundred characters
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(units)))
	for i := range units {
		binary.LittleEndian.PutUint16(buf[4+i*2:6+i*2], units[i])
	}
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	if _, err := zw.Write(buf); err != nil {
		if cErr := zw.Close(); cErr != nil {
			return nil, errors.Join(err, cErr)
		}
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return [][]byte{compressed.Bytes()}, nil
}

const maxUseLicenseBytes = 1 << 20

// DecodeUseLicenseXML decompresses the first element of a
// PidNameRightsManagementLicense property value back to UTF-8 XML.
func DecodeUseLicenseXML(entry []byte) (string, error) {
	zr, err := zlib.NewReader(bytes.NewReader(entry))
	if err != nil {
		return "", err
	}
	raw, readErr := io.ReadAll(io.LimitReader(zr, maxUseLicenseBytes+1))
	closeErr := zr.Close()
	if readErr != nil || closeErr != nil {
		return "", errors.Join(readErr, closeErr)
	}
	if len(raw) > maxUseLicenseBytes {
		return "", errors.New("irm: use license payload exceeds limit")
	}
	return decodeUseLicenseUTF16(raw)
}

func decodeUseLicenseUTF16(raw []byte) (string, error) {
	if len(raw) < 4 {
		return "", errors.New("irm: truncated use license payload")
	}
	charCount := uint64(binary.LittleEndian.Uint32(raw[0:4]))
	wantBytes := 4 + charCount*2
	if wantBytes != uint64(len(raw)) {
		return "", fmt.Errorf("irm: use license length mismatch: header=%d actual=%d", wantBytes, len(raw))
	}
	// #nosec G115 -- wantBytes == uint64(len(raw)) and len(raw) <= maxUseLicenseBytes (1 MiB)
	n := int(charCount)
	units := make([]uint16, n)
	for i := range n {
		units[i] = binary.LittleEndian.Uint16(raw[4+i*2 : 6+i*2])
	}
	return string(utf16.Decode(units)), nil
}
