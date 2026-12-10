package bimi

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxSVGTinyPSBytes is the maximum permitted uncompressed SVG size for BIMI VMC
// indicators (32 KiB per the BIMI SVG Tiny P/S profile).
const MaxSVGTinyPSBytes = 32 * 1024

var forbiddenSVGElements = map[string]bool{
	"script":           true,
	"foreignobject":    true,
	"animate":          true,
	"animatetransform": true,
	"animatecolor":     true,
	"animatemotion":    true,
	"set":              true,
	"audio":            true,
	"video":            true,
	"iframe":           true,
	"object":           true,
	"embed":            true,
}

// ValidateSVGTinyPS verifies that data is well-formed XML rooted at <svg> and
// free of active content or external references forbidden by SVG Tiny P/S.
func ValidateSVGTinyPS(data []byte) error {
	if len(data) == 0 || len(data) > MaxSVGTinyPSBytes {
		return fmt.Errorf("bimi: SVG size %d outside 1..%d bytes", len(data), MaxSVGTinyPSBytes)
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	seenRoot := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("bimi: invalid SVG XML: %w", err)
		}
		if err := validateSVGToken(tok, &seenRoot); err != nil {
			return err
		}
	}
	if !seenRoot {
		return errors.New("bimi: SVG missing root element")
	}
	return nil
}

func validateSVGToken(tok xml.Token, seenRoot *bool) error {
	switch t := tok.(type) {
	case xml.Directive:
		upper := strings.ToUpper(string(t))
		if strings.Contains(upper, "ENTITY") || strings.Contains(upper, "DOCTYPE") {
			return errors.New("bimi: SVG forbids DOCTYPE and ENTITY directives")
		}
	case xml.StartElement:
		return validateSVGElement(t, seenRoot)
	}
	return nil
}

func validateSVGElement(el xml.StartElement, seenRoot *bool) error {
	name := strings.ToLower(el.Name.Local)
	if !*seenRoot {
		if name != "svg" {
			return fmt.Errorf("bimi: SVG root element must be svg, got %q", el.Name.Local)
		}
		*seenRoot = true
	}
	if forbiddenSVGElements[name] {
		return fmt.Errorf("bimi: SVG forbids element <%s>", el.Name.Local)
	}
	for _, attr := range el.Attr {
		if err := validateSVGAttr(attr); err != nil {
			return err
		}
	}
	return nil
}

func validateSVGAttr(attr xml.Attr) error {
	local := strings.ToLower(attr.Name.Local)
	val := strings.TrimSpace(attr.Value)
	lowerVal := strings.ToLower(val)
	if strings.HasPrefix(local, "on") {
		return fmt.Errorf("bimi: SVG forbids event attribute %q", attr.Name.Local)
	}
	if (local == "href" || local == "src") && hasUnsafeScheme(lowerVal) {
		return fmt.Errorf("bimi: SVG forbids external reference %q", attr.Value)
	}
	if local == "style" && hasUnsafeStyle(lowerVal) {
		return errors.New("bimi: SVG forbids external or active CSS expressions")
	}
	return nil
}

func hasUnsafeScheme(lowerVal string) bool {
	if lowerVal == "" || strings.HasPrefix(lowerVal, "#") {
		return false
	}
	return strings.HasPrefix(lowerVal, "http:") ||
		strings.HasPrefix(lowerVal, "https:") ||
		strings.HasPrefix(lowerVal, "javascript:") ||
		strings.HasPrefix(lowerVal, "data:") ||
		strings.HasPrefix(lowerVal, "//")
}

func hasUnsafeStyle(lowerVal string) bool {
	return strings.Contains(lowerVal, "http:") ||
		strings.Contains(lowerVal, "https:") ||
		strings.Contains(lowerVal, "javascript:") ||
		strings.Contains(lowerVal, "expression(")
}
