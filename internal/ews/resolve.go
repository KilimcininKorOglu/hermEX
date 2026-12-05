package ews

import (
	"encoding/xml"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/oxews"
)

const resolveLimit = 100

// --- request ---

type resolveNamesRequest struct {
	ReturnFullContactData bool   `xml:"ReturnFullContactData,attr"`
	UnresolvedEntry       string `xml:"UnresolvedEntry"`
}

// --- response ---

type resolveNamesResponse struct {
	XMLName  xml.Name                 `xml:"http://schemas.microsoft.com/exchange/services/2006/messages ResolveNamesResponse"`
	Messages []resolveResponseMessage `xml:"ResponseMessages>ResolveNamesResponseMessage"`
}

type resolveResponseMessage struct {
	ResponseClass string         `xml:"ResponseClass,attr"`
	ResponseCode  string         `xml:"ResponseCode"`
	ResolutionSet *resolutionSet `xml:"ResolutionSet,omitempty"`
}

type resolutionSet struct {
	TotalItemsInView        int          `xml:"TotalItemsInView,attr"`
	IncludesLastItemInRange bool         `xml:"IncludesLastItemInRange,attr"`
	Resolutions             []resolution `xml:"Resolution"`
}

type resolutionContact struct {
	DisplayName    string `xml:"http://schemas.microsoft.com/exchange/services/2006/types DisplayName,omitempty"`
	ContactSource  string `xml:"http://schemas.microsoft.com/exchange/services/2006/types ContactSource,omitempty"`
	OfficeLocation string `xml:"http://schemas.microsoft.com/exchange/services/2006/types OfficeLocation,omitempty"`
}

type resolution struct {
	Mailbox oxews.Mailbox      `xml:"http://schemas.microsoft.com/exchange/services/2006/types Mailbox"`
	Contact *resolutionContact `xml:"http://schemas.microsoft.com/exchange/services/2006/types Contact,omitempty"`
}

// searchGAL queries the directory's address book for the caller. A directory
// without one has no entries. An error is a directory failure, which the caller
// must surface rather than answer as an unknown name.
func (s *Server) searchGAL(sess *session, query string, limit int, hide uint32) ([]directory.GALEntry, error) {
	gal, ok := s.accounts.(directory.GAL)
	if !ok {
		return nil, nil
	}
	return gal.SearchGAL(sess.user, query, limit, hide)
}

// handleResolveNames answers ResolveNames against the directory GAL: one match is
// a Success, several a Warning (the client picks), none a Warning with no
// results, the same three-way outcome as the webmail "check names".
func (s *Server) handleResolveNames(w http.ResponseWriter, inner []byte, sess *session) {
	var req resolveNamesRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "ResolveNames: invalid request", err)
		return
	}
	entries, err := s.searchGAL(sess, req.UnresolvedEntry, resolveLimit, directory.HideFromGAL|directory.HideFromResolve)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "ResolveNames: the address book could not be read", err)
		return
	}
	// Withhold the addresses the operator hid from name resolution.
	entries = directory.ResolvableGAL(entries)
	if len(entries) == 0 {
		writeResolveWarning(w, "ErrorNameResolutionNoResults")
		return
	}
	res := make([]resolution, 0, len(entries))
	for i := range entries {
		e := entries[i]
		r := resolution{Mailbox: oxews.Mailbox{Name: e.DisplayName, EmailAddress: e.Address}}
		if req.ReturnFullContactData {
			r.Contact = &resolutionContact{
				DisplayName:    e.DisplayName,
				ContactSource:  "ActiveDirectory",
				OfficeLocation: e.OfficeLocation,
			}
		}
		res = append(res, r)
	}
	class, code := "Success", "NoError"
	if len(entries) > 1 {
		class, code = "Warning", "ErrorNameResolutionMultipleResults"
	}
	writeResponse(w, resolveNamesResponse{Messages: []resolveResponseMessage{{
		ResponseClass: class,
		ResponseCode:  code,
		ResolutionSet: &resolutionSet{
			TotalItemsInView:        len(res),
			IncludesLastItemInRange: true,
			Resolutions:             res,
		},
	}}})
}

// writeResolveWarning writes a ResolveNames warning response (no/failed match).
func writeResolveWarning(w http.ResponseWriter, code string) {
	writeResponse(w, resolveNamesResponse{Messages: []resolveResponseMessage{{
		ResponseClass: "Warning",
		ResponseCode:  code,
	}}})
}
