package ews

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

// getUserPhotoRequest is the MS-OXWSGTRM GetUserPhoto request: the target address
// and (ignored here) the requested size.
type getUserPhotoRequest struct {
	Email         string `xml:"Email"`
	SizeRequested string `xml:"SizeRequested"`
}

// getUserPhotoResponse mirrors the MS-OXWSGTRM response: the response-message
// fields plus HasChanged and the base64 PictureData.
type getUserPhotoResponse struct {
	XMLName       xml.Name `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetUserPhotoResponse"`
	ResponseClass string   `xml:"ResponseClass,attr"`
	ResponseCode  string   `xml:"ResponseCode"`
	HasChanged    bool     `xml:"HasChanged"`
	PictureData   string   `xml:"PictureData,omitempty"` // base64-encoded image bytes
}

// handleGetUserPhoto serves a user's portrait (MS-OXWSGTRM) from the same cross-
// protocol photo property the address book and webmail read, so Outlook shows
// the same picture everywhere.
func (s *Server) handleGetUserPhoto(w http.ResponseWriter, inner []byte, sess *session) {
	var req getUserPhotoRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetUserPhoto: invalid request", err)
		return
	}
	photo, err := s.userPhoto(req.Email, sess)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetUserPhoto: the address book could not be read", err)
		return
	}
	if photo == nil {
		writeResponse(w, getUserPhotoResponse{ResponseClass: "Error", ResponseCode: "ErrorItemNotFound"})
		return
	}
	writeResponse(w, getUserPhotoResponse{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
		HasChanged:    true,
		PictureData:   base64.StdEncoding.EncodeToString(photo),
	})
}

// userPhoto resolves a target address to its portrait bytes, or nil when there is
// none. The caller's own mailbox is served directly; another mailbox resolves
// through the GAL (which carries the store path); an address the GAL does not
// answer for falls back to the caller's own Contacts folder, which is where the
// picture of an external correspondent lives.
func (s *Server) userPhoto(email string, sess *session) ([]byte, error) {
	if email == "" || strings.EqualFold(email, sess.user) {
		return storePhoto(sess.mailbox), nil
	}
	photo, err := s.galPhoto(email, sess)
	if err != nil || photo != nil {
		return photo, err
	}
	return contactPhoto(sess.mailbox, email), nil
}

// galPhoto returns the portrait of the address-book user at an address, or nil.
func (s *Server) galPhoto(email string, sess *session) ([]byte, error) {
	entries, err := s.searchGAL(sess, email, 5, directory.HideFromGAL)
	if err != nil {
		return nil, err
	}
	// A portrait for an address the operator hid from the address book would
	// confirm the mailbox exists; the caller's own mailbox is handled above.
	for _, e := range directory.VisibleGAL(entries) {
		if strings.EqualFold(e.Address, email) && e.StorePath != "" {
			if nodeID, remote := s.remoteUserNode(e.Address); remote {
				photo, pErr := s.Bridge.GetPhoto(context.Background(), nodeID, e.Address)
				if pErr != nil {
					return nil, nil
				}
				return photo, nil
			}
			return storePhoto(e.StorePath), nil
		}
	}
	return nil, nil
}

// contactPhoto returns the picture the caller saved on their own contact card for
// an address, or nil. The store read is the caller's own mailbox, so this reports
// nothing the caller does not already hold, and it says nothing about whether the
// address exists in the directory.
func contactPhoto(mailbox, email string) []byte {
	if mailbox == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return nil
	}
	defer closeStore(st)
	photo, err := st.ContactPhotoFor(email)
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		st.LogSwallowedError("ews.contact_photo", err)
		return nil
	}
	return photo
}

// storePhoto opens a mailbox and returns its portrait bytes, or nil.
func storePhoto(path string) []byte {
	if path == "" {
		return nil
	}
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		return nil
	}
	defer closeStore(st)
	p, err := st.UserPhoto()
	if err != nil && !errors.Is(err, objectstore.ErrNotFound) {
		st.LogSwallowedError("ews.user_photo", err)
		return nil
	}
	return p
}

const maxUserPhotoBytes = 5 << 20

type setUserPhotoRequest struct {
	Email   string `xml:"Email"`
	Content string `xml:"Content"`
}

type setUserPhotoResponse struct {
	XMLName       xml.Name `xml:"http://schemas.microsoft.com/exchange/services/2006/messages SetUserPhotoResponse"`
	ResponseClass string   `xml:"ResponseClass,attr"`
	ResponseCode  string   `xml:"ResponseCode"`
	MessageText   string   `xml:"MessageText,omitempty"`
}

// handleSetUserPhoto writes or clears a user's portrait ([MS-OXWSCONT] 3.1.4.8)
// inside the mailbox store property shared with GAL, webmail, and GetUserPhoto.
func (s *Server) handleSetUserPhoto(w http.ResponseWriter, inner []byte, sess *session) {
	var req setUserPhotoRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "SetUserPhoto: invalid request", err)
		return
	}
	email := strings.TrimSpace(req.Email)
	if email == "" {
		writeSetUserPhotoErr(w, "ErrorInvalidRequest", "Email is required")
		return
	}
	if !strings.EqualFold(email, sess.user) {
		writeSetUserPhotoErr(w, "ErrorAccessDenied", "access denied")
		return
	}
	photo, errCode, errMsg := decodeUserPhotoContent(req.Content)
	if errCode != "" {
		writeSetUserPhotoErr(w, errCode, errMsg)
		return
	}
	errCode, errMsg = s.storeAccountPhoto(email, photo)
	if errCode != "" {
		writeSetUserPhotoErr(w, errCode, errMsg)
		return
	}
	writeResponse(w, setUserPhotoResponse{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
	})
}

func (s *Server) storeAccountPhoto(email string, photo []byte) (string, string) {
	if nodeID, remote := s.remoteUserNode(email); remote {
		if rErr := s.Bridge.SetPhoto(context.Background(), nodeID, email, photo); rErr != nil {
			return "ErrorInternalServerError", "failed to save remote user photo"
		}
		return "", ""
	}
	path, ok := s.accounts.Resolve(email)
	if !ok || path == "" {
		return "ErrorNonExistentMailbox", "mailbox does not exist"
	}
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		if errors.Is(err, objectstore.ErrNotFound) {
			return "ErrorNonExistentMailbox", "mailbox does not exist"
		}
		return "ErrorMailboxStoreUnavailable", "mailbox store unavailable"
	}
	defer closeStore(st)
	if err := st.SetUserPhoto(photo); err != nil {
		return "ErrorInternalServerError", "failed to save user photo"
	}
	return "", ""
}

func writeSetUserPhotoErr(w http.ResponseWriter, code, msg string) {
	writeResponse(w, setUserPhotoResponse{
		ResponseClass: "Error",
		ResponseCode:  code,
		MessageText:   msg,
	})
}

func decodeUserPhotoContent(raw string) ([]byte, string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", ""
	}
	if base64.StdEncoding.DecodedLen(len(trimmed)) > maxUserPhotoBytes+4 {
		return nil, "ErrorInvalidRequest", "photo exceeds 5 MiB limit"
	}
	data, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, "ErrorInvalidRequest", "invalid base64 Content"
	}
	if len(data) == 0 {
		return nil, "", ""
	}
	if len(data) > maxUserPhotoBytes {
		return nil, "ErrorInvalidRequest", "photo exceeds 5 MiB limit"
	}
	if !allowedUserPhotoMIME(http.DetectContentType(data)) {
		return nil, "ErrorInvalidRequest", "unsupported photo format"
	}
	return data, "", ""
}

func allowedUserPhotoMIME(ct string) bool {
	switch ct {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
		return true
	}
	return false
}
