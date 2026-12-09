package admin

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxAdminUserPhotoBytes = 5 << 20

func (s *Server) handleUIUserPhoto(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such user", http.StatusNotFound)
		return
	}
	photo, err := s.store.GetUserPhoto(u.Maildir)
	if err != nil || len(photo) == 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ct := http.DetectContentType(photo)
	if !allowedAdminUserPhotoMIME(ct) {
		http.Error(w, "unsupported photo", http.StatusUnsupportedMediaType)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	n, wErr := w.Write(photo)
	if n < 0 || wErr != nil {
		return
	}
}

func (s *Server) handleUIUserPhotoUpload(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok || cl.UserID == 0 {
		return
	}
	data := map[string]any{}
	if errKey := s.saveUIUserPhoto(r); errKey != "" {
		data["Error"] = errKey
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUIUserPhotoDelete(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok || cl.UserID == 0 {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice(userUnread, err)
	case !ok:
		data["Error"] = "userDetail.noSuchUser"
	default:
		if err := s.store.SetUserPhoto(u.Maildir, nil); err != nil {
			data["Error"] = s.notice("userDetail.savePhotoFailed", err)
		} else {
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) saveUIUserPhoto(r *http.Request) string {
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	if err != nil {
		return s.notice(userUnread, err)
	}
	if !ok {
		return "userDetail.noSuchUser"
	}
	raw, errKey := readUploadedPhoto(r)
	if errKey != "" {
		return errKey
	}
	if err := s.store.SetUserPhoto(u.Maildir, raw); err != nil {
		return s.notice("userDetail.savePhotoFailed", err)
	}
	return ""
}

func readUploadedPhoto(r *http.Request) ([]byte, string) {
	if err := r.ParseMultipartForm(maxAdminUserPhotoBytes); err != nil {
		return nil, "userDetail.photoTooLarge"
	}
	f, hdr, err := r.FormFile("photo")
	if err != nil || hdr == nil {
		return nil, "userDetail.photoInvalid"
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			return
		}
	}()
	limited := io.LimitReader(f, maxAdminUserPhotoBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, "userDetail.photoInvalid"
	}
	if len(raw) == 0 || !allowedAdminUserPhotoMIME(http.DetectContentType(raw)) {
		return nil, "userDetail.photoInvalid"
	}
	if len(raw) > maxAdminUserPhotoBytes {
		return nil, "userDetail.photoTooLarge"
	}
	return raw, ""
}

func validateAdminPhotoBase64(b64 string) ([]byte, error) {
	trimmed := strings.TrimSpace(b64)
	if trimmed == "" {
		return nil, nil
	}
	if base64.StdEncoding.DecodedLen(len(trimmed)) > maxAdminUserPhotoBytes+4 {
		return nil, errors.New("photo exceeds 5 MiB limit")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, errors.New("invalid base64 photo content")
	}
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxAdminUserPhotoBytes {
		return nil, errors.New("photo exceeds 5 MiB limit")
	}
	if !allowedAdminUserPhotoMIME(http.DetectContentType(bytes.TrimSpace(raw))) && !allowedAdminUserPhotoMIME(http.DetectContentType(raw)) {
		return nil, errors.New("unsupported photo image format (allowed: jpeg, png, gif, webp)")
	}
	return raw, nil
}

func allowedAdminUserPhotoMIME(ct string) bool {
	switch ct {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
		return true
	}
	return false
}
