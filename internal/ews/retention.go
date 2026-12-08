package ews

import (
	"encoding/xml"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

type getUserRetentionPolicyTagsResponse struct {
	XMLName             xml.Name              `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetUserRetentionPolicyTagsResponse"`
	ResponseClass       string                `xml:"ResponseClass,attr"`
	ResponseCode        string                `xml:"ResponseCode"`
	RetentionPolicyTags []retentionPolicyTagW `xml:"RetentionPolicyTags>RetentionPolicyTag,omitempty"`
}

// retentionPolicyTagW follows [MS-OXWSURPT] §2.2.4.2 sequence order.
type retentionPolicyTagW struct {
	XMLName         xml.Name `xml:"http://schemas.microsoft.com/exchange/services/2006/types RetentionPolicyTag"`
	DisplayName     string   `xml:"DisplayName"`
	RetentionID     string   `xml:"RetentionId"`
	RetentionPeriod int      `xml:"RetentionPeriod"`
	Type            string   `xml:"Type"`
	RetentionAction string   `xml:"RetentionAction"`
	Description     string   `xml:"Description,omitempty"`
	IsVisible       bool     `xml:"IsVisible"`
	OptedInto       bool     `xml:"OptedInto"`
	IsArchive       bool     `xml:"IsArchive"`
}

// handleGetUserRetentionPolicyTags answers [MS-OXWSURPT] GetUserRetentionPolicyTags.
func (s *Server) handleGetUserRetentionPolicyTags(w http.ResponseWriter, _ []byte, sess *session) {
	resp := getUserRetentionPolicyTagsResponse{
		ResponseClass: "Success",
		ResponseCode:  "NoError",
	}
	prov, ok := s.accounts.(directory.RetentionPolicyProvider)
	if !ok {
		writeResponse(w, resp)
		return
	}
	eff, _, err := prov.GetEffectiveUserRetention(sess.user)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "GetUserRetentionPolicyTags: lookup failed", err)
		return
	}
	if eff == nil {
		writeResponse(w, resp)
		return
	}
	for _, t := range eff.Policy.Tags {
		resp.RetentionPolicyTags = append(resp.RetentionPolicyTags, retentionPolicyTagW{
			DisplayName:     t.Name,
			RetentionID:     t.GUID,
			RetentionPeriod: t.RetentionDays,
			Type:            ewsElcFolderType(t.TagType),
			RetentionAction: t.Action,
			Description:     t.Description,
			IsVisible:       t.IsVisible,
			OptedInto:       true,
			IsArchive:       t.Action == directory.RetentionActionMoveToArchive,
		})
	}
	writeResponse(w, resp)
}

func ewsElcFolderType(tagType string) string {
	if tagType == directory.RetentionTagCategory {
		return directory.RetentionTagPersonal
	}
	return tagType
}

func populateItemRetentionMeta(st *objectstore.Store, msgID int64, meta *oxews.ItemMeta) {
	stamp, err := st.GetMessageRetention(msgID)
	if err != nil {
		return
	}
	if stamp.HasPolicyTag {
		meta.PolicyTag = &oxews.RetentionTagType{
			IsExplicit: stamp.RetentionFlags&mapi.RetentionFlagExplicitTag != 0,
			Value:      stamp.PolicyTag,
		}
	}
	if stamp.HasArchiveTag {
		meta.ArchiveTag = &oxews.RetentionTagType{
			IsExplicit: stamp.RetentionFlags&mapi.RetentionFlagExplicitArchiveTag != 0,
			Value:      stamp.ArchiveTag,
		}
	}
	if !stamp.RetentionDate.IsZero() {
		meta.RetentionDate = stamp.RetentionDate.UTC().Format(time.RFC3339)
	}
}

func (s *Server) lookupUserTagDays(user, guid string) (int32, bool) {
	prov, ok := s.accounts.(directory.RetentionPolicyProvider)
	if !ok {
		return 0, false
	}
	eff, _, err := prov.GetEffectiveUserRetention(user)
	if err != nil || eff == nil {
		return 0, false
	}
	for _, t := range eff.Policy.Tags {
		if strings.EqualFold(t.GUID, strings.TrimSpace(guid)) {
			// #nosec G115 -- validated 0..36500
			return int32(t.RetentionDays), true
		}
	}
	return 0, false
}

func (s *Server) applyFolderRetentionChange(st *objectstore.Store, user string, fid int64, ch folderChange) (folderResponseMessage, bool) {
	stamp, err := st.GetFolderRetention(fid)
	if err != nil {
		return folderError("ErrorInternalServerError"), false
	}
	changed := applyFolderRetentionSets(s, user, &stamp, ch.Updates.Sets)
	if applyFolderRetentionDeletes(&stamp, ch.Updates.Deletes) {
		changed = true
	}
	if !changed {
		return folderResponseMessage{}, true
	}
	if err := st.SetFolderRetention(fid, stamp); err != nil {
		return folderError("ErrorFolderSave"), false
	}
	return folderResponseMessage{}, true
}

func applyFolderRetentionSets(s *Server, user string, stamp *objectstore.RetentionStamp, sets []setFolderField) bool {
	changed := false
	for _, set := range sets {
		switch set.FieldURI.URI {
		case "folder:PolicyTag":
			if set.Folder.PolicyTag != nil {
				days, _ := s.lookupUserTagDays(user, set.Folder.PolicyTag.Value)
				stamp.HasPolicyTag = true
				stamp.PolicyTag = strings.ToUpper(strings.TrimSpace(set.Folder.PolicyTag.Value))
				stamp.RetentionPeriod = days
				stamp.RetentionFlags |= mapi.RetentionFlagExplicitTag
				changed = true
			}
		case "folder:ArchiveTag":
			if set.Folder.ArchiveTag != nil {
				days, _ := s.lookupUserTagDays(user, set.Folder.ArchiveTag.Value)
				stamp.HasArchiveTag = true
				stamp.ArchiveTag = strings.ToUpper(strings.TrimSpace(set.Folder.ArchiveTag.Value))
				stamp.ArchivePeriod = days
				stamp.RetentionFlags |= mapi.RetentionFlagExplicitArchiveTag
				changed = true
			}
		}
	}
	return changed
}

func applyFolderRetentionDeletes(stamp *objectstore.RetentionStamp, deletes []deleteFolderField) bool {
	changed := false
	for _, del := range deletes {
		switch del.FieldURI.URI {
		case "folder:PolicyTag":
			stamp.HasPolicyTag = false
			stamp.PolicyTag = ""
			stamp.RetentionPeriod = 0
			stamp.RetentionFlags &^= mapi.RetentionFlagExplicitTag
			changed = true
		case "folder:ArchiveTag":
			stamp.HasArchiveTag = false
			stamp.ArchiveTag = ""
			stamp.ArchivePeriod = 0
			stamp.RetentionFlags &^= mapi.RetentionFlagExplicitArchiveTag
			changed = true
		}
	}
	return changed
}

func (s *Server) applyItemRetentionChange(st *objectstore.Store, user string, msgID int64, ch itemChangeReq) string {
	if !touchesItemRetention(ch) {
		return ""
	}
	stamp, err := st.GetMessageRetention(msgID)
	if err != nil {
		return "ErrorItemNotFound"
	}
	if stamp.StartDate.IsZero() {
		stamp.StartDate = time.Now().UTC()
	}
	for _, sf := range ch.Updates.SetFields {
		applyItemRetentionSet(s, user, &stamp, sf)
	}
	for _, df := range ch.Updates.DeleteFields {
		applyItemRetentionDelete(&stamp, df)
	}
	if err := st.SetMessageRetention(msgID, stamp); err != nil {
		return "ErrorItemSave"
	}
	return ""
}

func touchesItemRetention(ch itemChangeReq) bool {
	for _, sf := range ch.Updates.SetFields {
		if sf.FieldURI.URI == fieldPolicyTag || sf.FieldURI.URI == fieldArchiveTag {
			return true
		}
	}
	for _, df := range ch.Updates.DeleteFields {
		if df.FieldURI.URI == fieldPolicyTag || df.FieldURI.URI == fieldArchiveTag {
			return true
		}
	}
	return false
}

func applyItemRetentionSet(s *Server, user string, stamp *objectstore.RetentionStamp, sf setItemField) {
	switch sf.FieldURI.URI {
	case fieldPolicyTag:
		if sf.Message.PolicyTag != nil {
			days, _ := s.lookupUserTagDays(user, sf.Message.PolicyTag.Value)
			stamp.HasPolicyTag = true
			stamp.PolicyTag = strings.ToUpper(strings.TrimSpace(sf.Message.PolicyTag.Value))
			stamp.RetentionPeriod = days
			stamp.RetentionFlags |= mapi.RetentionFlagExplicitTag
			if days > 0 {
				stamp.RetentionDate = stamp.StartDate.AddDate(0, 0, int(days))
			} else {
				stamp.RetentionDate = time.Time{}
			}
		}
	case fieldArchiveTag:
		if sf.Message.ArchiveTag != nil {
			days, _ := s.lookupUserTagDays(user, sf.Message.ArchiveTag.Value)
			stamp.HasArchiveTag = true
			stamp.ArchiveTag = strings.ToUpper(strings.TrimSpace(sf.Message.ArchiveTag.Value))
			stamp.ArchivePeriod = days
			stamp.RetentionFlags |= mapi.RetentionFlagExplicitArchiveTag
			if days > 0 {
				stamp.ArchiveDate = stamp.StartDate.AddDate(0, 0, int(days))
			} else {
				stamp.ArchiveDate = time.Time{}
			}
		}
	}
}

func applyItemRetentionDelete(stamp *objectstore.RetentionStamp, df deleteItemField) {
	switch df.FieldURI.URI {
	case fieldPolicyTag:
		stamp.HasPolicyTag = false
		stamp.PolicyTag = ""
		stamp.RetentionPeriod = 0
		stamp.RetentionDate = time.Time{}
		stamp.RetentionFlags &^= mapi.RetentionFlagExplicitTag
	case fieldArchiveTag:
		stamp.HasArchiveTag = false
		stamp.ArchiveTag = ""
		stamp.ArchivePeriod = 0
		stamp.ArchiveDate = time.Time{}
		stamp.RetentionFlags &^= mapi.RetentionFlagExplicitArchiveTag
	}
}
