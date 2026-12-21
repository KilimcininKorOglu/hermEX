package ews

import (
	"time"

	"hermex/internal/irm"
	"hermex/internal/objectstore"
	"hermex/internal/oxews"
)

func (s *Server) irmProvider() irm.Provider {
	if s != nil && s.IRM != nil {
		return s.IRM
	}
	if s != nil {
		if p, ok := s.accounts.(irm.Provider); ok {
			return p
		}
	}
	return nil
}

func (s *Server) resolveItemIRM(st *objectstore.Store, msgID int64, raw []byte, viewer string) (irm.License, bool) {
	return irm.ResolveMessageLicense(s.irmProvider(), st, msgID, raw, viewer, time.Now())
}

func toEWSLicenseData(lic irm.License) *oxews.RightsManagementLicenseData {
	if !lic.Protected {
		return nil
	}
	return &oxews.RightsManagementLicenseData{
		RightsManagedMessageDecryptionStatus: 0,
		RmsTemplateId:                        lic.TemplateID,
		TemplateName:                         lic.TemplateName,
		TemplateDescription:                  lic.TemplateDescription,
		EditAllowed:                          lic.EditAllowed,
		ReplyAllowed:                         lic.ReplyAllowed,
		ReplyAllAllowed:                      lic.ReplyAllAllowed,
		ForwardAllowed:                       lic.ForwardAllowed,
		ModifyRecipientsAllowed:              lic.ModifyRecipientsAllowed,
		ExtractAllowed:                       lic.ExtractAllowed,
		PrintAllowed:                         lic.PrintAllowed,
		ExportAllowed:                        lic.ExportAllowed,
		ProgrammaticAccessAllowed:            lic.ProgrammaticAccessAllowed,
		IsOwner:                              lic.IsOwner,
		ContentOwner:                         lic.ContentOwner,
		ContentExpiryDate:                    lic.ContentExpiryDate,
	}
}

func (s *Server) wantsRMLicense(shape itemShape) bool {
	if shape.BaseShape == "AllProperties" {
		return true
	}
	for i := range shape.Fields {
		if shape.Fields[i].URI == "item:RightsManagementLicenseData" {
			return true
		}
	}
	return false
}

func (s *Server) checkItemActionIRM(st *objectstore.Store, msgID int64, raw []byte, viewer string, action irm.Action) string {
	lic, ok := s.resolveItemIRM(st, msgID, raw, viewer)
	if !ok {
		return ""
	}
	if err := irm.CheckAction(lic, action); err != nil {
		return "ErrorAccessDenied"
	}
	return ""
}

func hasReadOnlyIRMFieldSet(fields []setItemField) bool {
	for i := range fields {
		if fields[i].FieldURI.URI == "item:RightsManagementLicenseData" {
			return true
		}
	}
	return false
}
