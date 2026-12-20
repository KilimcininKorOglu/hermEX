package contactdedup

import (
	"encoding/base64"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// DirectoryGALSource is the subset of directory methods needed for org-scoped GAL enrichment.
type DirectoryGALSource interface {
	SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error)
}

// UserPropsSource reads extended user MAPI properties from the directory.
type UserPropsSource interface {
	GetUserProperties(username string) (map[uint32]string, error)
}

// BuildAllVisibleGALProfiles returns every visible org-scoped GAL entry for caller
// enriched with user_properties and optional photos.
func BuildAllVisibleGALProfiles(caller string, dirSrc DirectoryGALSource, propSrc UserPropsSource) map[string]GALProfile {
	if dirSrc == nil {
		return nil
	}
	entries, err := dirSrc.SearchGAL(caller, "", 500, directory.HideFromGAL)
	if err != nil {
		return nil
	}
	out := map[string]GALProfile{}
	for i := range entries {
		e := entries[i]
		addr := NormalizeEmail(e.Address)
		if addr == "" {
			continue
		}
		out[addr] = buildOneGALProfile(e, addr, propSrc)
	}
	return out
}

// BuildGALProfiles resolves org-scoped visible GAL entries matching emails and enriches them with user_properties and optional photos.
func BuildGALProfiles(caller string, dirSrc DirectoryGALSource, propSrc UserPropsSource, emails []string) map[string]GALProfile {
	if dirSrc == nil || len(emails) == 0 {
		return nil
	}
	want := map[string]bool{}
	for _, em := range emails {
		if norm := NormalizeEmail(em); norm != "" {
			want[norm] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	entries, err := dirSrc.SearchGAL(caller, "", 500, directory.HideFromGAL)
	if err != nil {
		return nil
	}
	out := map[string]GALProfile{}
	for i := range entries {
		e := entries[i]
		addr := NormalizeEmail(e.Address)
		if addr == "" || !want[addr] {
			continue
		}
		out[addr] = buildOneGALProfile(e, addr, propSrc)
	}
	return out
}

func buildOneGALProfile(e directory.GALEntry, addr string, propSrc UserPropsSource) GALProfile {
	gp := GALProfile{
		Email:       addr,
		DisplayName: strings.TrimSpace(e.DisplayName),
		Office:      strings.TrimSpace(e.OfficeLocation),
	}
	if propSrc != nil {
		if props, err := propSrc.GetUserProperties(addr); err == nil {
			gp.Company = firstNonEmpty(gp.Company, props[uint32(mapi.PrCompanyName)])
			gp.Department = firstNonEmpty(gp.Department, props[uint32(mapi.PrDepartmentName)])
			gp.JobTitle = firstNonEmpty(gp.JobTitle, props[uint32(mapi.PrTitle)])
			gp.Office = firstNonEmpty(gp.Office, props[uint32(mapi.PrOfficeLocation)])
			gp.Phone = firstNonEmpty(gp.Phone, props[uint32(mapi.PrBusinessTelephoneNumber)])
			gp.MobilePhone = firstNonEmpty(gp.MobilePhone, props[uint32(mapi.PrMobileTelephoneNumber)])
			gp.HomePhone = firstNonEmpty(gp.HomePhone, props[uint32(mapi.PrHomeTelephoneNumber)])
			gp.WebPage = firstNonEmpty(gp.WebPage, props[uint32(mapi.PrBusinessHomePage)])
		}
	}
	if strings.TrimSpace(e.StorePath) != "" {
		gp.PhotoB64 = readUserPhotoB64(e.StorePath)
	}
	return gp
}

func readUserPhotoB64(maildir string) string {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		return ""
	}
	raw, readErr := st.UserPhoto()
	closeErr := st.Close()
	if readErr != nil || closeErr != nil || len(raw) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}
