package ews

import (
	// #nosec G501 -- MD5 derives an opaque wire id for a config with no backing message; it authenticates nothing
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/oxcfg"
	"hermex/internal/oxews"
)

// errUserConfigMissing leaves a config update with no stored config to change,
// answered as ErrorItemNotFound.
var errUserConfigMissing = errors.New("ews: user configuration not found")

// User-configuration objects (MS-OXWSUSRCFG) are named blobs a client attaches to
// a folder to roam its own settings (OWA options, the Calendar working hours, a
// add-in's state). Each carries a typed dictionary, an opaque XML section, and an
// opaque binary section, identified by (folder, name).
//
// hermEX persists them as the mailbox's PrUserConfigurations store property, the
// same provider-defined JSON-in-a-property mechanism the out-of-office and sync
// settings use, keyed by the resolving folder id and the name. The dictionary's
// per-entry types and the XML/binary base64 text are stored verbatim, so a config
// round-trips byte-identically. The store property lives only in the caller's own
// mailbox, so every operation resolves its folder through resolveTargets and
// refuses a delegated or public-store target with ErrorAccessDenied.
//
// The ItemId returned for a config is synthesized deterministically from the
// folder and name: store-property storage has no backing message, and clients key
// a config by its name (every Get/Update/Delete request carries UserConfigurationName,
// never the item id), so the id is emitted for wire shape only.

// --- request types (namespace-agnostic local names) ---

type ucName struct {
	Name          string  `xml:"Name,attr"`
	Distinguished []refID `xml:"DistinguishedFolderId"`
	Folders       []refID `xml:"FolderId"`
}

// ucDictObject is a typed dictionary key or value: a Type plus one or more string
// Values (array types carry multiple Value elements). Shared by the request parse
// and the response emit since the shape is identical.
type ucDictObject struct {
	Type   string   `xml:"Type"`
	Values []string `xml:"Value"`
}

type ucDictEntry struct {
	Key   ucDictObject `xml:"DictionaryKey"`
	Value ucDictObject `xml:"DictionaryValue"`
}

type ucConfigIn struct {
	Name       ucName        `xml:"UserConfigurationName"`
	Dictionary []ucDictEntry `xml:"Dictionary>DictionaryEntry"`
	XMLData    string        `xml:"XmlData"`
	BinaryData string        `xml:"BinaryData"`
}

type getUserConfigRequest struct {
	Name       ucName `xml:"UserConfigurationName"`
	Properties string `xml:"UserConfigurationProperties"`
}

type createUserConfigRequest struct {
	Config ucConfigIn `xml:"UserConfiguration"`
}

type updateUserConfigRequest struct {
	Config ucConfigIn `xml:"UserConfiguration"`
}

type deleteUserConfigRequest struct {
	Name ucName `xml:"UserConfigurationName"`
}

// --- response types (root declares the messages namespace; the UserConfiguration
// inherits it; the config's children switch to the types namespace) ---

type ucActionMessage struct {
	ResponseClass string `xml:"ResponseClass,attr"`
	ResponseCode  string `xml:"ResponseCode"`
}

type getUserConfigResponse struct {
	XMLName  xml.Name               `xml:"http://schemas.microsoft.com/exchange/services/2006/messages GetUserConfigurationResponse"`
	Messages []getUserConfigMessage `xml:"ResponseMessages>GetUserConfigurationResponseMessage"`
}

type getUserConfigMessage struct {
	ResponseClass string       `xml:"ResponseClass,attr"`
	ResponseCode  string       `xml:"ResponseCode"`
	Config        *ucConfigOut `xml:"UserConfiguration,omitempty"`
}

type ucConfigOut struct {
	Name       ucNameOut        `xml:"http://schemas.microsoft.com/exchange/services/2006/types UserConfigurationName"`
	ItemID     *ucItemIDOut     `xml:"http://schemas.microsoft.com/exchange/services/2006/types ItemId,omitempty"`
	Dictionary *ucDictionaryOut `xml:"http://schemas.microsoft.com/exchange/services/2006/types Dictionary,omitempty"`
	XMLData    string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types XmlData,omitempty"`
	BinData    string           `xml:"http://schemas.microsoft.com/exchange/services/2006/types BinaryData,omitempty"`
}

type ucNameOut struct {
	Name          string       `xml:"Name,attr"`
	Distinguished *ucFolderRef `xml:"DistinguishedFolderId,omitempty"`
	FolderID      *ucFolderRef `xml:"FolderId,omitempty"`
}

type ucFolderRef struct {
	ID string `xml:"Id,attr"`
}

type ucItemIDOut struct {
	ID        string `xml:"Id,attr"`
	ChangeKey string `xml:"ChangeKey,attr"`
}

type ucDictionaryOut struct {
	Entries []ucDictEntry `xml:"DictionaryEntry"`
}

type createUserConfigResponse struct {
	XMLName  xml.Name          `xml:"http://schemas.microsoft.com/exchange/services/2006/messages CreateUserConfigurationResponse"`
	Messages []ucActionMessage `xml:"ResponseMessages>CreateUserConfigurationResponseMessage"`
}

type updateUserConfigResponse struct {
	XMLName  xml.Name          `xml:"http://schemas.microsoft.com/exchange/services/2006/messages UpdateUserConfigurationResponse"`
	Messages []ucActionMessage `xml:"ResponseMessages>UpdateUserConfigurationResponseMessage"`
}

type deleteUserConfigResponse struct {
	XMLName  xml.Name          `xml:"http://schemas.microsoft.com/exchange/services/2006/messages DeleteUserConfigurationResponse"`
	Messages []ucActionMessage `xml:"ResponseMessages>DeleteUserConfigurationResponseMessage"`
}

// handleGetUserConfiguration answers GetUserConfiguration: it returns the named
// config's requested sections, honoring the UserConfigurationProperties selector.
func (s *Server) handleGetUserConfiguration(w http.ResponseWriter, inner []byte, sess *session) {
	var req getUserConfigRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "GetUserConfiguration: invalid request", err)
		return
	}
	fid, code := resolveConfigFolder(req.Name)
	if code != "" {
		writeResponse(w, getUserConfigResponse{Messages: []getUserConfigMessage{{ResponseClass: "Error", ResponseCode: code}}})
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	rec, found, err := loadUnifiedUserConfig(st, fid, req.Name.Name)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	if !found {
		writeResponse(w, getUserConfigResponse{Messages: []getUserConfigMessage{{ResponseClass: "Error", ResponseCode: "ErrorItemNotFound"}}})
		return
	}
	cfg := buildConfigOut(rec, req.Name, req.Properties)
	writeResponse(w, getUserConfigResponse{Messages: []getUserConfigMessage{{ResponseClass: "Success", ResponseCode: "NoError", Config: cfg}}})
}

// handleCreateUserConfiguration answers CreateUserConfiguration: it stores the new
// config as a mailbox FAI message, removing any legacy PrUserConfigurations copy.
func (s *Server) handleCreateUserConfiguration(w http.ResponseWriter, inner []byte, sess *session) {
	var req createUserConfigRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateUserConfiguration: invalid request", err)
		return
	}
	fid, code := resolveConfigFolder(req.Config.Name)
	if code != "" {
		writeResponse(w, createUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Error", ResponseCode: code}}})
		return
	}
	faiCfg, err := faiConfigFromRequest(req.Config)
	if err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "CreateUserConfiguration: invalid encoding", err)
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	if err := st.PutFAIConfig(fid, faiClassName(req.Config.Name.Name), faiCfg); err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	dropLegacyUserConfig(st, fid, req.Config.Name.Name)
	writeResponse(w, createUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Success", ResponseCode: "NoError"}}})
}

// handleUpdateUserConfiguration answers UpdateUserConfiguration: it replaces an
// existing config's content in FAI storage, reporting ErrorItemNotFound when absent.
func (s *Server) handleUpdateUserConfiguration(w http.ResponseWriter, inner []byte, sess *session) {
	var req updateUserConfigRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateUserConfiguration: invalid request", err)
		return
	}
	fid, code := resolveConfigFolder(req.Config.Name)
	if code != "" {
		writeResponse(w, updateUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Error", ResponseCode: code}}})
		return
	}
	faiCfg, err := faiConfigFromRequest(req.Config)
	if err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "UpdateUserConfiguration: invalid encoding", err)
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	if ok, uErr := updateUnifiedUserConfig(st, fid, req.Config.Name.Name, faiCfg); uErr != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", uErr)
		return
	} else if !ok {
		writeResponse(w, updateUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Error", ResponseCode: "ErrorItemNotFound"}}})
		return
	}
	writeResponse(w, updateUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Success", ResponseCode: "NoError"}}})
}

// handleDeleteUserConfiguration answers DeleteUserConfiguration: it removes the
// named config from both FAI and legacy storage, reporting ErrorItemNotFound if missing.
func (s *Server) handleDeleteUserConfiguration(w http.ResponseWriter, inner []byte, sess *session) {
	var req deleteUserConfigRequest
	if err := xml.Unmarshal(inner, &req); err != nil {
		s.soapFault(w, "ErrorInvalidRequest", "DeleteUserConfiguration: invalid request", err)
		return
	}
	fid, code := resolveConfigFolder(req.Name)
	if code != "" {
		writeResponse(w, deleteUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Error", ResponseCode: code}}})
		return
	}
	st, err := objectstore.OpenExisting(sess.mailbox)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	defer closeStore(st)
	deleted, err := deleteUnifiedUserConfig(st, fid, req.Name.Name)
	if err != nil {
		s.soapFault(w, "ErrorInternalServerError", "an internal error occurred", err)
		return
	}
	if !deleted {
		writeResponse(w, deleteUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Error", ResponseCode: "ErrorItemNotFound"}}})
		return
	}
	writeResponse(w, deleteUserConfigResponse{Messages: []ucActionMessage{{ResponseClass: "Success", ResponseCode: "NoError"}}})
}

func faiClassName(name string) string {
	if strings.HasPrefix(name, "IPM.Configuration.") {
		return name
	}
	return "IPM.Configuration." + name
}

func faiConfigFromRequest(in ucConfigIn) (objectstore.FAIConfig, error) {
	var cfg objectstore.FAIConfig
	if len(in.Dictionary) > 0 {
		rawDict, err := oxcfg.EncodeRoamingDictionary(toRoamingDict(in.Dictionary))
		if err != nil {
			return objectstore.FAIConfig{}, err
		}
		cfg.HasDict, cfg.DictRaw = true, rawDict
	}
	if in.XMLData != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.XMLData))
		if err != nil {
			return objectstore.FAIConfig{}, err
		}
		cfg.HasXML, cfg.XMLRaw = true, b
	}
	if in.BinaryData != "" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.BinaryData))
		if err != nil {
			return objectstore.FAIConfig{}, err
		}
		cfg.HasBinary, cfg.BinaryRaw = true, b
	}
	return cfg, nil
}

func loadUnifiedUserConfig(st *objectstore.Store, fid int64, name string) (objectstore.UserConfig, bool, error) {
	faiCfg, found, err := st.GetFAIConfig(fid, faiClassName(name))
	if err != nil {
		return objectstore.UserConfig{}, false, err
	}
	if found {
		rec := objectstore.UserConfig{FID: fid, Name: name}
		if faiCfg.HasDict && len(faiCfg.DictRaw) > 0 {
			dict, dErr := oxcfg.DecodeRoamingDictionary(faiCfg.DictRaw)
			if dErr != nil {
				return objectstore.UserConfig{}, false, dErr
			}
			rec.Dict = roamingDictToStorage(dict)
		}
		if len(faiCfg.XMLRaw) > 0 {
			rec.XMLData = base64.StdEncoding.EncodeToString(faiCfg.XMLRaw)
		}
		if len(faiCfg.BinaryRaw) > 0 {
			rec.BinData = base64.StdEncoding.EncodeToString(faiCfg.BinaryRaw)
		}
		return rec, true, nil
	}
	recs, err := st.GetUserConfigs()
	if err != nil {
		return objectstore.UserConfig{}, false, err
	}
	if idx := indexUserConfig(recs, fid, name); idx >= 0 {
		return recs[idx], true, nil
	}
	return objectstore.UserConfig{}, false, nil
}

func updateUnifiedUserConfig(st *objectstore.Store, fid int64, name string, faiCfg objectstore.FAIConfig) (bool, error) {
	class := faiClassName(name)
	existingFAI, foundFAI, err := st.GetFAIConfig(fid, class)
	if err != nil {
		return false, err
	}
	foundLegacy := dropLegacyUserConfig(st, fid, name)
	if !foundFAI && !foundLegacy && len(existingFAI.DictRaw) == 0 {
		return false, nil
	}
	if err := st.PutFAIConfig(fid, class, faiCfg); err != nil {
		return false, err
	}
	return true, nil
}

func deleteUnifiedUserConfig(st *objectstore.Store, fid int64, name string) (bool, error) {
	faiDeleted, err := st.DeleteFAIConfig(fid, faiClassName(name))
	if err != nil {
		return false, err
	}
	legacyDeleted := dropLegacyUserConfig(st, fid, name)
	return faiDeleted || legacyDeleted, nil
}

func dropLegacyUserConfig(st *objectstore.Store, fid int64, name string) bool {
	removed := false
	err := st.UpdateUserConfigs(func(recs []objectstore.UserConfig) ([]objectstore.UserConfig, bool, error) {
		idx := indexUserConfig(recs, fid, name)
		if idx < 0 {
			return nil, false, errUserConfigMissing
		}
		removed = true
		return append(recs[:idx], recs[idx+1:]...), true, nil
	})
	return removed && err == nil
}

func toRoamingDict(entries []ucDictEntry) []oxcfg.RoamingDictEntry {
	out := make([]oxcfg.RoamingDictEntry, len(entries))
	for i := range entries {
		out[i] = oxcfg.RoamingDictEntry{
			KeyType:   entries[i].Key.Type,
			KeyValues: entries[i].Key.Values,
			ValType:   entries[i].Value.Type,
			ValValues: entries[i].Value.Values,
		}
	}
	return out
}

func roamingDictToStorage(entries []oxcfg.RoamingDictEntry) []objectstore.UserConfigEntry {
	out := make([]objectstore.UserConfigEntry, len(entries))
	for i := range entries {
		out[i] = objectstore.UserConfigEntry{
			KeyType:   entries[i].KeyType,
			KeyValues: entries[i].KeyValues,
			ValType:   entries[i].ValType,
			ValValues: entries[i].ValValues,
		}
	}
	return out
}

// resolveConfigFolder resolves the folder a UserConfigurationName points at to a
// local folder id, enforcing the own-mailbox gate: a delegated or public-store
// target is ErrorAccessDenied, an unmapped or missing folder is ErrorFolderNotFound,
// and a name carrying no folder reference is ErrorInvalidRequest. A non-empty code
// is the per-message error to report.
func resolveConfigFolder(n ucName) (int64, string) {
	targets := resolveTargets(folderRefs{Distinguished: n.Distinguished, Folders: n.Folders})
	if len(targets) == 0 {
		return 0, "ErrorInvalidRequest"
	}
	tgt := targets[0]
	if tgt.mailbox != "" {
		return 0, "ErrorAccessDenied"
	}
	if !tgt.ok {
		if tgt.code != "" {
			return 0, tgt.code
		}
		return 0, "ErrorFolderNotFound"
	}
	return tgt.fid, ""
}

// indexUserConfig returns the index of the (folder, name) config in recs, or -1.
func indexUserConfig(recs []objectstore.UserConfig, fid int64, name string) int {
	for i, r := range recs {
		if r.FID == fid && r.Name == name {
			return i
		}
	}
	return -1
}

// toWireDict maps stored dictionary entries back to their wire form.
func toWireDict(entries []objectstore.UserConfigEntry) []ucDictEntry {
	out := make([]ucDictEntry, len(entries))
	for i, e := range entries {
		out[i] = ucDictEntry{
			Key:   ucDictObject{Type: e.KeyType, Values: e.KeyValues},
			Value: ucDictObject{Type: e.ValType, Values: e.ValValues},
		}
	}
	return out
}

// buildConfigOut renders a stored config to its wire form, including only the
// sections the UserConfigurationProperties selector requested (an empty or "All"
// selector includes every section; "Id" includes only the name and item id).
func buildConfigOut(rec objectstore.UserConfig, name ucName, props string) *ucConfigOut {
	out := &ucConfigOut{Name: echoConfigName(name), ItemID: synthConfigItemID(rec.FID, rec.Name)}
	all := props == "" || props == "All"
	if (all || props == "Dictionary") && len(rec.Dict) > 0 {
		out.Dictionary = &ucDictionaryOut{Entries: toWireDict(rec.Dict)}
	}
	if all || props == "XmlData" {
		out.XMLData = rec.XMLData
	}
	if all || props == "BinaryData" {
		out.BinData = rec.BinData
	}
	return out
}

// echoConfigName echoes the request's UserConfigurationName (the same folder
// reference shape the client sent) back in the response.
func echoConfigName(n ucName) ucNameOut {
	out := ucNameOut{Name: n.Name}
	if len(n.Distinguished) > 0 {
		out.Distinguished = &ucFolderRef{ID: n.Distinguished[0].ID}
	} else if len(n.Folders) > 0 {
		out.FolderID = &ucFolderRef{ID: n.Folders[0].ID}
	}
	return out
}

// synthConfigItemID derives a deterministic opaque item id for a config from its
// folder and name. Store-property storage has no backing message, so the id is for
// wire shape only; clients address a config by its name, not this id.
func synthConfigItemID(fid int64, name string) *ucItemIDOut {
	// #nosec G401 -- MD5 derives an opaque wire id for a config with no backing message; it authenticates nothing
	h := md5.Sum(fmt.Appendf(nil, "%d/%s", fid, name))
	mid := int64(binary.BigEndian.Uint64(h[:8]) >> 1)
	id := oxews.EncodeItemID(oxews.ItemID{FolderID: fid, MessageID: mid})
	return &ucItemIDOut{ID: id, ChangeKey: oxews.ChangeKey(uint64(mid))}
}
