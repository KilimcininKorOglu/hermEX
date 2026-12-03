package ews

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"

	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/oxews"
)

const (
	idFormatEwsId       = "EwsId"
	idFormatEwsLegacyId = "EwsLegacyId"
	idFormatEntryId     = "EntryId"
	idFormatHexEntryId  = "HexEntryId"
	idFormatStoreId     = "StoreId"
	idFormatOwaId       = "OwaId"

	maxDecodedAltIDBytes = 512 // MS-OXWSCVTID §3.1.4.1.3.5
	storeIDFolderTag     = byte(0x01)
	storeIDItemTag       = byte(0x02)
	folderEntryIDLen     = 46 // MS-OXCDATA §2.2.4.1
	messageEntryIDLen    = 70 // MS-OXCDATA §2.2.4.2
)

func isValidIDFormat(f string) bool {
	switch f {
	case idFormatEwsId, idFormatEwsLegacyId, idFormatEntryId,
		idFormatHexEntryId, idFormatStoreId, idFormatOwaId:
		return true
	}
	return false
}

type parsedAltID struct {
	folderID  int64
	messageID int64
	uid       uint32
	mailbox   string
	isItem    bool
	hasGUID   bool
	storeGUID mapi.GUID
}

func decodeIDToken(format, rawID string, wantPublic bool) (parsedAltID, bool) {
	if rawID == "" {
		return parsedAltID{}, false
	}
	if format == idFormatEwsId {
		return decodeEwsToken(rawID)
	}
	bin, ok := decodeBinaryFormatBytes(format, rawID)
	if !ok || len(bin) > maxDecodedAltIDBytes {
		return parsedAltID{}, false
	}
	return unpackFormattedEntryID(format, bin, wantPublic)
}

func decodeEwsToken(tok string) (parsedAltID, bool) {
	if len(tok) > maxDecodedAltIDBytes*2 {
		return parsedAltID{}, false
	}
	if item, err := oxews.DecodeItemID(tok); err == nil {
		return parsedAltID{
			folderID:  item.FolderID,
			messageID: item.MessageID,
			uid:       item.UID,
			mailbox:   item.Mailbox,
			isItem:    true,
		}, item.FolderID > 0 && item.MessageID > 0
	}
	fid, mb, err := oxews.DecodeFolderID(tok)
	if err != nil || fid <= 0 {
		return parsedAltID{}, false
	}
	return parsedAltID{folderID: fid, mailbox: mb}, true
}

func decodeBinaryFormatBytes(format, rawID string) ([]byte, bool) {
	switch format {
	case idFormatHexEntryId:
		b, err := hex.DecodeString(rawID)
		return b, err == nil
	case idFormatOwaId:
		unescaped, err := url.QueryUnescape(rawID)
		if err != nil {
			return nil, false
		}
		b, err := base64.StdEncoding.DecodeString(unescaped)
		return b, err == nil
	case idFormatEntryId, idFormatStoreId, idFormatEwsLegacyId:
		b, err := base64.StdEncoding.DecodeString(rawID)
		return b, err == nil
	}
	return nil, false
}

func parseStoreTypeTag(b byte) (wantItem, ok bool) {
	switch b {
	case storeIDItemTag:
		return true, true
	case storeIDFolderTag:
		return false, true
	default:
		return false, false
	}
}

func stripEntryIDTag(format string, raw []byte) (entryBytes []byte, hasTag, wantItem, ok bool) {
	switch format {
	case idFormatStoreId, idFormatOwaId:
		if len(raw) < 2 {
			return nil, false, false, false
		}
		wantItem, ok = parseStoreTypeTag(raw[0])
		return raw[1:], true, wantItem, ok
	case idFormatEwsLegacyId:
		if len(raw) < 3 || raw[0] != 0x00 {
			return nil, false, false, false
		}
		wantItem, ok = parseStoreTypeTag(raw[1])
		return raw[2:], true, wantItem, ok
	default:
		return raw, false, false, true
	}
}

func unpackFormattedEntryID(format string, raw []byte, wantPublic bool) (parsedAltID, bool) {
	entryBytes, hasItemTag, wantItemTag, tagOK := stripEntryIDTag(format, raw)
	if !tagOK {
		return parsedAltID{}, false
	}
	parsed, ok := decodeEntryIDBinary(entryBytes, wantPublic)
	if !ok || (hasItemTag && parsed.isItem != wantItemTag) {
		return parsedAltID{}, false
	}
	return parsed, true
}

func decodeEntryIDBinary(entryBytes []byte, wantPublic bool) (parsedAltID, bool) {
	switch len(entryBytes) {
	case folderEntryIDLen:
		return decodeFolderEntryID(entryBytes, wantPublic)
	case messageEntryIDLen:
		return decodeMessageEntryID(entryBytes, wantPublic)
	}
	return parsedAltID{}, false
}

func decodeFolderEntryID(raw []byte, wantPublic bool) (parsedAltID, bool) {
	eid, err := ext.NewPull(raw, 0).FolderEntryID()
	if err != nil || eid.Flags != 0 || eid.Pad1 != [2]byte{} {
		return parsedAltID{}, false
	}
	wantType := mapi.EitLTPrivateFolder
	if wantPublic {
		wantType = mapi.EitLTPublicFolder
	}
	if eid.EIDType != wantType || eid.ProviderUID != eid.FolderDBGUID.Flat() {
		return parsedAltID{}, false
	}
	fid := int64(mapi.GCToValue(eid.FolderGC)) // #nosec G115 -- 48-bit global counter fits positive int64
	if fid <= 0 {
		return parsedAltID{}, false
	}
	return parsedAltID{folderID: fid, hasGUID: true, storeGUID: eid.FolderDBGUID}, true
}

func validMessageEntryIDHeader(eid mapi.MessageEntryID, wantPublic bool) bool {
	wantType := mapi.EitLTPrivateMessage
	if wantPublic {
		wantType = mapi.EitLTPublicMessage
	}
	return eid.Flags == 0 &&
		eid.Pad1 == [2]byte{} &&
		eid.Pad2 == [2]byte{} &&
		eid.EIDType == wantType &&
		eid.ProviderUID == eid.FolderDBGUID.Flat() &&
		eid.FolderDBGUID == eid.MessageDBGUID
}

func decodeMessageEntryID(raw []byte, wantPublic bool) (parsedAltID, bool) {
	eid, err := ext.NewPull(raw, 0).MessageEntryID()
	if err != nil || !validMessageEntryIDHeader(eid, wantPublic) {
		return parsedAltID{}, false
	}
	fid := int64(mapi.GCToValue(eid.FolderGC))  // #nosec G115 -- 48-bit global counter fits positive int64
	mid := int64(mapi.GCToValue(eid.MessageGC)) // #nosec G115 -- 48-bit global counter fits positive int64
	if fid <= 0 || mid <= 0 {
		return parsedAltID{}, false
	}
	return parsedAltID{
		folderID:  fid,
		messageID: mid,
		isItem:    true,
		hasGUID:   true,
		storeGUID: eid.FolderDBGUID,
	}, true
}

func encodeEntryIDBytes(guid mapi.GUID, id parsedAltID, isPublic bool) []byte {
	p := ext.NewPush(0)
	if id.isItem {
		eidType := mapi.EitLTPrivateMessage
		if isPublic {
			eidType = mapi.EitLTPublicMessage
		}
		p.MessageEntryID(mapi.MessageEntryID{
			ProviderUID:   guid.Flat(),
			EIDType:       eidType,
			FolderDBGUID:  guid,
			FolderGC:      mapi.ValueToGC(uint64(id.folderID)), // #nosec G115 -- positive id checked before encoding
			MessageDBGUID: guid,
			MessageGC:     mapi.ValueToGC(uint64(id.messageID)), // #nosec G115 -- positive id checked before encoding
		})
		return p.Bytes()
	}
	eidType := mapi.EitLTPrivateFolder
	if isPublic {
		eidType = mapi.EitLTPublicFolder
	}
	p.FolderEntryID(mapi.FolderEntryID{
		ProviderUID:  guid.Flat(),
		EIDType:      eidType,
		FolderDBGUID: guid,
		FolderGC:     mapi.ValueToGC(uint64(id.folderID)), // #nosec G115 -- positive id checked before encoding
	})
	return p.Bytes()
}

func formatConvertedToken(format string, entryBytes []byte, id parsedAltID, tokenMailbox string) string {
	if format == idFormatEwsId {
		if id.isItem {
			return oxews.EncodeItemID(oxews.ItemID{
				FolderID:  id.folderID,
				MessageID: id.messageID,
				UID:       id.uid,
				Mailbox:   tokenMailbox,
			})
		}
		return oxews.EncodeFolderIDFor(id.folderID, tokenMailbox)
	}
	tag := storeIDFolderTag
	if id.isItem {
		tag = storeIDItemTag
	}
	switch format {
	case idFormatEntryId:
		return base64.StdEncoding.EncodeToString(entryBytes)
	case idFormatHexEntryId:
		return strings.ToUpper(hex.EncodeToString(entryBytes))
	case idFormatStoreId:
		return base64.StdEncoding.EncodeToString(append([]byte{tag}, entryBytes...))
	case idFormatOwaId:
		b64 := base64.StdEncoding.EncodeToString(append([]byte{tag}, entryBytes...))
		return url.QueryEscape(b64)
	case idFormatEwsLegacyId:
		return base64.StdEncoding.EncodeToString(append([]byte{0x00, tag}, entryBytes...))
	}
	return ""
}
