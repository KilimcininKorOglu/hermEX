package pst

import (
	"fmt"
	"io"
	"strings"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// BuildParitySnapshot inspects an ANSI or Unicode MS-PST archive without
// modifying any mailbox store and produces a canonical mail ParitySnapshot.
func BuildParitySnapshot(r io.ReaderAt, size int64, deep bool) (objectstore.ParitySnapshot, error) {
	ndb, err := openNDB(r, size)
	if err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	arch, err := readArchive(ndb)
	if err != nil {
		return objectstore.ParitySnapshot{}, err
	}
	return snapshotArchive(arch, deep), nil
}

func snapshotArchive(arch *pstArchive, deep bool) objectstore.ParitySnapshot {
	snap := objectstore.ParitySnapshot{
		Folders:  []objectstore.ParityFolder{},
		Messages: []objectstore.ParityMessage{},
	}
	folderMap := map[string]int{}
	for _, f := range arch.folders {
		segs, cls, ok := arch.folderPathSegments(f.nid)
		if !ok || isNonMailPSTContainer(cls) {
			continue
		}
		registerParityFolder(&snap, folderMap, strings.Join(segs, "/"))
	}
	for _, pm := range arch.messages {
		addPSTMessageParity(&snap, folderMap, arch, pm, deep)
	}
	return snap
}

func registerParityFolder(snap *objectstore.ParitySnapshot, m map[string]int, rawPath string) int {
	key := objectstore.NormalizeParityFolderPath(rawPath)
	if key == "" {
		key = "inbox"
		rawPath = "Inbox"
	}
	if idx, ok := m[key]; ok {
		return idx
	}
	idx := len(snap.Folders)
	snap.Folders = append(snap.Folders, objectstore.ParityFolder{Key: key, Path: rawPath})
	m[key] = idx
	return idx
}

func addPSTMessageParity(snap *objectstore.ParitySnapshot, folderMap map[string]int, arch *pstArchive, pm parsedMessage, deep bool) {
	cls := readStringPropAny(pm.msg.Props, mapi.PrMessageClass)
	if isPIMMessageClassPST(cls) {
		return
	}
	rawPath := "Inbox"
	if segs, folderCls, ok := arch.folderPathSegments(pm.folderNID); ok {
		if isNonMailPSTContainer(folderCls) {
			return
		}
		rawPath = strings.Join(segs, "/")
	}
	idx := registerParityFolder(snap, folderMap, rawPath)
	msg := pstMessageToParity(snap.Folders[idx].Key, pm, deep)
	snap.Folders[idx].MessageCount++
	snap.Folders[idx].TotalBytes += msg.Size
	snap.TotalBytes += msg.Size
	snap.Messages = append(snap.Messages, msg)
}

func pstMessageToParity(folderKey string, pm parsedMessage, deep bool) objectstore.ParityMessage {
	mid := readStringPropAny(pm.msg.Props, mapi.PrInternetMessageID)
	subj := readStringPropAny(pm.msg.Props, mapi.PrSubject)
	sender := readStringPropAny(pm.msg.Props, mapi.PrSenderEmailAddress)
	if strings.TrimSpace(sender) == "" {
		sender = readStringPropAny(pm.msg.Props, mapi.PrSentRepresentingEmailAddress)
	}
	dateUnix := pstParityDateUnix(pm.msg.Props)
	msgSize := pstApproxMessageSize(pm)
	out := objectstore.ParityMessage{
		FolderKey: folderKey,
		MessageID: objectstore.NormalizeDedupMessageID(mid),
		Subject:   objectstore.NormalizeParitySubject(subj),
		From:      objectstore.NormalizeParityAddress(sender),
		DateUnix:  dateUnix,
		Size:      msgSize,
	}
	if deep {
		body := readStringPropAny(pm.msg.Props, mapi.PrBody)
		out.BodyHash = objectstore.CanonicalBodyHashFromParts(body, pstAttachmentTokens(pm))
	}
	out.Digest = objectstore.CanonicalMessageDigest(out, deep)
	return out
}

func pstParityDateUnix(props mapi.PropertyValues) int64 {
	for _, tag := range []mapi.PropTag{mapi.PrClientSubmitTime, mapi.PrMessageDeliveryTime, mapi.PrCreationTime} {
		if v, ok := props.Get(tag); ok {
			if nt, okT := v.(uint64); okT && nt > 0 {
				return mapi.NTTimeToUnix(nt).UTC().Unix()
			}
		}
	}
	return 0
}

func pstApproxMessageSize(pm parsedMessage) int64 {
	if v, ok := int32Prop(pm.msg.Props, mapi.PrMessageSize); ok && v > 0 {
		return int64(v)
	}
	total := int64(len(readStringPropAny(pm.msg.Props, mapi.PrBody)))
	for _, a := range pm.msg.Attachments {
		if raw, ok := a.Props.Get(mapi.PrAttachDataBin); ok {
			if b, okB := raw.([]byte); okB {
				total += int64(len(b))
			}
		}
	}
	return total
}

func pstAttachmentTokens(pm parsedMessage) []string {
	var out []string
	for _, a := range pm.msg.Attachments {
		name := readStringPropAny(a.Props, mapi.PrAttachLongFilename)
		if name == "" {
			name = readStringPropAny(a.Props, mapi.PrAttachFilename)
		}
		if name == "" {
			continue
		}
		sz := 0
		if raw, ok := a.Props.Get(mapi.PrAttachDataBin); ok {
			if b, okB := raw.([]byte); okB {
				sz = len(b)
			}
		}
		out = append(out, fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(name)), sz))
	}
	return out
}

func isNonMailPSTContainer(cls string) bool {
	low := strings.ToLower(strings.TrimSpace(cls))
	return strings.HasPrefix(low, "ipf.contact") ||
		strings.HasPrefix(low, "ipf.appointment") ||
		strings.HasPrefix(low, "ipf.task") ||
		strings.HasPrefix(low, "ipf.stickynote") ||
		strings.HasPrefix(low, "ipf.journal")
}

func isPIMMessageClassPST(cls string) bool {
	low := strings.ToLower(strings.TrimSpace(cls))
	return strings.HasPrefix(low, "ipm.contact") ||
		strings.HasPrefix(low, "ipm.appointment") ||
		strings.HasPrefix(low, "ipm.task") ||
		strings.HasPrefix(low, "ipm.stickynote") ||
		strings.HasPrefix(low, "ipm.activity")
}
