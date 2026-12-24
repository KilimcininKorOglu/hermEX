package mapi

// Standard property tags (MS-OXPROPS). Constants are added per consumer; this
// set covers the folder property bag the object store writes when seeding and
// creating folders.
const (
	PrDisplayName           = PropTag(0x3001001F) // PtUnicode
	PrComment               = PropTag(0x3004001F) // PtUnicode
	PrContainerClass        = PropTag(0x3613001F) // PtUnicode
	PrCreationTime          = PropTag(0x30070040) // PtSysTime
	PrLastModificationTime  = PropTag(0x30080040) // PtSysTime
	PrHierRev               = PropTag(0x40820040) // PtSysTime
	PrLocalCommitTime       = PropTag(0x67090040) // PtSysTime
	PrLocalCommitTimeMax    = PropTag(0x670A0040) // PtSysTime
	PrChangeKey             = PropTag(0x65E20102) // PtBinary (XID)
	PrPredecessorChangeList = PropTag(0x65E30102) // PtBinary (PCL)
	PrAttrHidden            = PropTag(0x10F4000B) // PtBoolean
	PrAttrHiddenMask        = PropTag(0x10F40003) // PtLong (address-book hide mask)
	// PR_SCHDINFO_* store properties (MS-OXOSFB) configuring a mailbox's automatic
	// meeting-request processing: auto-accept conflict-free requests, and decline
	// recurring / conflicting ones. The delivery engine reads them per-mailbox.
	PrScheduleInfoAutoAccept        = PropTag(0x686D000B) // PtBoolean (PidTagScheduleInfoAutoAcceptAppointments)
	PrScheduleInfoDisallowRecurring = PropTag(0x686E000B) // PtBoolean (PidTagScheduleInfoDisallowRecurringAppts)
	PrScheduleInfoDisallowOverlap   = PropTag(0x686F000B) // PtBoolean (PidTagScheduleInfoDisallowOverlappingAppts)
	PrInternetArticleNumber         = PropTag(0x0E230003) // PtLong
	PrInternetArticleNumberNext     = PropTag(0x67510003) // PtLong
	PrDeletedCountTotal             = PropTag(0x670B0003) // PtLong
	PrDeletedFolderCount            = PropTag(0x66410003) // PtLong
	PrHierarchyChangeNum            = PropTag(0x663E0003) // PtLong
	PrParentFolderID                = PropTag(0x67490014) // PtI8 (PidTagParentFolderId)
	PrFolderID                      = PropTag(0x67480014) // PtI8 (PidTagFolderId)
	PrMid                           = PropTag(0x674A0014) // PtI8 (PidTagMid, the message id)
	PrInstID                        = PropTag(0x674D0014) // PtI8 (PidTagInstID, [MS-OXCTABL] 2.2.1.1)
	PrInstanceNum                   = PropTag(0x674E0003) // PtLong (PidTagInstanceNum, [MS-OXCTABL] 2.2.1.2)
	PrRowType                       = PropTag(0x0FF50003) // PtLong (PidTagRowType, [MS-OXCTABL] 2.2.1.3)
)

// ICS / FastTransfer object-identity property tags (MS-OXCFXICS): the change
// identification a message change header carries and the recipient/attachment
// object containers a message-change stream delimits with MetaTagFXDelProp.
const (
	PrSourceKey          = PropTag(0x65E00102) // PtBinary (PidTagSourceKey)
	PrParentSourceKey    = PropTag(0x65E10102) // PtBinary (PidTagParentSourceKey)
	PrChangeNumber       = PropTag(0x67A40014) // PtI8 (PidTagChangeNumber)
	PrAssociated         = PropTag(0x67AA000B) // PtBoolean (PidTagAssociated)
	PrMsgStatus          = PropTag(0x0E170003) // PtLong (PidTagMessageStatus)
	PrMessageRecipients  = PropTag(0x0E12000D) // PtObject (PidTagMessageRecipients)
	PrMessageAttachments = PropTag(0x0E13000D) // PtObject (PidTagMessageAttachments)
)

// Store-root property tags written when seeding a mailbox.
const (
	PrOOFState                  = PropTag(0x661D000B) // PtBoolean (out-of-office)
	PrMessageSizeExtended       = PropTag(0x0E080014) // PtI8
	PrNormalMessageSizeExtended = PropTag(0x66B30014) // PtI8
	PrAssocMessageSizeExtended  = PropTag(0x66B40014) // PtI8
	// Store quota limits (store-root, PtLong, in kibibytes; 0 = unlimited). The
	// store enforces receive/send against the live PR_MESSAGE_SIZE_EXTENDED usage;
	// storage is the warning threshold.
	PrStorageQuotaLimit    = PropTag(0x66720003) // PtLong (warn quota, KiB)
	PrProhibitReceiveQuota = PropTag(0x666A0003) // PtLong (block delivery, KiB)
	PrProhibitSendQuota    = PropTag(0x666E0003) // PtLong (block submission, KiB)
	// PrWebmailSettings is the provider-defined store-root property (0x6772)
	// that holds the webmail client's settings tree as a JSON string, so
	// settings and signatures persist as a MAPI property rather than in a
	// dedicated table.
	PrWebmailSettings = PropTag(0x6772001F) // PtUnicode

	// PrRoamingDatatypes indicates which roaming stream properties an FAI
	// configuration message carries ([MS-OXOCFG] 2.2.2.1).
	PrRoamingDatatypes = PropTag(0x7C060003) // PtLong
	// PrRoamingDictionary carries the UTF-8 dictionary.xsd XML payload ([MS-OXOCFG] 2.2.2.2).
	PrRoamingDictionary = PropTag(0x7C070102) // PtBinary
	// PrRoamingXmlStream is the XML payload of an FAI configuration message
	// ([MS-OXOCFG] 2.2.1). The master category list rides it as the XML of
	// [MS-OXOCFG] 2.2.5, which is what makes the list interoperate with Outlook.
	PrRoamingXmlStream = PropTag(0x7C080102) // PtBinary
	// PrRoamingBinary carries the opaque binary stream payload of an FAI message ([MS-OXOCFG] 2.2.2.4).
	PrRoamingBinary = PropTag(0x7C090102) // PtBinary

	RoamingDatatypeBinary uint32 = 0x00000001
	RoamingDatatypeXML    uint32 = 0x00000002
	RoamingDatatypeDict   uint32 = 0x00000004
	// PrOOFSettings is the provider-defined store-root property (0x6773) holding
	// the out-of-office configuration (reply text, subject, schedule) as a JSON
	// string. The on/off flag is mirrored into the standard PrOOFState boolean.
	PrOOFSettings = PropTag(0x6773001F) // PtUnicode
	// PrSmimeIdentity is the provider-defined store-root property (0x6775) holding
	// the user's S/MIME identity as JSON: the password-protected PKCS#12 container
	// and its public certificate, both base64. The container stays encrypted at
	// rest under its own passphrase, which the webmail unlocks per session and
	// never persists.
	PrSmimeIdentity = PropTag(0x6775001F) // PtUnicode
	// PrSmimeCertStore is the provider-defined store-root property (0x6776) holding
	// recipient certificates for encryption as a JSON map of address to base64 DER,
	// uploaded by the user or harvested from verified signed mail.
	PrSmimeCertStore = PropTag(0x6776001F) // PtUnicode
	// PrActiveSyncState is the provider-defined store-root property (0x6777) holding
	// the ActiveSync per-device sync state as a JSON tree (device records, folder
	// hierarchy keys, and per-collection sync keys plus the item snapshot the
	// snapshot-diff Sync compares against). It persists as a property, not a
	// dedicated table, like the other subsystem state.
	PrActiveSyncState = PropTag(0x6777001F) // PtUnicode
	// PrEwsSyncState is the provider-defined store-root property (0x6778) holding
	// the EWS sync state as a JSON tree (the folder-hierarchy sync state plus the
	// per-folder item snapshot the SyncFolderItems snapshot-diff compares against).
	// It persists as a property, not a dedicated table, like the other subsystem
	// state.
	PrEwsSyncState = PropTag(0x6778001F) // PtUnicode
	// PrActiveSyncDevices is the provider-defined store-root property (0x6779)
	// holding ActiveSync device metadata as a JSON tree (per device: type,
	// user-agent, negotiated protocol version, first/last connection time, and
	// remote-wipe status). It is a sibling of PrActiveSyncState so a best-effort
	// metadata write never collides with the sync-state blob a command updates.
	PrActiveSyncDevices = PropTag(0x6779001F) // PtUnicode
	// PrAbDelegates is the provider-defined store-root property (0x677A) holding the
	// mailbox's public-delegate list, the addresses permitted to act for this
	// mailbox, as a JSON array of SMTP addresses. NSPI serves it on the
	// PR_EMS_AB_PUBLIC_DELEGATES container and edits it via ModLinkAtt; the admin
	// console manages the same list. It is per-mailbox (a store property, not the
	// directory DB), like the other subsystem state.
	PrAbDelegates = PropTag(0x677A001F) // PtUnicode
	// PrAbSendAs is the provider-defined store-root property (0x677B) holding the
	// mailbox's send-as list, the addresses permitted to send mail AS this mailbox
	// (the From identity, not "on behalf of"), as a JSON array of SMTP addresses.
	// It is per-mailbox (a store property, not the directory DB) like PrAbDelegates;
	// the MTA consults it to authorize an authenticated submission whose envelope
	// sender is another mailbox, and the admin console manages the same list.
	PrAbSendAs = PropTag(0x677B001F) // PtUnicode
	// PrAbStoreOwners is the provider-defined store-root property (0x677C) holding the
	// mailbox's additional store-owner list, the addresses granted read-write access
	// to every object in the mailbox (full mailbox access), as a JSON array of SMTP
	// addresses. It is per-mailbox (a store property, not the directory DB) like
	// PrAbDelegates and, deliberately, not the wire-editable folder permission table:
	// the privileged store-owner grant is admin-managed and must survive a client's
	// folder-permission edits. Permission resolution grants a listed owner full member
	// rights on every folder, and the store-open gate admits them.
	PrAbStoreOwners = PropTag(0x677C001F) // PtUnicode
	// PrSyncPolicy is the provider-defined store-root property (0x677D) holding a
	// mailbox's per-user ActiveSync device-policy override as a JSON object of policy
	// field → value. It is merged beneath the global default at device provisioning;
	// an unset field inherits the default. Per-mailbox (a store property) like the
	// other per-user settings.
	PrSyncPolicy = PropTag(0x677D001F) // PtUnicode
	// PrUserConfigurations is the provider-defined store-root property (0x677E)
	// holding the mailbox's EWS user-configuration objects as a JSON array. Each
	// record carries the resolving folder id, the configuration name, and its
	// typed dictionary entries plus opaque XML/binary blobs, so a config written
	// by one EWS client round-trips byte-identically to the next. Per-mailbox (a
	// store property) like the other per-user settings.
	PrUserConfigurations = PropTag(0x677E001F) // PtUnicode
	// PrAbSendOnBehalf is the provider-defined store-root property (0x677F) holding
	// the mailbox's send-on-behalf-of list, the addresses permitted to send mail that
	// names this mailbox in From while naming the real sender in Sender, as a JSON
	// array of SMTP addresses. It is the grant PrAbSendAs is NOT: a send-as grant puts
	// only this mailbox on the message, and an on-behalf grant puts both. Per-mailbox
	// (a store property) like PrAbDelegates, which stays the access gate and grants no
	// send of its own.
	PrAbSendOnBehalf = PropTag(0x677F001F) // PtUnicode
)

// Large message/attachment content property tags. These hold bodies and
// attachment payloads and are offloaded to content-addressed files rather than
// stored inline in the property tables.
const (
	PrBody                     = PropTag(0x1000001F) // PtUnicode (PidTagBody)
	PrBodyA                    = PropTag(0x1000001E) // PtString8
	PrHTML                     = PropTag(0x10130102) // PtBinary (PidTagHtml)
	PrRTFCompressed            = PropTag(0x10090102) // PtBinary
	PrTransportMessageHeaders  = PropTag(0x007D001F) // PtUnicode
	PrTransportMessageHeadersA = PropTag(0x007D001E) // PtString8
	PrDisplayTo                = PropTag(0x0E04001F) // PtUnicode (PidTagDisplayTo)
	PrDisplayCc                = PropTag(0x0E03001F) // PtUnicode (PidTagDisplayCc)
	PrAttachDataBin            = PropTag(0x37010102) // PtBinary (PidTagAttachDataBinary)
	PrAttachDataObj            = PropTag(0x3701000D) // PtObject
	// PrSmimeOriginal is the provider-defined message property (0x6774) holding
	// the original wire bytes of a signed or encrypted S/MIME message. The store
	// serves these verbatim instead of re-synthesizing the message, because
	// oxcmail.Export rebuilds the MIME tree and would invalidate the signature or
	// mangle the envelope. Offloaded to a content file like other large content.
	PrSmimeOriginal = PropTag(0x67740102) // PtBinary
	// PrIcalOriginal is the provider-defined message property (0x6775) holding the
	// original iCalendar bytes of a RECURRING appointment. v1 cannot synthesize the
	// binary recurrence pattern, so a recurring event is preserved verbatim and
	// served unchanged rather than re-synthesized through oxcical.Export (the same
	// strategy as PrSmimeOriginal). Offloaded to a content file like other large
	// content. Non-recurring events do not set this and round-trip through Export.
	PrIcalOriginal = PropTag(0x67750102) // PtBinary
	// PrScheduleOriginal is the provider-defined message property (0x6776) holding
	// the original wire bytes of a delivered scheduling message (a meeting request,
	// response, or cancellation). The store serves these verbatim: re-synthesizing
	// through oxcmail.Export would demote the text/calendar invitation from a body
	// alternative to an attachment. Offloaded to a content file like other large
	// content. (Same strategy as PrSmimeOriginal.)
	PrScheduleOriginal = PropTag(0x67760102) // PtBinary
	// PrEmbeddedContact is the provider-defined attachment property (0x6780) holding
	// the properties of an attached contact (an embedded IPM.Contact), encoded by
	// oxvcard.EncodeEmbedded. The embedded message itself is stored as RFC 5322
	// bytes, which carry neither its class nor its contact fields; this keeps them,
	// so the attachment reopens as the contact it was and is sent as a vCard.
	PrEmbeddedContact = PropTag(0x67800102) // PtBinary
	// PrAutoReplyHistory is the provider-defined store-root property (0x6781)
	// holding, as a JSON string, the senders each automatic reply list (the
	// out-of-office reply and each vacation rule) has already answered, so a sender
	// is answered once per period (RFC 3834 section 2).
	PrAutoReplyHistory = PropTag(0x6781001F) // PtUnicode
	// PrConversationActions is the provider-defined store-root property (0x6782)
	// holding, as a JSON map from lowercase-hex 16-byte ConversationId to target
	// folder_id, persistent MoveAlways rules configured via ActiveSync ItemOperations Move.
	PrConversationActions = PropTag(0x6782001F) // PtUnicode

	// Standard delivery/recipient rule-evaluation message tags (MS-OXPROPS).
	PrAutoForwarded  = PropTag(0x0005000B) // PtBoolean (PidTagAutoForwarded)
	PrMessageToMe    = PropTag(0x0057000B) // PtBoolean (PidTagMessageToMe)
	PrMessageCcMe    = PropTag(0x0058000B) // PtBoolean (PidTagMessageCcMe)
	PrMessageRecipMe = PropTag(0x0059000B) // PtBoolean (PidTagMessageRecipientMe)

	// Synthetic rule-evaluation property tags injected into the transient property
	// bag during inbox rule evaluation (0x6783-0x6786).
	PrMessageOnlyToMe    = PropTag(0x6783000B) // PtBoolean (owner is the sole To recipient)
	PrRecipientSmtpAddrs = PropTag(0x6784101F) // PtMvUnicode (lowercase To/Cc SMTP addresses)
	PrAutoReply          = PropTag(0x6785000B) // PtBoolean (IPM.Note.Rules.OofTemplate* or RFC 3834 Auto-Submitted: auto-replied)
	PrMessageEncrypted   = PropTag(0x6786000B) // PtBoolean (S/MIME or OpenPGP encrypted message)
	// Snooze metadata tags stored on snoozed messages inside PrivateFIDSnoozed.
	PrSnoozeUntil      = PropTag(0x67870040) // PtSysTime (UTC NT time when message awakens)
	PrSnoozeOrigFolder = PropTag(0x67880014) // PtI8 (original folder_id before snoozing)
	// PrOpenPGPIdentity is the provider-defined store-root property (0x6789)
	// holding the user's OpenPGP identity as JSON (mode, armored public key,
	// optional server-encrypted private key or client-sealed vault, and optional
	// revocation certificate).
	PrOpenPGPIdentity = PropTag(0x6789001F) // PtUnicode
	// PrOpenPGPKeyStore is the provider-defined store-root property (0x678A)
	// holding trusted/imported recipient OpenPGP public keys as a JSON map of
	// lowercased email address to ASCII-armored public key block.
	PrOpenPGPKeyStore = PropTag(0x678A001F) // PtUnicode
	// PrAutocryptPeers is the provider-defined store-root property (0x678B)
	// holding Autocrypt Level 1.1 peer state keyed by lowercased email address.
	PrAutocryptPeers = PropTag(0x678B001F) // PtUnicode
)

// Folder properties the store computes rather than stores ([MS-OXCFOLD]
// 2.2.2.2.1).
const (
	PrContentCount       = PropTag(0x36020003) // PtLong, non-FAI messages (a store's: in the mailbox)
	PrContentUnreadCount = PropTag(0x36030003) // PtLong
	PrSubfolders         = PropTag(0x360A000B) // PtBoolean
	PrFolderType         = PropTag(0x36010003) // PtLong: 0 root, 1 generic, 2 search
	PrFolderFlags        = PropTag(0x66A80003) // PtLong: 1 IPM, 2 search, 4 normal, 8 rules
	PrParentEntryID      = PropTag(0x0E090102) // PtBinary, the containing folder's entry id
	// PrRights and PrAccess are computed from the caller's effective folder rights.
	PrRights = PropTag(0x66390003) // PtLong, the caller's folder rights
	PrAccess = PropTag(0x0FF40003) // PtLong, the operations open to the caller ([MS-OXCPRPT] 2.2.1.1)

	// Special-folder pointer and extended-flag properties ([MS-OXOSFLD] 2.2.4-2.2.5,
	// [MS-OXOCFG] 2.2.7, [MS-OXOSRCH] 2.2.2.1.2).
	PrAdditionalRenEntryIds   = PropTag(0x36D81102) // PtMvBinary (PidTagAdditionalRenEntryIds)
	PrAdditionalRenEntryIdsEx = PropTag(0x36D90102) // PtBinary (PidTagAdditionalRenEntryIdsEx)
	PrExtendedFolderFlags     = PropTag(0x36DA0102) // PtBinary (PidTagExtendedFolderFlags)

	// Search folder definition message properties ([MS-OXOSRCH] 2.2.1.2).
	PrSearchFolderLastUsed     = PropTag(0x68340003) // PtLong (PidTagSearchFolderLastUsed)
	PrSearchFolderExpiration   = PropTag(0x683A0003) // PtLong (PidTagSearchFolderExpiration)
	PrSearchFolderTemplateID   = PropTag(0x68410003) // PtLong (PidTagSearchFolderTemplateId)
	PrSearchFolderID           = PropTag(0x68420102) // PtBinary (PidTagSearchFolderId)
	PrSearchFolderTag          = PropTag(0x68430003) // PtLong (PidTagSearchFolderTag)
	PrSearchFolderRecreateInfo = PropTag(0x68440102) // PtBinary (PidTagSearchFolderRecreateInfo)
	PrSearchFolderDefinition   = PropTag(0x68450102) // PtBinary (PidTagSearchFolderDefinition)
	PrSearchFolderStorageType  = PropTag(0x68460003) // PtLong (PidTagSearchFolderStorageType)
	PrSearchFolderEfpFlags     = PropTag(0x68480003) // PtLong (PidTagSearchFolderEfpFlags)
)

// Logon (store) properties the server computes ([MS-OXCSTOR] 2.2.2.1.1).
const (
	PrStoreState          = PropTag(0x340E0003) // PtLong: 0x01000000 with an active search folder
	PrMailboxOwnerEntryID = PropTag(0x661B0102) // PtBinary, the owner's address-book entry id
	PrMailboxOwnerName    = PropTag(0x661C001F) // PtUnicode
	PrUserEntryID         = PropTag(0x66190102) // PtBinary, the logged-on user's address-book entry id
	PrLocaleID            = PropTag(0x66A10003) // PtLong, the LCID for system-generated messages
	PrSortLocaleID        = PropTag(0x67050003) // PtLong, the LCID tables sort by
	PrCodePageID          = PropTag(0x66C30003) // PtLong, the client code page
	// PrSerializedReplidGuidMap is the logon's REPLID/REPLGUID pairs, 18 bytes each.
	PrSerializedReplidGuidMap = PropTag(0x66380102) // PtBinary
)

// PrAddressBookDisplayNamePrintable is PidTagAddressBookDisplayNamePrintable
// ([MS-OXOABK] 2.2.3.7), the form of an address book object's display name the
// client renders in its own code page; Outlook copies it onto a recipient row.
const PrAddressBookDisplayNamePrintable = PropTag(0x39FF001F) // PtUnicode

// TNEF-related property tags ([MS-OXTNEF], [MS-OXCMSG]): the ones a decoded TNEF
// stream sets that no other code path names.
const (
	PrOriginalMessageClass = PropTag(0x004B001F) // PtUnicode
	PrTnefCorrelationKey   = PropTag(0x007F0102) // PtBinary, pairs a TNEF part with its message
	PrAttachTransportName  = PropTag(0x370C001F) // PtUnicode
	PrAttachTag            = PropTag(0x370A0102) // PtBinary
	PrAttachEncoding       = PropTag(0x37020102) // PtBinary
)

// Report property tags ([MS-OXOMSG] 2.2.2): what a delivery status notification
// or a message disposition notification records on the report message and on
// each recipient it reports on.
const (
	PrReportingMessageTransferAgent = PropTag(0x6820001F) // PtUnicode, the DSN Reporting-MTA
	PrRemoteMessageTransferAgent    = PropTag(0x0C21001F) // PtUnicode (recipient), the DSN Remote-MTA
	PrSupplementaryInfo             = PropTag(0x0C1B001F) // PtUnicode (recipient)
	PrReportTime                    = PropTag(0x00320040) // PtSysTime
	PrDeliverTime                   = PropTag(0x00100040) // PtSysTime (recipient)
	PrNonDeliveryReportStatusCode   = PropTag(0x0C200003) // PtLong (recipient), status as kind*100+subject*10+detail
	PrNonDeliveryReportDiagCode     = PropTag(0x0C050003) // PtLong (recipient)
	PrNonDeliveryReportReasonCode   = PropTag(0x0C040003) // PtLong (recipient)
	PrOriginalDisplayTo             = PropTag(0x0074001F) // PtUnicode
	PrOriginalDeliveryTime          = PropTag(0x00550040) // PtSysTime
	PrReceiptTime                   = PropTag(0x002A0040) // PtSysTime
	PrReportText                    = PropTag(0x1001001F) // PtUnicode, the MDN Disposition
	PrParentKey                     = PropTag(0x00250102) // PtBinary
	PrOriginalMessageID             = PropTag(0x1046001F) // PtUnicode
)

// Message envelope property tags (MS-OXCMAIL / MS-OXOMSG): the standard
// header-derived properties an imported message carries.
const (
	PrMessageClass        = PropTag(0x001A001F) // PtUnicode (PidTagMessageClass)
	PrMessageClassA       = PropTag(0x001A001E) // PtString8 (PidTagMessageClass, ASCII, receive-folder table)
	PrSubject             = PropTag(0x0037001F) // PtUnicode
	PrSubjectPrefix       = PropTag(0x003D001F) // PtUnicode
	PrNormalizedSubject   = PropTag(0x0E1D001F) // PtUnicode
	PrImportance          = PropTag(0x00170003) // PtLong
	PrSensitivity         = PropTag(0x00360003) // PtLong
	PrClientSubmitTime    = PropTag(0x00390040) // PtSysTime
	PrMessageDeliveryTime = PropTag(0x0E060040) // PtSysTime
	PrDeferredSendTime    = PropTag(0x3FEF0040) // PtSysTime (PidTagDeferredSendTime, MS-OXOMSG), absolute time to release a deferred send
	PrDeletedOn           = PropTag(0x668F0040) // PtSysTime (PidTagDeletedOn): when a message was soft-deleted into the Recoverable Items dumpster; drives retention
	PrStartDate           = PropTag(0x00600040) // PtSysTime (PidTagStartDate), appointment start, mirrors PidLidAppointmentStartWhole
	PrEndDate             = PropTag(0x00610040) // PtSysTime (PidTagEndDate), appointment end, mirrors PidLidAppointmentEndWhole
	PrMessageFlags        = PropTag(0x0E070003) // PtLong
	PrHasAttachments      = PropTag(0x0E1B000B) // PtBoolean (PidTagHasAttachments), computed from the attachment rows
	PrRead                = PropTag(0x0E69000B) // PtBoolean (PidTagRead), computed from the read state
	PrMessageSize         = PropTag(0x0E080003) // PtLong (PidTagMessageSize), total message size in bytes
	PrFlagStatus          = PropTag(0x10900003) // PtLong (PidTagFlagStatus, MS-OXOFLAG), 0 none / 1 complete / 2 flagged
	PrFollowupIcon        = PropTag(0x10950003) // PtLong (PidTagFollowupIcon), flag color: 0 clear / 1 purple / 2 orange / 3 green / 4 yellow / 5 blue / 6 red
	PrFlagCompleteTime    = PropTag(0x10910040) // PtSysTime (PidTagFlagCompleteTime), when the flag was marked complete
	// Reply/forward verb tracking (MS-OXOMSG 2.2.1.14-15): the last reply or
	// forward action performed on a message and when, which a client renders as
	// the replied/forwarded icon. SmartReply and SmartForward stamp these onto the
	// source message so the icon survives across devices.
	PrIconIndex             = PropTag(0x10800003) // PtLong (PidTagIconIndex, MS-OXOPOST 2.2.2.3: 1 for IPM.Post)
	PrLastVerbExecuted      = PropTag(0x10810003) // PtLong (PidTagLastVerbExecuted, a NOTEIVERB value)
	PrLastVerbExecutionTime = PropTag(0x10820040) // PtSysTime (PidTagLastVerbExecutionTime)
	PrCreatorName           = PropTag(0x3FF8001F) // PtUnicode (PidTagCreatorName, MS-OXCMSG 2.2.1.51)
	PrLastModifierName      = PropTag(0x3FFA001F) // PtUnicode (PidTagLastModifierName, MS-OXCPRPT 2.2.1.5)
	PrInternetMessageID     = PropTag(0x1035001F) // PtUnicode
	PrInReplyToID           = PropTag(0x1042001F) // PtUnicode
	PrInternetReferences    = PropTag(0x1039001F) // PtUnicode
	PrConversationTopic     = PropTag(0x0070001F) // PtUnicode
	PrConversationIndex     = PropTag(0x00710102) // PtBinary
	PrConversationId        = PropTag(0x30130102) // PtBinary (PidTagConversationId)
	PrInternetCodepage      = PropTag(0x3FDE0003) // PtLong (PidTagInternetCodepage)
	PrPriority              = PropTag(0x00260003) // PtLong
)

// NOTEIVERB values for PrLastVerbExecuted (MS-OXOMSG 2.2.1.14): the reply and
// forward verbs a client maps to the replied/forwarded icon.
const (
	NoteVerbReplyToSender int32 = 102
	NoteVerbReplyToAll    int32 = 103
	NoteVerbForward       int32 = 104
)

// Message importance/sensitivity/flags values (MS-OXCMSG).
const (
	ImportanceLow    = 0
	ImportanceNormal = 1
	ImportanceHigh   = 2

	SensitivityNone         = 0
	SensitivityPersonal     = 1
	SensitivityPrivate      = 2
	SensitivityConfidential = 3

	MsgFlagRead       = 0x00000001 // mfRead
	MsgFlagSubmitted  = 0x00000004 // mfSubmitted
	MsgFlagUnsent     = 0x00000008 // mfUnsent
	MsgFlagHasAttach  = 0x00000010 // mfHasAttach
	MsgFlagAssociated = 0x00000040 // mfFAI
	MsgFlagRNPending  = 0x00000100 // mfNotifyRead
	MsgFlagNRNPending = 0x00000200 // mfNotifyUnread
)

// Sender and sent-representing identity property tags. Import fills both sets,
// falling back one to the other when a message names only one identity.
const (
	PrSenderName         = PropTag(0x0C1A001F) // PtUnicode
	PrSenderAddrType     = PropTag(0x0C1E001F) // PtUnicode
	PrSenderEmailAddress = PropTag(0x0C1F001F) // PtUnicode
	PrSenderSmtpAddress  = PropTag(0x5D01001F) // PtUnicode
	PrSenderEntryID      = PropTag(0x0C190102) // PtBinary
	PrSenderSearchKey    = PropTag(0x0C1D0102) // PtBinary

	PrSentRepresentingName         = PropTag(0x0042001F) // PtUnicode
	PrSentRepresentingAddrType     = PropTag(0x0064001F) // PtUnicode
	PrSentRepresentingEmailAddress = PropTag(0x0065001F) // PtUnicode
	PrSentRepresentingSmtpAddress  = PropTag(0x5D02001F) // PtUnicode
	PrSentRepresentingEntryID      = PropTag(0x00410102) // PtBinary
	PrSentRepresentingSearchKey    = PropTag(0x003B0102) // PtBinary

	// PrResponseRequested is set by a meeting organizer that wants attendees to
	// reply; an explicit false suppresses the response notification.
	PrResponseRequested = PropTag(0x0063000B) // PtBoolean

	// PrProcessed (PidTagProcessed, MS-OXOCAL 2.2.5.7) marks a received meeting
	// message the client has already applied to the calendar, so it is not applied
	// twice.
	PrProcessed = PropTag(0x7D01000B) // PtBoolean
)

// Read-receipt (MDN) property tags. A Disposition-Notification-To header sets
// PR_READ_RECEIPT_REQUESTED plus the notification address, which is re-emitted on
// export. The entryid is not synthesized (the mail path reads only name and
// address), matching the deferral applied to sender and recipient identities.
const (
	PrReadReceiptRequested = PropTag(0x0029000B) // PtBoolean
	// PrOriginatorDeliveryReportRequested (PidTagOriginatorDeliveryReportRequested,
	// 0x0023 PtBoolean) requests a delivery report per recipient on delivery.
	PrOriginatorDeliveryReportRequested = PropTag(0x0023000B) // PtBoolean
	PrNonReceiptNotificationRequested   = PropTag(0x0C06000B) // PtBoolean
	PrReadReceiptName                   = PropTag(0x402B001F) // PtUnicode
	PrReadReceiptAddrType               = PropTag(0x4029001F) // PtUnicode
	PrReadReceiptEmailAddress           = PropTag(0x402A001F) // PtUnicode
	PrReadReceiptSmtpAddress            = PropTag(0x5D05001F) // PtUnicode
	PrReadReceiptSearchKey              = PropTag(0x00530102) // PtBinary
	PrReadReceiptEntryID                = PropTag(0x00460102) // PtBinary
)

// Recipient property tags (one bag per recipient in the recipient table).
const (
	PrRecipientType           = PropTag(0x0C150003) // PtLong (mapiTo/Cc/Bcc)
	PrAddrType                = PropTag(0x3002001F) // PtUnicode
	PrEmailAddress            = PropTag(0x3003001F) // PtUnicode
	PrSmtpAddress             = PropTag(0x39FE001F) // PtUnicode
	PrTransmitableDisplayName = PropTag(0x3A20001F) // PtUnicode
	PrSearchKey               = PropTag(0x300B0102) // PtBinary
	PrEntryID                 = PropTag(0x0FFF0102) // PtBinary
	PrRecipientEntryID        = PropTag(0x5FF70102) // PtBinary
	PrRecordKey               = PropTag(0x0FF90102) // PtBinary
	PrInstanceKey             = PropTag(0x0FF60102) // PtBinary (PidTagInstanceKey)
	PrObjectType              = PropTag(0x0FFE0003) // PtLong
	PrDisplayType             = PropTag(0x39000003) // PtLong
	PrResponsibility          = PropTag(0x0E0F000B) // PtBoolean
	PrRecipientFlags          = PropTag(0x5FFD0003) // PtLong
	PrRowid                   = PropTag(0x30000003) // PtLong (PidTagRowid, recipient row id)
	PrSendRichInfo            = PropTag(0x3A40000B) // PtBoolean (PidTagSendRichInfo)

	// An attendee's pending counter proposal on the organizer's meeting ([MS-OXOCAL]
	// 2.2.4.10.4 to 2.2.4.10.6): whether it proposed a new time, and the UTC span.
	PrRecipientProposed          = PropTag(0x5FE1000B) // PtBoolean
	PrRecipientProposedStartTime = PropTag(0x5FE30040) // PtSysTime
	PrRecipientProposedEndTime   = PropTag(0x5FE40040) // PtSysTime

	// The response the organizer's meeting records for an attendee, and when the
	// attendee sent it ([MS-OXOCAL] 2.2.4.10.2 and 2.2.4.10.3).
	PrRecipientTrackStatus     = PropTag(0x5FFF0003) // PtLong
	PrRecipientTrackStatusTime = PropTag(0x5FFB0040) // PtSysTime
)

// Address-book container proptags (NSPI GetSpecialTable, [MS-OXNSPI] / [MS-OXOABK]).
const (
	PrContainerFlags   = PropTag(0x36000003) // PtLong (PidTagContainerFlags)
	PrDepth            = PropTag(0x30050003) // PtLong (PidTagDepth)
	PrEmsAbContainerID = PropTag(0xFFFD0003) // PtLong (PidTagAddressBookContainerId)
	PrEmsAbIsMaster    = PropTag(0xFFFB000B) // PtBoolean (PidTagAddressBookIsMaster)
	PrEmsAbMember      = PropTag(0x8009000D) // PtObject (PidTagAddressBookMember); a STAT container id selecting a list's members
	// PrEmsAbRoomCapacity (PidTagAddressBookRoomCapacity) is a resource mailbox's
	// seating capacity, what Outlook shows when booking a room or equipment. The NSPI
	// layer serves it as a PtLong from the directory's per-room capacity.
	PrEmsAbRoomCapacity = PropTag(0x08070003) // PtLong
	// PrEmsAbOwner (PidTagAddressBookOwner) is the EntryID of a distribution list's
	// owner (the managedBy attribute), what Outlook shows as the group's owner. The
	// NSPI layer serves the owner's permanent address-book EntryID.
	PrEmsAbOwner = PropTag(0x800C0102) // PtBinary
	// PrEmsAbThumbnailPhoto (PidTagThumbnailPhoto) is the address-book object's
	// portrait as raw image bytes, what Outlook and OWA show for a GAL entry. The
	// NSPI layer serves it from the mailbox's cross-protocol user-photo property.
	PrEmsAbThumbnailPhoto = PropTag(0x8C9E0102) // PtBinary
	// PrEmsAbX509Cert (PidTagAddressBookX509Certificate) is the GAL entry's S/MIME
	// public certificate(s), a multi-value binary of raw cert DER. Outlook reads it
	// to encrypt to a recipient; the NSPI layer serves it from the mailbox's
	// published S/MIME certificate.
	PrEmsAbX509Cert = PropTag(0x8C6A1102) // PtMvBinary
	// PrAddressBookPhoneticDisplayName (PidTagAddressBookPhoneticDisplayName,
	// [MS-OXOABK] §2.2.3.9 / [MS-OXPROPS] §2.562) holds the phonetic reading of
	// an address-book entry's display name for SortTypePhoneticDisplayName.
	PrAddressBookPhoneticDisplayName = PropTag(0x8C92001F) // PtUnicode
	// PrEmsAbPublicDelegates is a STAT container id selecting a mailbox's public
	// delegates: GetMatches reads the delegate list of the entry at cur_rec, and
	// ModLinkAtt edits the caller's own list (PidTagAddressBookPublicDelegates).
	PrEmsAbPublicDelegates = PropTag(0x8015000D) // PtObject
	// PrUserX509Certificate (PidTagUserX509Certificate) holds a user's
	// published X.509 certificate(s) (same backing store as PrEmsAbX509Cert).
	PrUserX509Certificate = PropTag(0x3A701102) // PtMvBinary
	// PrTemplateData (PidTagTemplateData) carries an [MS-OXOABKT] TRowSet UI
	// display template from NspiGetTemplateInfo.
	PrTemplateData = PropTag(0x00010102) // PtBinary
	// PrScriptData (PidTagScriptData) carries an [MS-OXOABKT] address
	// creation script from NspiGetTemplateInfo.
	PrScriptData = PropTag(0x00040102) // PtBinary
	// HAB and org-hierarchy address-book properties ([MS-OXPROPS] §2.538-§2.572).
	PrAddressBookManagerDN                     = PropTag(0x8005001F) // PtUnicode (PidTagAddressBookManagerDistinguishedName)
	PrAddressBookSeniorityIndex                = PropTag(0x8CA00003) // PtLong (PidTagAddressBookSeniorityIndex)
	PrAddressBookHierarchicalIsHierarchicalGrp = PropTag(0x8CDD000B) // PtBoolean (PidTagAddressBookHierarchicalIsHierarchicalGroup)
	PrAddressBookHierarchicalRootDepartment    = PropTag(0x8C98000D) // PtObject (PidTagAddressBookHierarchicalRootDepartment)
	PrAddressBookHierarchicalParentDepartment  = PropTag(0x8C99000D) // PtObject (PidTagAddressBookHierarchicalParentDepartment)
	PrAddressBookHierarchicalChildDepartments  = PropTag(0x8C9A000D) // PtObject (PidTagAddressBookHierarchicalChildDepartments)
	PrAddressBookHierarchicalDepartmentMembers = PropTag(0x8C97000D) // PtObject (PidTagAddressBookHierarchicalDepartmentMembers)
)

// Ambiguous-name-resolution proptags (NSPI GetMatches restrictions, [MS-OXNSPI]
// / [MS-OXOABK]). PR_ANR is not a stored property; it is a search directive that
// matches a token against an entry's account/SMTP and display name.
const (
	PrAnr  = PropTag(0x360A001F) // PtUnicode (PidTagAnr)
	PrAnrA = PropTag(0x360A001E) // PtString8 (PidTagAnr, ANSI)
)

// Recipient type values (PR_RECIPIENT_TYPE).
const (
	RecipTo  = 1 // mapiTo
	RecipCc  = 2 // mapiCc
	RecipBcc = 3 // mapiBcc
)

// Object/display type and recipient-flag values (MS-OXCDATA / MS-OXOABK).
const (
	ObjectTypeMailUser = 6 // MAPI_MAILUSER
	ObjectTypeDistList = 8 // MAPI_DISTLIST

	DisplayTypeMailUser = 0 // DT_MAILUSER
	DisplayTypeDistList = 1 // DT_DISTLIST

	RecipientSendable = 0x1 // recipSendable
)

// Attachment property tags (one bag per attachment in the attachment table).
// PR_ATTACH_DATA_BIN lives in the content-offload block above.
const (
	PrAttachLongFilename = PropTag(0x3707001F) // PtUnicode
	PrAttachFilename     = PropTag(0x3704001F) // PtUnicode (8.3 form)
	PrAttachExtension    = PropTag(0x3703001F) // PtUnicode
	PrAttachMimeTag      = PropTag(0x370E001F) // PtUnicode
	PrAttachContentID    = PropTag(0x3712001F) // PtUnicode
	PrAttachMethod       = PropTag(0x37050003) // PtLong
	PrAttachFlags        = PropTag(0x37140003) // PtLong
	PrRenderingPosition  = PropTag(0x370B0003) // PtLong
	PrAttachNum          = PropTag(0x0E210003) // PtLong (store-assigned)
	// PrAttachmentContactPhoto (PidTagAttachmentContactPhoto, 0x7FFF PT_BOOLEAN)
	// marks an attachment as the contact's photo (ContactPicture.jpg). Outlook
	// and the GAL read the photo from the attachment carrying this flag.
	PrAttachmentContactPhoto = PropTag(0x7FFF000B) // PtBoolean
	// PrAttachmentFlags (PidTagAttachmentFlags, [MS-OXCMSG] 2.2.2.23) marks an
	// attachment's special handling; AttachmentFlagException is a recurring
	// appointment's exception.
	PrAttachmentFlags = PropTag(0x7FFD0003) // PtLong
	// PrAttachmentHidden (PidTagAttachmentHidden, [MS-OXCMSG] 2.2.2.24) hides an
	// internal attachment (such as a recurrence exception) from user listings.
	PrAttachmentHidden = PropTag(0x7FFE000B) // PtBoolean
	// PrAttachSize (PidTagAttachSize, [MS-OXCMSG] 2.2.2.5) holds attachment size.
	PrAttachSize = PropTag(0x0E200003) // PtLong
	// PrExceptionReplaceTime (PidTagExceptionReplaceTime, [MS-OXOCAL] 2.2.10.1.6)
	// is the UTC start the occurrence an exception attachment replaces would have had.
	PrExceptionReplaceTime = PropTag(0x7FF90040) // PtSysTime
)

// AttachmentFlagException is the PidTagAttachmentFlags bit of an exception
// attachment on a recurring appointment ([MS-OXOCAL] 2.2.10.1.2, afException).
const AttachmentFlagException = 0x2

// Attachment method (PR_ATTACH_METHOD) and flag (PR_ATTACH_FLAGS) values.
const (
	AttachNone        = 0    // afNone
	AttachByValue     = 1    // afByValue
	AttachEmbeddedMsg = 5    // afEmbeddedMessage
	AttMhtmlRef       = 0x04 // attachment referenced by the HTML body (inline)
)

// Common container classes for default folders (PR_CONTAINER_CLASS values).
const (
	ContainerClassNote        = "IPF.Note"        // mail folders
	ContainerClassAppointment = "IPF.Appointment" // calendar
	ContainerClassContact     = "IPF.Contact"     // contacts
	ContainerClassTask        = "IPF.Task"        // tasks
	ContainerClassStickyNote  = "IPF.StickyNote"  // notes
	ContainerClassJournal     = "IPF.Journal"     // journal
)

// Contact (IPM.Contact) properties (PidTag*, MS-OXOCNTC). The email addresses,
// work address, file-as, IM address, and has-picture flag are NAMED properties
// in PSETID_Address (see namedprops.go); the tags below are the static PidTag
// contact properties carried directly on the message object.
const (
	// Name and identity.
	PrGivenName         = PropTag(0x3A06001F) // PtUnicode (PidTagGivenName)
	PrSurname           = PropTag(0x3A11001F) // PtUnicode (PidTagSurname)
	PrMiddleName        = PropTag(0x3A44001F) // PtUnicode (PidTagMiddleName)
	PrDisplayNamePrefix = PropTag(0x3A45001F) // PtUnicode (PidTagDisplayNamePrefix, e.g. "Dr.")
	PrGeneration        = PropTag(0x3A05001F) // PtUnicode (PidTagGeneration, e.g. "Jr.")
	PrNickname          = PropTag(0x3A4F001F) // PtUnicode (PidTagNickname)
	PrTitle             = PropTag(0x3A17001F) // PtUnicode (PidTagTitle, job title)
	PrCompanyName       = PropTag(0x3A16001F) // PtUnicode (PidTagCompanyName)
	PrDepartmentName    = PropTag(0x3A18001F) // PtUnicode (PidTagDepartmentName)
	PrOfficeLocation    = PropTag(0x3A19001F) // PtUnicode (PidTagOfficeLocation)
	PrProfession        = PropTag(0x3A46001F) // PtUnicode (PidTagProfession)
	PrBirthday          = PropTag(0x3A420040) // PtSysTime (PidTagBirthday)
	PrBusinessHomePage  = PropTag(0x3A51001F) // PtUnicode (PidTagBusinessHomePage)
	PrPersonalHomePage  = PropTag(0x3A50001F) // PtUnicode (PidTagPersonalHomePage)
	PrInitials          = PropTag(0x3A0A001F) // PtUnicode (PidTagInitials)

	// Postal address (the default mailing address fields).
	PrStreetAddress   = PropTag(0x3A29001F) // PtUnicode (PidTagStreetAddress)
	PrLocality        = PropTag(0x3A27001F) // PtUnicode (PidTagLocality, the city)
	PrStateOrProvince = PropTag(0x3A28001F) // PtUnicode (PidTagStateOrProvince)
	PrPostalCode      = PropTag(0x3A2A001F) // PtUnicode (PidTagPostalCode)
	PrCountry         = PropTag(0x3A26001F) // PtUnicode (PidTagCountry)

	// Telephone numbers.
	PrBusinessTelephoneNumber  = PropTag(0x3A08001F) // PtUnicode (also the office number)
	PrHomeTelephoneNumber      = PropTag(0x3A09001F) // PtUnicode
	PrPrimaryTelephoneNumber   = PropTag(0x3A1A001F) // PtUnicode
	PrBusiness2TelephoneNumber = PropTag(0x3A1B001F) // PtUnicode
	PrMobileTelephoneNumber    = PropTag(0x3A1C001F) // PtUnicode
	PrCarTelephoneNumber       = PropTag(0x3A1E001F) // PtUnicode
	PrOtherTelephoneNumber     = PropTag(0x3A1F001F) // PtUnicode
	PrPagerTelephoneNumber     = PropTag(0x3A21001F) // PtUnicode
	PrBusinessFaxNumber        = PropTag(0x3A24001F) // PtUnicode
	PrHomeFaxNumber            = PropTag(0x3A25001F) // PtUnicode
	PrHome2TelephoneNumber     = PropTag(0x3A2F001F) // PtUnicode
	PrRadioTelephoneNumber     = PropTag(0x3A1D001F) // PtUnicode (PidTagRadioTelephoneNumber)
	PrAssistantTelephoneNumber = PropTag(0x3A2E001F) // PtUnicode (PidTagAssistantTelephoneNumber)
	PrCallbackTelephoneNumber  = PropTag(0x3A02001F) // PtUnicode (PidTagCallbackTelephoneNumber)
	PrCompanyMainPhoneNumber   = PropTag(0x3A57001F) // PtUnicode (PidTagCompanyMainTelephoneNumber)
	PrIsdnNumber               = PropTag(0x3A2D001F) // PtUnicode (PidTagIsdnNumber)
	PrOtherFaxNumber           = PropTag(0x3A23001F) // PtUnicode (PidTagPrimaryFaxNumber)
	PrTelexNumber              = PropTag(0x3A2C001F) // PtUnicode (PidTagTelexNumber)
	PrTtyTddPhoneNumber        = PropTag(0x3A4B001F) // PtUnicode (PidTagTelecommunicationsDeviceForDeafTelephoneNumber)

	// Personal/professional contact details.
	PrAssistant          = PropTag(0x3A30001F) // PtUnicode (PidTagAssistant)
	PrManagerName        = PropTag(0x3A0C001F) // PtUnicode (PidTagManagerName)
	PrSpouseName         = PropTag(0x3A48001F) // PtUnicode (PidTagSpouseName)
	PrWeddingAnniversary = PropTag(0x3A410040) // PtSysTime (PidTagWeddingAnniversary)
	PrChildrensNames     = PropTag(0x3A58101F) // PtMultipleUnicode (PidTagChildrensNames)

	// Home postal address.
	PrHomeAddressStreet          = PropTag(0x3A5D001F) // PtUnicode
	PrHomeAddressCity            = PropTag(0x3A59001F) // PtUnicode
	PrHomeAddressStateOrProvince = PropTag(0x3A5C001F) // PtUnicode
	PrHomeAddressPostalCode      = PropTag(0x3A5B001F) // PtUnicode
	PrHomeAddressCountry         = PropTag(0x3A5A001F) // PtUnicode
	PrHomeAddressPostOfficeBox   = PropTag(0x3A5E001F) // PtUnicode

	// Other postal address.
	PrOtherAddressStreet          = PropTag(0x3A63001F) // PtUnicode
	PrOtherAddressCity            = PropTag(0x3A5F001F) // PtUnicode
	PrOtherAddressStateOrProvince = PropTag(0x3A62001F) // PtUnicode
	PrOtherAddressPostalCode      = PropTag(0x3A61001F) // PtUnicode
	PrOtherAddressCountry         = PropTag(0x3A60001F) // PtUnicode
	PrOtherAddressPostOfficeBox   = PropTag(0x3A64001F) // PtUnicode
)

// Folder-permission row proptags (MS-OXCPERM). One bag per member in the
// permissions table a RopGetPermissionsTable handle enumerates; PrEntryID (above)
// carries the member's address-book EntryID. PrMemberName has an ANSI sibling for
// down-conversion to a client code page.
const (
	PrMemberID     = PropTag(0x66710014) // PtI8 (PidTagMemberId; 0/-1 = default/anonymous)
	PrMemberName   = PropTag(0x6672001F) // PtUnicode (PidTagMemberName)
	PrMemberNameA  = PropTag(0x6672001E) // PtString8 (PidTagMemberName, ANSI)
	PrMemberRights = PropTag(0x66730003) // PtLong (PidTagMemberRights)
)

// Rule row proptags (MS-OXORULE §2.2.1 / §2.2.4). One bag per rule in the table a
// RopGetRulesTable handle enumerates, and the columns a RopModifyRules RuleData row
// carries. PrRuleId (PtI8) keys a MODIFY/REMOVE; PrRuleCondition (PtRestriction) and
// PrRuleActions (PtActions) self-describe via their proptag type. Provider/Name have
// ANSI siblings for down-conversion to a client code page.
const (
	PrRuleID           = PropTag(0x66740014) // PtI8 (PidTagRuleId)
	PrRuleSequence     = PropTag(0x66760003) // PtLong (PidTagRuleSequence)
	PrRuleState        = PropTag(0x66770003) // PtLong (PidTagRuleState)
	PrRuleUserFlags    = PropTag(0x66780003) // PtLong (PidTagRuleUserFlags)
	PrRuleCondition    = PropTag(0x667900FD) // PtRestriction (PidTagRuleCondition)
	PrRuleActions      = PropTag(0x668000FE) // PtActions (PidTagRuleActions)
	PrRuleProvider     = PropTag(0x6681001F) // PtUnicode (PidTagRuleProvider)
	PrRuleProviderA    = PropTag(0x6681001E) // PtString8 (PidTagRuleProvider, ANSI)
	PrRuleName         = PropTag(0x6682001F) // PtUnicode (PidTagRuleName)
	PrRuleNameA        = PropTag(0x6682001E) // PtString8 (PidTagRuleName, ANSI)
	PrRuleLevel        = PropTag(0x66830003) // PtLong (PidTagRuleLevel)
	PrRuleProviderData = PropTag(0x66840102) // PtBinary (PidTagRuleProviderData)
)

// Messaging Records Management (MRM) and Online Archive property tags
// ([MS-OXPROPS], [MS-OXCMSG] §2.2.1.48-§2.2.1.58).
const (
	PrArchiveTag        = PropTag(0x30180102) // PtBinary (PidTagArchiveTag, 16-byte GUID)
	PrPolicyTag         = PropTag(0x30190102) // PtBinary (PidTagPolicyTag, 16-byte GUID)
	PrRetentionPeriod   = PropTag(0x301A0003) // PtLong (PidTagRetentionPeriod, days; 0 = never expire)
	PrStartDateEtc      = PropTag(0x301B0102) // PtBinary (PidTagStartDateEtc, 12 bytes: [4B period][8B FILETIME])
	PrRetentionDate     = PropTag(0x301C0040) // PtSysTime (PidTagRetentionDate)
	PrRetentionFlags    = PropTag(0x301D0003) // PtLong (PidTagRetentionFlags)
	PrArchivePeriod     = PropTag(0x301E0003) // PtLong (PidTagArchivePeriod, days; 0 = never archive)
	PrArchiveDate       = PropTag(0x301F0040) // PtSysTime (PidTagArchiveDate)
	PrIpmArchiveEntryID = PropTag(0x35FF0102) // PtBinary (PidTagIpmArchiveEntryId)
)

// Bitmask flags for PidTagRetentionFlags ([MS-OXCMSG] §2.2.1.54).
const (
	RetentionFlagExplicitTag        int32 = 0x0001
	RetentionFlagUserOverride       int32 = 0x0002
	RetentionFlagAutoTag            int32 = 0x0004
	RetentionFlagPersonalTag        int32 = 0x0008
	RetentionFlagExplicitArchiveTag int32 = 0x0010
	RetentionFlagKeepInPlace        int32 = 0x0020
	RetentionFlagSystemData         int32 = 0x0040
	RetentionFlagNeedsRescan        int32 = 0x0080
	RetentionFlagPendingRescan      int32 = 0x0100
)
