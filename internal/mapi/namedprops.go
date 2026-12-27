package mapi

// Well-known named-property namespaces (MS-OXPROPS §1.3.2) and the named
// properties the mail features resolve through them. A named property is
// identified by its GUID namespace plus either a long id (MnidID) or a name
// string (MnidString); the store's allocator maps each to a stable property id.

var (
	// PsetidCommon {00062008-0000-0000-C000-000000000046} holds the common
	// follow-up and reminder named properties.
	PsetidCommon = GUID{Data1: 0x00062008, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsPublicStrings {00020329-0000-0000-C000-000000000046} is the public string
	// namespace; the "Keywords" name under it holds a message's categories.
	PsPublicStrings = GUID{Data1: 0x00020329, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsInternetHeaders {00020386-0000-0000-C000-000000000046} holds internet
	// header fields a client stores by name. Outlook keeps an opaque S/MIME
	// message's Content-Type there, parameters and all ([MS-OXOSMIME] 3.1.4.3).
	PsInternetHeaders = GUID{Data1: 0x00020386, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// NameInternetContentType is the "Content-Type" header field under
	// PsInternetHeaders.
	NameInternetContentType = PropertyName{Kind: MnidString, GUID: PsInternetHeaders, Name: "Content-Type"}
	// PsGpgOL {31805AB8-3E92-11DC-879C-00061B031004} is the namespace the GpgOL
	// Outlook add-in keeps its OpenPGP properties in.
	PsGpgOL = GUID{Data1: 0x31805AB8, Data2: 0x3E92, Data3: 0x11DC, Data4: [8]byte{0x87, 0x9C, 0x00, 0x06, 0x1B, 0x03, 0x10, 0x04}}
	// NameGpgOLMsgClass is GpgOL's message class override, which names an OpenPGP
	// message in a contents table without reading its MIME body.
	NameGpgOLMsgClass = PropertyName{Kind: MnidString, GUID: PsGpgOL, Name: "GpgOL Msg Class"}
	// PsetidAddress {00062004-0000-0000-C000-000000000046} holds the contact
	// (person) named properties: the three email slots, the work address,
	// file-as, instant-messaging address, and the has-picture flag.
	PsetidAddress = GUID{Data1: 0x00062004, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsetidAppointment {00062002-0000-0000-C000-000000000046} holds the calendar
	// (appointment) named properties: start/end, location, busy status, subtype,
	// and sequence.
	PsetidAppointment = GUID{Data1: 0x00062002, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsetidTask {00062003-0000-0000-C000-000000000046} holds the task named
	// properties: status, percent complete, and the start/due/completed dates. One
	// canonical model so a task is identical across webmail, ActiveSync, and a MAPI
	// client (Outlook).
	PsetidTask = GUID{Data1: 0x00062003, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsetidNote {0006200E-0000-0000-C000-000000000046} holds the sticky-note
	// named properties, notably PidLidNoteColor (the note's background color).
	PsetidNote = GUID{Data1: 0x0006200E, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// PsetidMeeting {6ED8DA90-450B-101B-98DA-00AA003F1305} holds meeting-object
	// named properties such as the global object id (UID). Unlike the other
	// namespaces it is NOT a member of the {...-C000-...-46} family, it is a
	// distinct literal GUID, so its Data2/Data3/Data4 differ.
	PsetidMeeting = GUID{Data1: 0x6ED8DA90, Data2: 0x450B, Data3: 0x101B, Data4: [8]byte{0x98, 0xDA, 0x00, 0xAA, 0x00, 0x3F, 0x13, 0x05}}
	// PsetidProvider {1DE937E2-85C6-40A1-BD9D-A6E2B7B787B1} is the provider's
	// private namespace for store-level extension properties. The "photo" name
	// under it holds the mailbox owner's portrait as raw image bytes, the single
	// source the GAL (NSPI), EWS, and webmail all read, so the picture is
	// consistent across every protocol and is what Outlook shows as
	// PR_EMS_AB_THUMBNAIL_PHOTO.
	PsetidProvider = GUID{Data1: 0x1DE937E2, Data2: 0x85C6, Data3: 0x40A1, Data4: [8]byte{0xBD, 0x9D, 0xA6, 0xE2, 0xB7, 0xB7, 0x87, 0xB1}}
)

var (
	// NameFlagRequest (PidLidFlagRequest, PSETID_Common/0x8530, PtUnicode) is the
	// flag's follow-up text, e.g. "Follow up".
	NameFlagRequest = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8530}
	// NameReminderSignalTime (PidLidReminderSignalTime, PSETID_Common/0x8560,
	// PtSysTime) carries a flag's due / reminder time.
	NameReminderSignalTime = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8560}
	// NameBilling (PidLidBilling, PSETID_Common/0x8535, PtUnicode) carries the
	// billing information associated with an item, a free-form Outlook field.
	NameBilling = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8535}
	// NameMileage (PidLidMileage, PSETID_Common/0x8534, PtUnicode) carries
	// mileage information for an item or contact.
	NameMileage = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8534}
	// NameKeywords (PidNameKeywords, PS_PUBLIC_STRINGS/"Keywords", PtMvUnicode) is
	// a message's category list.
	NameKeywords = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "Keywords"}
	// NameNoteColor (PidLidNoteColor, PSETID_Note/0x8B00, PtLong) is a sticky
	// note's background color: 0 blue, 1 green, 2 pink, 3 yellow (default),
	// 4 white.
	NameNoteColor = PropertyName{Kind: MnidID, GUID: PsetidNote, LID: 0x8B00}
	// NameTaskRecurrenceRule holds a task's recurrence as an RRULE string
	// (FREQ=DAILY/WEEKLY/MONTHLY/YEARLY;INTERVAL=N;COUNT=K or UNTIL=date), the
	// model-layer shape oxtask and the EAS/webmail paths consume. The wire blob a
	// MAPI client (Outlook) reads is NameTaskRecurrence (0x8416), rendered from this
	// RRULE by internal/recurrence (contract-map/35).
	NameTaskRecurrenceRule = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskRecurrenceRule"}

	// Contact email slots (PidLidEmail{1,2,3}*, PSETID_Address, PtUnicode). Each
	// slot carries an SMTP address, a display name, and an address type.
	NameEmail1Address     = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8083}
	NameEmail1DisplayName = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8080}
	NameEmail1AddressType = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8082}
	NameEmail2Address     = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8093}
	NameEmail2DisplayName = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8090}
	NameEmail2AddressType = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8092}
	NameEmail3Address     = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x80A3}
	NameEmail3DisplayName = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x80A0}
	NameEmail3AddressType = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x80A2}

	// Contact work (business) postal address (PidLidWorkAddress*, PSETID_Address,
	// PtUnicode). The home and other addresses are static PidTag properties.
	NameWorkAddressStreet        = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8045}
	NameWorkAddressCity          = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8046}
	NameWorkAddressState         = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8047}
	NameWorkAddressPostalCode    = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8048}
	NameWorkAddressCountry       = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8049}
	NameWorkAddressPostOfficeBox = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x804A}

	// Other contact named properties (PSETID_Address and PS_PUBLIC_STRINGS).
	NameFileAs                   = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8005} // PtUnicode, file-as / sort name
	NameFileAsID                 = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8006} // PtLong, PidLidFileUnderId
	NamePostalAddressID          = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8022} // PtLong, PidLidPostalAddressId
	NameYomiFirstName            = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x802C} // PtUnicode, PidLidYomiFirstName
	NameYomiLastName             = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x802D} // PtUnicode, PidLidYomiLastName
	NameYomiCompanyName          = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x802E} // PtUnicode, PidLidYomiCompanyName
	NameInstantMessagingAddress  = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8062} // PtUnicode
	NameInstantMessagingAddress2 = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "ImAddress2"}
	NameInstantMessagingAddress3 = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "ImAddress3"}
	NameHasPicture               = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8015} // PtBoolean, contact photo present

	// Personal distribution list named properties (PSETID_Address, [MS-OXOCNTC] 2.2.2).
	NameDistListChecksum      = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x804C} // PtLong, IEEE CRC-32 seed 0
	NameDistListName          = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8053} // PtUnicode
	NameDistListOneOffMembers = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8054} // PtMvBinary
	NameDistListMembers       = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8055} // PtMvBinary
	NameDistListStream        = PropertyName{Kind: MnidID, GUID: PsetidAddress, LID: 0x8064} // PtBinary

	// Calendar (appointment) named properties (PSETID_Appointment). DTSTART/DTEND
	// map to the "whole" start/end as a UTC PtSysTime; the time zone is carried
	// separately (deferred). NameAppointmentSubType true marks an all-day event.
	NameAppointmentSequence   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8201} // PtLong
	NameBusyStatus            = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8205} // PtLong (free/tentative/busy/oof)
	NameAppointmentLocation   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8208} // PtUnicode
	NameAppointmentStartWhole = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x820D} // PtSysTime, UTC
	NameAppointmentEndWhole   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x820E} // PtSysTime, UTC
	NameAppointmentSubType    = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8215} // PtBoolean, all-day
	NameRecurring             = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8223} // PtBoolean, recurring series master
	// NameAppointmentRecur (PidLidAppointmentRecur, PSETID_Appointment/0x8216, PtBinary)
	// carries the MS-OXOCAL AppointmentRecurrencePattern blob Outlook reads for a
	// recurring calendar series (contract-map/35). The RRULE text in NameIcalUID's
	// companion PrIcalOriginal is the model-layer shape; this is the wire blob.
	NameAppointmentRecur = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8216}

	// Appointment time zone (PSETID_Appointment, MS-OXOCAL 2.2.1.39-2.2.1.43). The
	// TimeZoneStruct is the legacy TZREG of a recurring series; the three
	// definitions are TZDEFINITION blobs, the Recur one for a series and the two
	// Display ones for the start and end a client shows.
	NameTimeZoneStruct                     = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8233} // PtBinary
	NameTimeZoneDescription                = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8234} // PtUnicode
	NameAppointmentTimeZoneDefStartDisplay = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x825E} // PtBinary
	NameAppointmentTimeZoneDefEndDisplay   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x825F} // PtBinary
	NameAppointmentTimeZoneDefRecur        = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8260} // PtBinary

	// Meeting-workflow named properties (PSETID_Appointment). An attendee's
	// response to a meeting request stamps these on both the request and the
	// resulting calendar item.
	NameAppointmentStateFlags = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8217} // PtLong, asfMeeting|asfReceived|asfCanceled
	NameResponseStatus        = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8218} // PtLong, respTentative/Accepted/Declined
	NameAppointmentReplyTime  = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8220} // PtSysTime, when the attendee responded
	NameFInvited              = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8229} // PtBoolean, a meeting request was sent; never reset once true

	// Counter proposal (PSETID_Appointment, MS-OXOCAL 2.2.4.7, 2.2.7.3, 2.2.7.4): a
	// meeting response proposing a new time, and the UTC span it proposes.
	NameAppointmentCounterProposal    = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8257} // PtBoolean
	NameAppointmentProposedStartWhole = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8250} // PtSysTime
	NameAppointmentProposedEndWhole   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8251} // PtSysTime
	NameAppointmentProposedDuration   = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8256} // PtLong, minutes (MS-OXOCAL 2.2.7.5)
	// NameAppointmentProposalNumber (PidLidAppointmentProposalNumber, MS-OXOCAL
	// 2.2.4.6) counts the attendees whose counter proposals the organizer has not
	// answered yet.
	NameAppointmentProposalNumber = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8259} // PtLong

	// Reminder named properties (PSETID_Common), VALARM maps here.
	NameReminderDelta = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8501} // PtLong, minutes before start
	NameReminderSet   = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8503} // PtBoolean
	NameReminderTime  = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8502} // PtSysTime, when the reminder fires

	// Common start/end (PSETID_Common), a task's UTC start and due instants map
	// here alongside the task-specific start/due, so a MAPI client and ActiveSync
	// read the same times.
	NameCommonStart = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8516} // PtSysTime
	NameCommonEnd   = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8517} // PtSysTime

	// Voting and transport named properties (PSETID_Common, [MS-OXOMSG] 2.2.1.66,
	// 2.2.1.73, 2.2.1.74, and 2.2.1.75).
	NameAutoProcessState = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x851A} // PtLong
	NameVerbStream       = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8520} // PtBinary
	NameVerbResponse     = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8524} // PtUnicode
	NameUseTnef          = PropertyName{Kind: MnidID, GUID: PsetidCommon, LID: 0x8582} // PtBoolean

	// Task named properties (PSETID_Task, MS-OXOTASK). The status/percent and the
	// start/due/completed dates that make a task first-class to every protocol.
	NameTaskStatus        = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8101} // PtLong (0 not started .. 2 complete)
	NamePercentComplete   = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8102} // PtDouble (0.0 .. 1.0)
	NameTaskStartDate     = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8104} // PtSysTime
	NameTaskDueDate       = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8105} // PtSysTime
	NameTaskDateCompleted = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x810F} // PtSysTime
	NameTaskComplete      = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x811C} // PtBoolean

	// Task-assignment named properties (PSETID_Task, MS-OXOTASK). The owner is the
	// current keeper of the task; the assigner/assigners track who handed it off;
	// the acceptance state records whether the assignee took it (contract-map/34).
	NameTaskOwner           = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x811F} // PtUnicode
	NameTaskAssigner        = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8121} // PtUnicode
	NameTaskAssigners       = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8120} // PtBinary (stack of prior assigners)
	NameTaskAcceptanceState = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x812A} // PtLong (0 not assigned/1 unknown/2 accepted/3 rejected)
	NameTaskHistory         = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x811A} // PtLong (last change type)
	NameTaskLastUpdate      = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8115} // PtSysTime
	NameTaskFCreator        = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8116} // PtBoolean
	NameTaskDeadOccurrence  = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8109} // PtBoolean (PidLidTaskDeadOccurrence)
	NameTaskFRecurring      = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8126} // PtBoolean (PidLidTaskFRecurring)
	// NameTaskRecurrence (PidLidTaskRecurrence, PSETID_Task/0x8416, PtBinary) carries
	// the MS-OXOCAL RecurrencePattern blob Outlook reads for a recurring task. The
	// RRULE string the store also holds (NameTaskRecurrenceRule) is the model-layer
	// shape; this is the wire blob for a MAPI client.
	NameTaskRecurrence = PropertyName{Kind: MnidID, GUID: PsetidTask, LID: 0x8416}

	// Extended ActiveSync task recurrence metadata ([MS-ASTASK] 2.2.2.4, 2.2.2.11,
	// 2.2.2.13, 2.2.2.16, 2.2.2.29, 2.2.2.33), stored under PS_PUBLIC_STRINGS so
	// fields that have no standalone RRULE token survive round-trips intact.
	NameTaskRecurStart     = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskRecurStart"}     // PtSysTime
	NameTaskRegenerate     = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskRegenerate"}     // PtBoolean
	NameTaskCalendarType   = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskCalendarType"}   // PtLong
	NameTaskIsLeapMonth    = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskIsLeapMonth"}    // PtBoolean
	NameTaskFirstDayOfWeek = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskFirstDayOfWeek"} // PtLong
	NameTaskOrdinalDate    = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskOrdinalDate"}    // PtSysTime
	NameTaskSubOrdinalDate = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "TaskSubOrdinalDate"} // PtUnicode

	// Meeting named properties (PSETID_Meeting). The global object id is the
	// identity a MAPI client (Outlook) gives a meeting and the iCalendar UID export
	// derives from it ([MS-OXCICAL] UID); the stores this server writes keep the UID
	// as a string property instead (NameICalUID). Bytes 16 to 19 name the instance
	// date of a message about one occurrence.
	NameGlobalObjectId = PropertyName{Kind: MnidID, GUID: PsetidMeeting, LID: 0x0003} // PtBinary
	// NameExceptionReplaceTime (PidLidExceptionReplaceTime, PSETID_Appointment/0x8228)
	// is the UTC original start of the occurrence an exception replaces, the value an
	// iCalendar RECURRENCE-ID carries.
	NameExceptionReplaceTime = PropertyName{Kind: MnidID, GUID: PsetidAppointment, LID: 0x8228} // PtSysTime
	// NameMeetingType (PidLidMeetingType, MS-OXOCAL 2.2.6.5) says what a meeting
	// message is to its meeting; mtgOutOfDate marks one a newer message superseded.
	NameMeetingType = PropertyName{Kind: MnidID, GUID: PsetidMeeting, LID: 0x0026} // PtLong
	// NameOwnerCriticalChange (PidLidOwnerCriticalChange) is when the organizer sent
	// a meeting request, and NameAttendeeCriticalChange (PidLidAttendeeCriticalChange)
	// when a meeting-related object was sent: the DTSTAMP of a request and of a
	// response respectively ([MS-OXCICAL] DTSTAMP).
	NameOwnerCriticalChange    = PropertyName{Kind: MnidID, GUID: PsetidMeeting, LID: 0x001A} // PtSysTime
	NameAttendeeCriticalChange = PropertyName{Kind: MnidID, GUID: PsetidMeeting, LID: 0x0001} // PtSysTime

	// NameICalUID preserves the iCalendar UID as a named string (PS_PUBLIC_STRINGS),
	// the v1 stand-in for the binary global object id, the stable identity that
	// matches a meeting response back to its appointment.
	NameICalUID = PropertyName{Kind: MnidString, GUID: PsPublicStrings, Name: "ICalUID"} // PtUnicode

	// NameUserPhoto (PsetidProvider/"photo", PtBinary) holds the mailbox owner's
	// portrait as raw image bytes, the cross-protocol source the GAL/NSPI, EWS,
	// and webmail all read, served to Outlook as PR_EMS_AB_THUMBNAIL_PHOTO.
	NameUserPhoto = PropertyName{Kind: MnidString, GUID: PsetidProvider, Name: "photo"}
)
