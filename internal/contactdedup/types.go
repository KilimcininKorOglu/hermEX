// Package contactdedup scans, merges, undoes, and enriches mailbox contacts
// across CardDAV, EAS, MAPI/ROP, EWS, JMAP, and Webmail stores.
package contactdedup

// Match reason constants emitted on duplicate clusters.
const (
	ReasonExactEmail      = "exact_email"
	ReasonPlusAliasEmail  = "canonical_email"
	ReasonVCardUID        = "vcard_uid"
	ReasonExactPhone      = "exact_phone"
	ReasonNormalizedPhone = "normalized_phone"
	ReasonSimilarName     = "similar_name"
)

// ContactFolder describes one scannable user contact folder.
type ContactFolder struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	IsDefault bool   `json:"is_default"`
}

// ContactView is the normalized API representation of one IPM.Contact record.
type ContactView struct {
	ID           int64             `json:"id"`
	FolderID     int64             `json:"folder_id"`
	FolderName   string            `json:"folder_name"`
	ChangeNumber uint64            `json:"change_number"`
	Name         string            `json:"name"`
	Prefix       string            `json:"prefix,omitempty"`
	FirstName    string            `json:"first_name,omitempty"`
	MiddleName   string            `json:"middle_name,omitempty"`
	LastName     string            `json:"last_name,omitempty"`
	Suffix       string            `json:"suffix,omitempty"`
	Nickname     string            `json:"nickname,omitempty"`
	FileAs       string            `json:"file_as,omitempty"`
	Email        string            `json:"email,omitempty"`
	Email2       string            `json:"email2,omitempty"`
	Email3       string            `json:"email3,omitempty"`
	Phone        string            `json:"phone,omitempty"`
	MobilePhone  string            `json:"mobile_phone,omitempty"`
	HomePhone    string            `json:"home_phone,omitempty"`
	OtherPhone   string            `json:"other_phone,omitempty"`
	BusinessFax  string            `json:"business_fax,omitempty"`
	Company      string            `json:"company,omitempty"`
	Department   string            `json:"department,omitempty"`
	JobTitle     string            `json:"job_title,omitempty"`
	Profession   string            `json:"profession,omitempty"`
	Office       string            `json:"office,omitempty"`
	Manager      string            `json:"manager,omitempty"`
	Assistant    string            `json:"assistant,omitempty"`
	Spouse       string            `json:"spouse,omitempty"`
	WebPage      string            `json:"web_page,omitempty"`
	Birthday     string            `json:"birthday,omitempty"`
	Anniversary  string            `json:"anniversary,omitempty"`
	IMAddress    string            `json:"im_address,omitempty"`
	Billing      string            `json:"billing,omitempty"`
	Notes        string            `json:"notes,omitempty"`
	HomeStreet   string            `json:"home_street,omitempty"`
	HomeCity     string            `json:"home_city,omitempty"`
	HomeState    string            `json:"home_state,omitempty"`
	HomePostal   string            `json:"home_postal,omitempty"`
	HomeCountry  string            `json:"home_country,omitempty"`
	WorkStreet   string            `json:"work_street,omitempty"`
	WorkCity     string            `json:"work_city,omitempty"`
	WorkState    string            `json:"work_state,omitempty"`
	WorkPostal   string            `json:"work_postal,omitempty"`
	WorkCountry  string            `json:"work_country,omitempty"`
	OtherStreet  string            `json:"other_street,omitempty"`
	OtherCity    string            `json:"other_city,omitempty"`
	OtherState   string            `json:"other_state,omitempty"`
	OtherPostal  string            `json:"other_postal,omitempty"`
	OtherCountry string            `json:"other_country,omitempty"`
	Categories   []string          `json:"categories,omitempty"`
	HasPhoto     bool              `json:"has_photo,omitempty"`
	VCardUID     string            `json:"vcard_uid,omitempty"`
	Score        int               `json:"score"`
	ExtraPhones  map[string]string `json:"extra_phones,omitempty"`
	ExtraEmails  []string          `json:"extra_emails,omitempty"`
}

// MatchEvidence records why two contacts in a cluster were paired.
type MatchEvidence struct {
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	Value      string  `json:"value,omitempty"`
}

// FieldConflict lists the distinct non-empty values for one field across a cluster.
type FieldConflict struct {
	Field   string   `json:"field"`
	Values  []string `json:"values"`
	Default string   `json:"default"`
}

// DuplicateCluster groups two or more potentially duplicate contacts.
type DuplicateCluster struct {
	ClusterID          string          `json:"cluster_id"`
	Confidence         float64         `json:"confidence"`
	Reasons            []MatchEvidence `json:"reasons"`
	SuggestedPrimaryID int64           `json:"suggested_primary_id"`
	Contacts           []ContactView   `json:"contacts"`
	Conflicts          []FieldConflict `json:"conflicts,omitempty"`
	MergedPreview      ContactView     `json:"merged_preview"`
}

// ScanOptions configures duplicate detection.
type ScanOptions struct {
	CrossFolder bool    `json:"cross_folder"`
	Threshold   float64 `json:"threshold"`
}

// ScanResult reports all duplicate clusters found in a mailbox.
type ScanResult struct {
	TotalContacts int                `json:"total_contacts"`
	Folders       []ContactFolder    `json:"folders"`
	CrossFolder   bool               `json:"cross_folder"`
	Threshold     float64            `json:"threshold"`
	Clusters      []DuplicateCluster `json:"clusters"`
}

// MergeRequest merges one primary contact with one or more secondary contacts.
type MergeRequest struct {
	PrimaryID    int64             `json:"primary_id"`
	SecondaryIDs []int64           `json:"secondary_ids"`
	Overrides    map[string]string `json:"overrides,omitempty"`
	DryRun       bool              `json:"dry_run,omitempty"`
}

// MergeResult summarizes one completed or simulated merge.
type MergeResult struct {
	HistoryID    int64       `json:"history_id,omitempty"`
	PrimaryID    int64       `json:"primary_id"`
	SecondaryIDs []int64     `json:"secondary_ids"`
	DryRun       bool        `json:"dry_run"`
	Merged       ContactView `json:"merged"`
	PreservedLog []string    `json:"preserved_log,omitempty"`
}

// BatchMergeRequest merges matching duplicate clusters in one call.
type BatchMergeRequest struct {
	CrossFolder   bool     `json:"cross_folder"`
	Threshold     float64  `json:"threshold"`
	MinConfidence float64  `json:"min_confidence"`
	ClusterIDs    []string `json:"cluster_ids,omitempty"`
	DryRun        bool     `json:"dry_run,omitempty"`
}

// BatchMergeResult reports batch merge counts and created history ids.
type BatchMergeResult struct {
	DryRun       bool          `json:"dry_run"`
	ClusterCount int           `json:"cluster_count"`
	MergedCount  int           `json:"merged_count"`
	Results      []MergeResult `json:"results"`
}

// SnapshotProp captures one typed MAPI property for lossless undo.
type SnapshotProp struct {
	Tag    uint32   `json:"tag"`
	Type   string   `json:"type"`
	Str    string   `json:"str,omitempty"`
	Int32  int32    `json:"int32,omitempty"`
	Int64  int64    `json:"int64,omitempty"`
	Uint64 uint64   `json:"uint64,omitempty"`
	Bool   bool     `json:"bool,omitempty"`
	Strs   []string `json:"strs,omitempty"`
	BinB64 string   `json:"bin_b64,omitempty"`
}

// UndoSnapshot stores everything needed to reverse one merge operation.
type UndoSnapshot struct {
	PrimaryID          int64          `json:"primary_id"`
	PrimaryFolderID    int64          `json:"primary_folder_id"`
	PrimaryName        string         `json:"primary_name"`
	PrimaryProps       []SnapshotProp `json:"primary_props"`
	PrimaryHasPhoto    bool           `json:"primary_has_photo"`
	PrimaryPhotoB64    string         `json:"primary_photo_b64,omitempty"`
	SecondaryIDs       []int64        `json:"secondary_ids"`
	SecondaryFolderIDs []int64        `json:"secondary_folder_ids"`
}

// GALProfile carries org-scoped directory metadata for local enrichment.
type GALProfile struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name,omitempty"`
	Company     string `json:"company,omitempty"`
	Department  string `json:"department,omitempty"`
	JobTitle    string `json:"job_title,omitempty"`
	Office      string `json:"office,omitempty"`
	Phone       string `json:"phone,omitempty"`
	MobilePhone string `json:"mobile_phone,omitempty"`
	HomePhone   string `json:"home_phone,omitempty"`
	WebPage     string `json:"web_page,omitempty"`
	PhotoB64    string `json:"photo_b64,omitempty"`
}

// GALResolver looks up visible GAL profiles for a list of email addresses.
type GALResolver interface {
	LookupByEmails(caller string, emails []string) (map[string]GALProfile, error)
}

// EnrichFieldChange describes one proposed missing field fill.
type EnrichFieldChange struct {
	Field    string `json:"field"`
	Value    string `json:"value"`
	Source   string `json:"source"`
	PhotoB64 string `json:"photo_b64,omitempty"`
}

// EnrichSuggestion groups proposed missing field fills for one contact.
type EnrichSuggestion struct {
	ContactID int64               `json:"contact_id"`
	FolderID  int64               `json:"folder_id"`
	Name      string              `json:"name"`
	Email     string              `json:"email"`
	Changes   []EnrichFieldChange `json:"changes"`
}

// EnrichScanOptions configures local contact enrichment scanning.
type EnrichScanOptions struct {
	AllowGAL    bool                  `json:"allow_gal"`
	AllowMail   bool                  `json:"allow_mail"`
	MaxMessages int                   `json:"max_messages"`
	GALProfiles map[string]GALProfile `json:"gal_profiles,omitempty"`
}

// EnrichScanResult reports discovered enrichment proposals.
type EnrichScanResult struct {
	TotalContacts int                `json:"total_contacts"`
	ScannedMail   int                `json:"scanned_mail"`
	Suggestions   []EnrichSuggestion `json:"suggestions"`
}

// EnrichApplyItem specifies approved field updates for one contact.
type EnrichApplyItem struct {
	ContactID int64               `json:"contact_id"`
	Changes   []EnrichFieldChange `json:"changes"`
}

// EnrichApplyResult reports how many contacts and fields were updated.
type EnrichApplyResult struct {
	UpdatedContacts int     `json:"updated_contacts"`
	UpdatedFields   int     `json:"updated_fields"`
	Skipped         int     `json:"skipped"`
	UpdatedIDs      []int64 `json:"updated_ids,omitempty"`
}
