// Package jmap implements RFC 8620 (JMAP Core), RFC 8621 (JMAP Mail),
// RFC 9661 (JMAP Sieve Scripts), and RFC 9219 (JMAP Quotas) backed directly by
// the hermEX directory and objectstore.
package jmap

import "encoding/json"

const (
	CapCore             = "urn:ietf:params:jmap:core"
	CapMail             = "urn:ietf:params:jmap:mail"
	CapSubmission       = "urn:ietf:params:jmap:submission"
	CapVacationResponse = "urn:ietf:params:jmap:vacationresponse"
	CapSieve            = "urn:ietf:params:jmap:sieve"
	CapQuota            = "urn:ietf:params:jmap:quota"
	// #nosec G101 -- RFC 8887 JMAP WebSocket capability URN, not a secret
	CapWebSocket       = "urn:ietf:params:jmap:websocket"
	CapMDN             = "urn:ietf:params:jmap:mdn"
	CapBlob            = "urn:ietf:params:jmap:blob"
	CapContacts        = "urn:ietf:params:jmap:contacts"
	CapCalendars       = "urn:ietf:params:jmap:calendars"
	CapPrincipals      = "urn:ietf:params:jmap:principals"
	CapPrincipalsOwner = "urn:ietf:params:jmap:principals:owner"
	CapTasks           = "urn:ietf:params:jmap:tasks"
	CapTasksParse      = "urn:ietf:params:jmap:tasks:parse"
	CapMaskedEmail     = "https://www.fastmail.com/dev/maskedemail"
)

// Request represents an RFC 8620 §3.3 JMAP method request envelope.
type Request struct {
	Using       []string          `json:"using"`
	MethodCalls []json.RawMessage `json:"methodCalls"`
	CreatedIDs  map[string]string `json:"createdIds,omitempty"`
}

// Response represents an RFC 8620 §3.4 JMAP method response envelope.
type Response struct {
	MethodResponses [][]any           `json:"methodResponses"`
	CreatedIDs      map[string]string `json:"createdIds,omitempty"`
	SessionState    string            `json:"sessionState"`
}

// Session represents an RFC 8620 §2 JMAP Session resource.
type Session struct {
	Capabilities    map[string]any     `json:"capabilities"`
	Accounts        map[string]Account `json:"accounts"`
	PrimaryAccounts map[string]string  `json:"primaryAccounts"`
	Username        string             `json:"username"`
	APIURL          string             `json:"apiUrl"`
	DownloadURL     string             `json:"downloadUrl"`
	UploadURL       string             `json:"uploadUrl"`
	EventSourceURL  string             `json:"eventSourceUrl"`
	State           string             `json:"state"`
}

// Account describes one JMAP account in the Session object.
type Account struct {
	Name                string         `json:"name"`
	IsPersonal          bool           `json:"isPersonal"`
	IsReadOnly          bool           `json:"isReadOnly"`
	AccountCapabilities map[string]any `json:"accountCapabilities"`
}

// Invocation holds one parsed 3-tuple [methodName, args, callId].
type Invocation struct {
	Name   string
	Args   map[string]any
	CallID string
}

// SetError encodes one RFC 8620 §5.3 SetError object.
type SetError struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

// ResultReference holds one RFC 8620 §3.7 back-reference descriptor.
type ResultReference struct {
	ResultOf string `json:"resultOf"`
	Name     string `json:"name"`
	Path     string `json:"path"`
}
