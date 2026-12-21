package federation

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/ssrfguard"
)

const maxFedResponseBytes = 1 << 20

type ewsAvailabilityReply struct {
	Body struct {
		Resp struct {
			Items []struct {
				Msg struct {
					Class string `xml:"ResponseClass,attr"`
					Code  string `xml:"ResponseCode"`
				} `xml:"ResponseMessage"`
				View *struct {
					Events []struct {
						StartTime string `xml:"StartTime"`
						EndTime   string `xml:"EndTime"`
						BusyType  string `xml:"BusyType"`
						Details   *struct {
							Subject   string `xml:"Subject"`
							Location  string `xml:"Location"`
							IsPrivate bool   `xml:"IsPrivate"`
						} `xml:"CalendarEventDetails"`
					} `xml:"CalendarEventArray>CalendarEvent"`
				} `xml:"FreeBusyView"`
			} `xml:"FreeBusyResponseArray>FreeBusyResponse"`
		} `xml:"GetUserAvailabilityResponse"`
	} `xml:"Body"`
}

// QueryExchangeEWS calls a partner Exchange server's [MS-OXWAVLS]
// GetUserAvailability SOAP endpoint through ssrfguard.
func QueryExchangeEWS(ctx context.Context, client *http.Client, allowInternal bool, rel directory.FederationRelationship, req QueryRequest) QueryResult {
	if err := ssrfguard.ValidateURL(rel.TargetEndpoint, allowInternal); err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	soapBody := buildEWSRequestXML(req.Target, req.Start, req.End, rel.OutboundDetail)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rel.TargetEndpoint, bytes.NewBufferString(soapBody))
	if err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	httpReq.Header.Set("Content-Type", "text/xml; charset=utf-8")
	if err := applyEWSAuth(httpReq, rel); err != nil {
		return QueryResult{Status: "error", Reason: err.Error()}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return QueryResult{Status: "error", Reason: "exchange ews unreachable"}
	}
	raw, readErr := readLimitedBody(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil && readErr == nil {
		readErr = closeErr
	}
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return QueryResult{Status: "denied", Reason: fmt.Sprintf("exchange ews status %d", resp.StatusCode)}
	}
	return parseEWSResponseXML(raw, rel.OutboundDetail)
}

func applyEWSAuth(req *http.Request, rel directory.FederationRelationship) error {
	switch rel.AuthMode {
	case directory.FederationAuthEWSBearer:
		if rel.EWSCredential == "" {
			return errors.New("ews bearer token is not configured")
		}
		req.Header.Set("Authorization", "Bearer "+rel.EWSCredential)
		return nil
	case directory.FederationAuthEWSBasic:
		if rel.EWSAuthUser == "" || rel.EWSCredential == "" {
			return errors.New("ews basic credentials are not configured")
		}
		req.SetBasicAuth(rel.EWSAuthUser, rel.EWSCredential)
		return nil
	default:
		return errors.New("unsupported ews auth_mode")
	}
}

func buildEWSRequestXML(target string, start, end time.Time, detail string) string {
	view := "FreeBusy"
	if detail == DetailLimitedDetails {
		view = "Detailed"
	}
	return xml.Header +
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" ` +
		`xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages">` +
		`<soap:Body><m:GetUserAvailabilityRequest>` +
		`<t:TimeZone><t:Bias>0</t:Bias>` +
		`<t:StandardTime><t:Bias>0</t:Bias><t:Time>00:00:00</t:Time><t:DayOrder>1</t:DayOrder><t:Month>1</t:Month><t:DayOfWeek>Sunday</t:DayOfWeek></t:StandardTime>` +
		`<t:DaylightTime><t:Bias>0</t:Bias><t:Time>00:00:00</t:Time><t:DayOrder>1</t:DayOrder><t:Month>1</t:Month><t:DayOfWeek>Sunday</t:DayOfWeek></t:DaylightTime>` +
		`</t:TimeZone>` +
		`<m:MailboxDataArray><t:MailboxData><t:Email><t:Address>` + escapeXMLText(target) + `</t:Address></t:Email><t:AttendeeType>Required</t:AttendeeType><t:ExcludeConflicts>false</t:ExcludeConflicts></t:MailboxData></m:MailboxDataArray>` +
		`<t:FreeBusyViewOptions><t:TimeWindow><t:StartTime>` + start.UTC().Format("2006-01-02T15:04:05") + `</t:StartTime><t:EndTime>` + end.UTC().Format("2006-01-02T15:04:05") + `</t:EndTime></t:TimeWindow>` +
		`<t:MergedFreeBusyIntervalInMinutes>30</t:MergedFreeBusyIntervalInMinutes>` +
		`<t:RequestedView>` + view + `</t:RequestedView></t:FreeBusyViewOptions>` +
		`</m:GetUserAvailabilityRequest></soap:Body></soap:Envelope>`
}

func parseEWSResponseXML(raw []byte, detail string) QueryResult {
	var parsed ewsAvailabilityReply
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return QueryResult{Status: "error", Reason: "invalid exchange ews xml"}
	}
	if len(parsed.Body.Resp.Items) == 0 {
		return QueryResult{Status: "not_found", Reason: "empty availability response"}
	}
	item := parsed.Body.Resp.Items[0]
	if item.Msg.Class != "Success" || item.View == nil {
		return QueryResult{Status: "denied", Reason: item.Msg.Code}
	}
	events := make([]Event, 0, len(item.View.Events))
	for _, ev := range item.View.Events {
		out := Event{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    busyStatusFromName(ev.BusyType),
		}
		if ev.Details != nil {
			out.IsPrivate = ev.Details.IsPrivate
			out.Subject = ev.Details.Subject
			out.Location = ev.Details.Location
		}
		events = append(events, out)
	}
	return QueryResult{
		Allowed:     true,
		Federated:   true,
		Status:      "ok",
		DetailLevel: detail,
		Events:      MaskEvents(events, detail),
	}
}

func busyStatusFromName(name string) int32 {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "tentative":
		return mapi.BusyTentative
	case "busy":
		return mapi.BusyBusy
	case "oof":
		return mapi.BusyOOF
	default:
		return mapi.BusyFree
	}
}

func escapeXMLText(s string) string {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return ""
	}
	return buf.String()
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxFedResponseBytes))
}
