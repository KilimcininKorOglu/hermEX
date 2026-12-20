package dns01

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

const (
	route53DefaultEndpoint = "https://route53.amazonaws.com"
	route53XMLNS           = "https://route53.amazonaws.com/doc/2013-04-01/"
	route53Region          = "us-east-1"
	route53Service         = "route53"
)

type route53Provider struct {
	endpoint     string
	accessKey    string
	secretKey    string
	sessionToken string
	hostedZoneID string
	client       *http.Client
}

type r53ListZonesResp struct {
	HostedZones []struct {
		ID   string `xml:"Id"`
		Name string `xml:"Name"`
	} `xml:"HostedZones>HostedZone"`
}

type r53ListRRSetsResp struct {
	ResourceRecordSets []r53RRSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	IsTruncated        bool       `xml:"IsTruncated"`
	NextRecordName     string     `xml:"NextRecordName"`
	NextRecordType     string     `xml:"NextRecordType"`
}

type r53RRSet struct {
	Name            string `xml:"Name"`
	Type            string `xml:"Type"`
	TTL             int64  `xml:"TTL"`
	ResourceRecords struct {
		Items []struct {
			Value string `xml:"Value"`
		} `xml:"ResourceRecord"`
	} `xml:"ResourceRecords"`
}

type r53ChangeBatchReq struct {
	XMLName     xml.Name `xml:"ChangeResourceRecordSetsRequest"`
	XMLNS       string   `xml:"xmlns,attr"`
	ChangeBatch struct {
		Changes []r53Change `xml:"Change"`
	} `xml:"ChangeBatch"`
}

type r53Change struct {
	Action            string   `xml:"Action"`
	ResourceRecordSet r53RRSet `xml:"ResourceRecordSet"`
}

func newRoute53(cfg directory.ACMEDNSProvider, allowInternal bool) (Provider, error) {
	ak, err := requireCred(cfg, "access_key_id")
	if err != nil {
		return nil, err
	}
	sk, err := requireCred(cfg, "secret_access_key")
	if err != nil {
		return nil, err
	}
	ep := ensureNonEmptyEndpoint(cfg.Config["endpoint"], route53DefaultEndpoint)
	if err := validateEndpoint(ep, allowInternal); err != nil {
		return nil, err
	}
	hz := strings.TrimPrefix(strings.TrimSpace(cfg.Config["hosted_zone_id"]), "/hostedzone/")
	return &route53Provider{
		endpoint:     ep,
		accessKey:    ak,
		secretKey:    sk,
		sessionToken: strings.TrimSpace(cfg.Credentials["session_token"]),
		hostedZoneID: hz,
		client:       httpClient(allowInternal),
	}, nil
}

func (p *route53Provider) Verify(ctx context.Context) error {
	_, err := p.doSignedXML(ctx, http.MethodGet, "/2013-04-01/hostedzones?maxitems=1", nil)
	return err
}

func (p *route53Provider) resolveZoneID(ctx context.Context, zone string) (string, error) {
	if p.hostedZoneID != "" {
		return p.hostedZoneID, nil
	}
	dnsName := normalizeZone(zone) + "."
	raw, err := p.doSignedXML(ctx, http.MethodGet, "/2013-04-01/hostedzonesbyname?dnsname="+url.QueryEscape(dnsName), nil)
	if err != nil {
		return "", err
	}
	var out r53ListZonesResp
	if uErr := xml.Unmarshal(raw, &out); uErr != nil {
		return "", uErr
	}
	for _, hz := range out.HostedZones {
		if strings.EqualFold(strings.TrimSuffix(hz.Name, "."), normalizeZone(zone)) {
			return strings.TrimPrefix(hz.ID, "/hostedzone/"), nil
		}
	}
	return "", fmt.Errorf("route53: hosted zone for %q not found", zone)
}

func (p *route53Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	hzID, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	sets, err := p.listAllRRSets(ctx, hzID)
	if err != nil {
		return nil, err
	}
	return r53RRSetsToLibdns(zone, sets), nil
}

func (p *route53Provider) listAllRRSets(ctx context.Context, hzID string) ([]r53RRSet, error) {
	var all []r53RRSet
	nextName, nextType := "", ""
	for range 50 {
		q := url.Values{}
		if nextName != "" {
			q.Set("name", nextName)
		}
		if nextType != "" {
			q.Set("type", nextType)
		}
		path := fmt.Sprintf("/2013-04-01/hostedzone/%s/rrset", url.PathEscape(hzID))
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		raw, err := p.doSignedXML(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var resp r53ListRRSetsResp
		if uErr := xml.Unmarshal(raw, &resp); uErr != nil {
			return nil, uErr
		}
		all = append(all, resp.ResourceRecordSets...)
		if !resp.IsTruncated || resp.NextRecordName == "" {
			break
		}
		nextName, nextType = resp.NextRecordName, resp.NextRecordType
	}
	return all, nil
}

func r53RRSetsToLibdns(zone string, sets []r53RRSet) []libdns.Record {
	var out []libdns.Record
	for i := range sets {
		s := sets[i]
		name := strings.TrimSuffix(s.Name, ".")
		for _, item := range s.ResourceRecords.Items {
			rec, err := toConcreteLibdnsRecord(zone, name, s.Type, int(s.TTL), item.Value, nil)
			if err == nil {
				out = append(out, rec)
			}
		}
	}
	return out
}

func (p *route53Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	hzID, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	return p.mutateR53Groups(ctx, hzID, zone, norm, false)
}

func (p *route53Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	hzID, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	return p.mutateR53Groups(ctx, hzID, zone, norm, true)
}

func (p *route53Provider) mutateR53Groups(ctx context.Context, hzID, zone string, norm []normalizedRR, replace bool) ([]libdns.Record, error) {
	grouped := groupNormalizedByKey(norm)
	var changes []r53Change
	out := make([]libdns.Record, 0, len(norm))
	for key, group := range grouped {
		vals, ttl, err := p.prepareR53Upsert(ctx, hzID, key, group, replace)
		if err != nil {
			return nil, err
		}
		changes = append(changes, r53Change{
			Action:            "UPSERT",
			ResourceRecordSet: buildRoute53RRSet(key.FQDN, key.Type, ttl, vals),
		})
		for i := range group {
			rec, cErr := toConcreteLibdnsRecord(zone, key.FQDN, key.Type, int(ttl), group[i].Data, nil)
			if cErr != nil {
				return nil, cErr
			}
			out = append(out, rec)
		}
	}
	if err := p.applyChanges(ctx, hzID, changes); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *route53Provider) prepareR53Upsert(ctx context.Context, hzID string, key rrsetKey, group []normalizedRR, replace bool) ([]string, int64, error) {
	newVals := extractNormalizedValues(group, true, true)
	if replace {
		return newVals, int64(group[0].TTL), nil
	}
	cur, curTTL, err := p.getRRSetValues(ctx, hzID, key.FQDN, key.Type)
	if err != nil {
		return nil, 0, err
	}
	return mergeStringSet(cur, newVals), pickR53TTL(group[0].Raw.RR(), curTTL), nil
}

func (p *route53Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	norm, err := normalizeRecordSlice(recs, zone)
	if err != nil {
		return nil, err
	}
	hzID, err := p.resolveZoneID(ctx, zone)
	if err != nil {
		return nil, err
	}
	grouped := groupNormalizedByKey(norm)
	var changes []r53Change
	var deleted []libdns.Record
	for key, group := range grouped {
		ch, rm, err := p.prepareR53Delete(ctx, hzID, zone, key, group)
		if err != nil {
			return nil, err
		}
		if ch != nil {
			changes = append(changes, *ch)
			deleted = append(deleted, rm...)
		}
	}
	if err := p.applyChanges(ctx, hzID, changes); err != nil {
		return nil, err
	}
	return deleted, nil
}

func (p *route53Provider) prepareR53Delete(ctx context.Context, hzID, zone string, key rrsetKey, group []normalizedRR) (*r53Change, []libdns.Record, error) {
	cur, curTTL, err := p.getRRSetValues(ctx, hzID, key.FQDN, key.Type)
	if err != nil {
		return nil, nil, err
	}
	kept, removed := subtractNormalizedValues(cur, extractNormalizedValues(group, true, true))
	if len(removed) == 0 {
		return nil, nil, nil
	}
	ttl := pickR53TTL(group[0].Raw.RR(), curTTL)
	ch := r53Change{Action: "UPSERT", ResourceRecordSet: buildRoute53RRSet(key.FQDN, key.Type, ttl, kept)}
	if len(kept) == 0 {
		ch = r53Change{Action: "DELETE", ResourceRecordSet: buildRoute53RRSet(key.FQDN, key.Type, ttl, cur)}
	}
	out := make([]libdns.Record, 0, len(removed))
	for _, val := range removed {
		rec, cErr := toConcreteLibdnsRecord(zone, key.FQDN, key.Type, int(ttl), val, nil)
		if cErr != nil {
			return nil, nil, cErr
		}
		out = append(out, rec)
	}
	return &ch, out, nil
}

func pickR53TTL(rr libdns.RR, existingTTL int64) int64 {
	if rr.TTL > 0 {
		return int64(recordTTLSeconds(rr, defaultHTTPTTL))
	}
	if existingTTL > 0 {
		return existingTTL
	}
	return int64(defaultHTTPTTL.Seconds())
}

func (p *route53Provider) getRRSetValues(ctx context.Context, hzID, fqdn, rrType string) ([]string, int64, error) {
	path := fmt.Sprintf("/2013-04-01/hostedzone/%s/rrset?name=%s&type=%s",
		url.PathEscape(hzID), url.QueryEscape(fqdn+"."), url.QueryEscape(rrType))
	raw, err := p.doSignedXML(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, 0, err
	}
	var out r53ListRRSetsResp
	if uErr := xml.Unmarshal(raw, &out); uErr != nil {
		return nil, 0, uErr
	}
	wantName := strings.ToLower(fqdn + ".")
	for _, s := range out.ResourceRecordSets {
		if strings.EqualFold(s.Type, rrType) && strings.ToLower(s.Name) == wantName {
			vals := make([]string, 0, len(s.ResourceRecords.Items))
			for _, item := range s.ResourceRecords.Items {
				vals = append(vals, item.Value)
			}
			return vals, s.TTL, nil
		}
	}
	return nil, 0, nil
}

func (p *route53Provider) applyChanges(ctx context.Context, hzID string, changes []r53Change) error {
	if len(changes) == 0 {
		return nil
	}
	var payload r53ChangeBatchReq
	payload.XMLNS = route53XMLNS
	payload.ChangeBatch.Changes = changes
	body, err := xml.Marshal(payload)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/2013-04-01/hostedzone/%s/rrset/", url.PathEscape(hzID))
	_, err = p.doSignedXML(ctx, http.MethodPost, path, body)
	return err
}

func buildRoute53RRSet(fqdn, rrType string, ttl int64, vals []string) r53RRSet {
	set := r53RRSet{Name: fqdn + ".", Type: rrType, TTL: ttl}
	for _, v := range vals {
		set.ResourceRecords.Items = append(set.ResourceRecords.Items, struct {
			Value string `xml:"Value"`
		}{Value: v})
	}
	return set
}

func (p *route53Provider) doSignedXML(ctx context.Context, method, pathWithQuery string, body []byte) ([]byte, error) {
	reqURL := p.endpoint + pathWithQuery
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}
	p.signRequest(req, body, time.Now().UTC())
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil && err == nil {
			err = cErr
		}
	}()
	raw, rErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if rErr != nil {
		return nil, rErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("route53 HTTP %d: %s", resp.StatusCode, truncateText(string(raw), 240))
	}
	return raw, nil
}

func (p *route53Provider) signRequest(req *http.Request, body []byte, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	if p.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", p.sessionToken)
	}
	canonicalHeaders, signedHeaders := canonicalSigV4Headers(req)
	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI(req.URL.EscapedPath()),
		canonicalQuery(req.URL.Query()),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")
	reqSum := sha256.Sum256([]byte(canonicalReq))
	scope := dateStamp + "/" + route53Region + "/" + route53Service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(reqSum[:])
	sig := hex.EncodeToString(hmacSHA256Raw(sigV4SigningKey(p.secretKey, dateStamp), stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", p.accessKey, scope, signedHeaders, sig))
}

func canonicalURI(escaped string) string {
	if escaped == "" {
		return "/"
	}
	return escaped
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsQueryEscape(k)+"="+awsQueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func canonicalSigV4Headers(req *http.Request) (string, string) {
	keys := []string{"host", "x-amz-date"}
	if req.Header.Get("X-Amz-Security-Token") != "" {
		keys = append(keys, "x-amz-security-token")
	}
	sort.Strings(keys)
	var b []byte
	for _, k := range keys {
		val := strings.TrimSpace(req.Header.Get(k))
		if k == "host" {
			val = req.URL.Host
		}
		b = append(b, k...)
		b = append(b, ':')
		b = append(b, val...)
		b = append(b, '\n')
	}
	return string(b), strings.Join(keys, ";")
}

func sigV4SigningKey(secret, dateStamp string) []byte {
	kDate := hmacSHA256Raw([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256Raw(kDate, route53Region)
	kService := hmacSHA256Raw(kRegion, route53Service)
	return hmacSHA256Raw(kService, "aws4_request")
}

func hmacSHA256Raw(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write([]byte(data)); err != nil {
		panic(err)
	}
	return mac.Sum(nil)
}
