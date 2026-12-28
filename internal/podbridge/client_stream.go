package podbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"hermex/internal/cluster"
	"hermex/internal/contactio"
	"hermex/internal/observability"
)

// ExportParams selects the remote user mailbox format and optional folder/message.
type ExportParams struct {
	Email   string `json:"email"`
	Maildir string `json:"maildir"`
	Format  string `json:"format"` // "mbox" | "pst" | "msg" | "vcf" | "csv"
	Folder  string `json:"folder,omitempty"`
	UID     uint32 `json:"uid,omitempty"`
	Version string `json:"version,omitempty"`
}

// ImportParams carries remote archive/contacts import options via query parameters.
type ImportParams struct {
	Email           string
	Maildir         string
	Format          string // "mbox" | "pst" | "msg" | "vcf" | "csv"
	Filename        string
	DefaultFolder   int64
	DryRun          bool
	SkipDedup       bool
	DuplicatePolicy string
}

// AdminExportStream streams a remote mailbox export (mbox/pst) directly into dst.
func (c *Client) AdminExportStream(ctx context.Context, nodeID int, p ExportParams, dst io.Writer) error {
	payload, err := json.Marshal(p)
	if err != nil {
		return err
	}
	resp, err := c.doNodeRequest(ctx, c.streamHTTP, nodeID, PathAdminExport, bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer c.closeBody(resp.Body, PathAdminExport, nodeID)
	if resp.StatusCode != http.StatusOK {
		return readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	copied, copyErr := io.Copy(dst, resp.Body)
	if copyErr != nil {
		return fmt.Errorf("podbridge: stream ediscovery artifact after %d bytes: %w", copied, copyErr)
	}
	return nil
}

// AdminImportStream uploads raw archive bytes to nodeID for remote mbox/pst import.
func (c *Client) AdminImportStream(ctx context.Context, nodeID int, p ImportParams, src io.Reader) (ArchiveImportStats, error) {
	resp, err := c.postAdminImportStream(ctx, nodeID, p, src)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	defer c.closeBody(resp.Body, PathAdminImport, nodeID)
	return decodeStreamJSONResp[ArchiveImportStats](nodeID, resp)
}

// AdminImportContactsStream uploads raw vCard/CSV bytes to nodeID for remote contacts import.
func (c *Client) AdminImportContactsStream(ctx context.Context, nodeID int, p ImportParams, src io.Reader) (contactio.ImportSummary, error) {
	resp, err := c.postAdminImportStream(ctx, nodeID, p, src)
	if err != nil {
		return contactio.ImportSummary{}, err
	}
	defer c.closeBody(resp.Body, PathAdminImport, nodeID)
	return decodeStreamJSONResp[contactio.ImportSummary](nodeID, resp)
}

func (c *Client) postAdminImportStream(ctx context.Context, nodeID int, p ImportParams, src io.Reader) (*http.Response, error) {
	baseURL, err := c.resolveNodeBaseURL(nodeID)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, buildImportEndpoint(baseURL, p), src)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if err := c.stampRequest(req); err != nil {
		return nil, err
	}
	observability.InjectHTTPHeaders(ctx, req.Header)
	return c.streamHTTP.Do(req)
}

func (c *Client) resolveNodeBaseURL(nodeID int) (string, error) {
	if c == nil || c.router == nil || len(c.secret) == 0 {
		return "", cluster.ErrNoInternalSecret
	}
	if !c.router.IsNodeRoutable(nodeID) {
		return "", fmt.Errorf("%w for node %d", errCircuitOpen, nodeID)
	}
	srv, ok := c.router.Server(nodeID)
	if !ok || strings.TrimSpace(srv.InternalHTTPURL) == "" {
		return "", fmt.Errorf("podbridge: server %d unavailable", nodeID)
	}
	return srv.InternalHTTPURL, nil
}

func decodeStreamJSONResp[T any](nodeID int, resp *http.Response) (T, error) {
	var zero T
	if resp.StatusCode != http.StatusOK {
		return zero, readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	var out T
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRPCRespBytes)).Decode(&out); err != nil {
		return zero, err
	}
	return out, nil
}

func buildImportEndpoint(baseURL string, p ImportParams) string {
	q := url.Values{}
	q.Set("email", p.Email)
	q.Set("maildir", p.Maildir)
	q.Set("format", p.Format)
	q.Set("default_folder", strconv.FormatInt(p.DefaultFolder, 10))
	if p.Filename != "" {
		q.Set("filename", p.Filename)
	}
	if p.DuplicatePolicy != "" {
		q.Set("duplicate_policy", p.DuplicatePolicy)
	}
	if p.DryRun {
		q.Set("dry_run", "1")
	}
	if p.SkipDedup {
		q.Set("skip_dedup", "1")
	}
	return strings.TrimRight(baseURL, "/") + PathAdminImport + "?" + q.Encode()
}

// StreamBackupArchive streams a tar.gz backup of remote nodeID stores into dst.
func (c *Client) StreamBackupArchive(ctx context.Context, nodeID int, req BackupStreamReq, dst io.Writer) error {
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	resp, err := c.doNodeRequest(ctx, c.streamHTTP, nodeID, PathAdminBackupStream, bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer c.closeBody(resp.Body, PathAdminBackupStream, nodeID)
	if resp.StatusCode != http.StatusOK {
		return readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	copied, copyErr := io.Copy(dst, resp.Body)
	if copyErr != nil {
		return fmt.Errorf("podbridge: stream ediscovery artifact after %d bytes: %w", copied, copyErr)
	}
	return nil
}

// StreamEDiscoveryArtifact streams a finished eDiscovery export package.zip from nodeID into dst.
func (c *Client) StreamEDiscoveryArtifact(ctx context.Context, nodeID int, exportGUID string, dst io.Writer) error {
	payload, err := json.Marshal(EDiscoveryArtifactReq{ExportGUID: exportGUID})
	if err != nil {
		return err
	}
	resp, err := c.doNodeRequest(ctx, c.streamHTTP, nodeID, PathAdminEDiscoveryArtifact, bytes.NewReader(payload), "application/json")
	if err != nil {
		return err
	}
	defer c.closeBody(resp.Body, PathAdminEDiscoveryArtifact, nodeID)
	if resp.StatusCode != http.StatusOK {
		return readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	copied, copyErr := io.Copy(dst, resp.Body)
	if copyErr != nil {
		return fmt.Errorf("podbridge: stream ediscovery artifact after %d bytes: %w", copied, copyErr)
	}
	return nil
}
