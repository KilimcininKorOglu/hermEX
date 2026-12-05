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
)

// ExportParams selects the remote user mailbox format and optional folder.
type ExportParams struct {
	Email   string `json:"email"`
	Maildir string `json:"maildir"`
	Format  string `json:"format"` // "mbox" | "pst"
	Folder  string `json:"folder,omitempty"`
}

// ImportParams carries remote archive import options via query parameters.
type ImportParams struct {
	Email         string
	Maildir       string
	Format        string // "mbox" | "pst"
	DefaultFolder int64
	DryRun        bool
	SkipDedup     bool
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
	_, copyErr := io.Copy(dst, resp.Body)
	return copyErr
}

// AdminImportStream uploads raw archive bytes to nodeID for remote mbox/pst import.
func (c *Client) AdminImportStream(ctx context.Context, nodeID int, p ImportParams, src io.Reader) (ArchiveImportStats, error) {
	baseURL, err := c.resolveNodeBaseURL(nodeID)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, buildImportEndpoint(baseURL, p), src)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if err := c.stampRequest(req); err != nil {
		return ArchiveImportStats{}, err
	}
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return ArchiveImportStats{}, err
	}
	defer c.closeBody(resp.Body, PathAdminImport, nodeID)
	return decodeImportStatsResp(nodeID, resp)
}

func (c *Client) resolveNodeBaseURL(nodeID int) (string, error) {
	if c == nil || c.router == nil || len(c.secret) == 0 {
		return "", cluster.ErrNoInternalSecret
	}
	srv, ok := c.router.Server(nodeID)
	if !ok || strings.TrimSpace(srv.InternalHTTPURL) == "" {
		return "", fmt.Errorf("podbridge: server %d unavailable", nodeID)
	}
	return srv.InternalHTTPURL, nil
}

func decodeImportStatsResp(nodeID int, resp *http.Response) (ArchiveImportStats, error) {
	if resp.StatusCode != http.StatusOK {
		return ArchiveImportStats{}, readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	var out ArchiveImportStats
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRPCRespBytes)).Decode(&out); err != nil {
		return ArchiveImportStats{}, err
	}
	return out, nil
}

func buildImportEndpoint(baseURL string, p ImportParams) string {
	q := url.Values{}
	q.Set("email", p.Email)
	q.Set("maildir", p.Maildir)
	q.Set("format", p.Format)
	q.Set("default_folder", strconv.FormatInt(p.DefaultFolder, 10))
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
	_, copyErr := io.Copy(dst, resp.Body)
	return copyErr
}
