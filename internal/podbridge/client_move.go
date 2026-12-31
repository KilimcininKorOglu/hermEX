package podbridge

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// AdminHealth queries all live daemon /healthz endpoints on remote nodeID.
func (c *Client) AdminHealth(ctx context.Context, nodeID int) (HealthResp, error) {
	var resp HealthResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminHealth, struct{}{}, &resp)
	return resp, err
}

// AdminReload triggers safe config.json reload and DB settings refresh on remote nodeID.
func (c *Client) AdminReload(ctx context.Context, nodeID int, reason string) (ReloadResp, error) {
	var resp ReloadResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminReload, ReloadReq{Reason: reason}, &resp)
	return resp, err
}

// AdminMetrics scrapes all local daemon /metrics endpoints on remote nodeID.
func (c *Client) AdminMetrics(ctx context.Context, nodeID int) (MetricsResp, error) {
	var resp MetricsResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminMetrics, struct{}{}, &resp)
	return resp, err
}

// AdminMoveStageStream uploads a gzip-compressed tar mailbox snapshot to target nodeID.
func (c *Client) AdminMoveStageStream(ctx context.Context, nodeID int, maildir, token string, tgz io.Reader) error {
	baseURL, err := c.resolveNodeBaseURL(nodeID)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("maildir", maildir)
	q.Set("token", token)
	endpoint := strings.TrimRight(baseURL, "/") + PathAdminMoveStage + "?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, tgz)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/gzip")
	if err := c.stampRequest(req); err != nil {
		return err
	}
	resp, err := c.streamHTTP.Do(req)
	if err != nil {
		return err
	}
	defer c.closeBody(resp.Body, PathAdminMoveStage, nodeID)
	if resp.StatusCode != http.StatusOK {
		return readRemoteHTTPError(nodeID, resp.StatusCode, resp.Body)
	}
	return nil
}

// AdminMoveCommit verifies the staged store on nodeID and commits it atomically.
func (c *Client) AdminMoveCommit(ctx context.Context, nodeID int, maildir, token string) (MoveCommitResp, error) {
	var resp MoveCommitResp
	err := c.postNodeJSON(ctx, nodeID, PathAdminMoveCommit, MoveCommitReq{
		Maildir: maildir,
		Token:   token,
	}, &resp)
	return resp, err
}

// AdminMoveAbort cleans up any staged snapshot on nodeID after an aborted or failed move.
func (c *Client) AdminMoveAbort(ctx context.Context, nodeID int, maildir, token string) error {
	return c.postNodeJSON(ctx, nodeID, PathAdminMoveAbort, MoveCommitReq{
		Maildir: maildir,
		Token:   token,
	}, nil)
}
