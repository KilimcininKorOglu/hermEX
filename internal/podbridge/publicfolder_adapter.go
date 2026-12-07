package podbridge

import (
	"context"
	"strings"

	"hermex/internal/objectstore"
	"hermex/internal/publicfolder"
)

type publicFolderBridge struct {
	client *Client
}

// NewPublicFolderBridge wraps client to satisfy publicfolder.RemoteBridge without an import cycle.
func NewPublicFolderBridge(c *Client) publicfolder.RemoteBridge {
	if c == nil {
		return nil
	}
	return &publicFolderBridge{client: c}
}

func (b *publicFolderBridge) ResolveDomainRemote(domain string) (int, bool) {
	return b.client.ResolveDomainRemote(domain)
}

func (b *publicFolderBridge) Provision(nodeID int, domain string) error {
	_, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "provision",
		Domain: domain,
	})
	return mapRemotePublicErr(err)
}

func (b *publicFolderBridge) Folders(nodeID int, domain string) ([]publicfolder.FolderWithGrants, error) {
	resp, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "folders",
		Domain: domain,
	})
	if err != nil {
		return nil, mapRemotePublicErr(err)
	}
	return resp.AdminList, nil
}

func (b *publicFolderBridge) VisibleFolders(nodeID int, caller string) ([]publicfolder.Folder, error) {
	resp, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "visible",
		Caller: caller,
	})
	if err != nil {
		return nil, mapRemotePublicErr(err)
	}
	return resp.Folders, nil
}

func (b *publicFolderBridge) CreateFolder(nodeID int, domain, name string) (int64, error) {
	resp, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "create_folder",
		Domain: domain,
		Name:   name,
	})
	if err != nil {
		return 0, mapRemotePublicErr(err)
	}
	return resp.ID, nil
}

func (b *publicFolderBridge) CreateSubfolder(nodeID int, domain, caller string, parentFID *int64, name string) (int64, error) {
	resp, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:        "create_subfolder",
		Domain:    domain,
		Caller:    caller,
		ParentFID: parentFID,
		Name:      name,
	})
	if err != nil {
		return 0, mapRemotePublicErr(err)
	}
	return resp.ID, nil
}

func (b *publicFolderBridge) RenameFolder(nodeID int, domain string, fid int64, newName string) error {
	_, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "rename_folder",
		Domain: domain,
		FID:    fid,
		Name:   newName,
	})
	return mapRemotePublicErr(err)
}

func (b *publicFolderBridge) DeleteFolder(nodeID int, domain string, fid int64) error {
	_, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "delete_folder",
		Domain: domain,
		FID:    fid,
	})
	return mapRemotePublicErr(err)
}

func (b *publicFolderBridge) Grant(nodeID int, domain string, fid int64, change objectstore.PermissionChange) error {
	ch := change
	_, err := b.client.PublicFolderCall(context.Background(), nodeID, PublicFolderReq{
		Op:     "grant",
		Domain: domain,
		FID:    fid,
		Change: &ch,
	})
	return mapRemotePublicErr(err)
}

func mapRemotePublicErr(err error) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), objectstore.ErrNotProvisioned.Error()) {
		return objectstore.ErrNotProvisioned
	}
	if strings.Contains(err.Error(), publicfolder.ErrStructuralFolder.Error()) {
		return publicfolder.ErrStructuralFolder
	}
	if strings.Contains(err.Error(), publicfolder.ErrAccessDenied.Error()) {
		return publicfolder.ErrAccessDenied
	}
	return err
}
