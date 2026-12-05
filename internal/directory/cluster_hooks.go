package directory

import "strings"

// ClusterHooks delegates directory-triggered mailbox storage and delegate
// updates to remote backend pods when an account or domain lives on another node_id.
type ClusterHooks interface {
	IsLocalNode(nodeID int) bool
	ProvisionRemoteMailbox(nodeID int, maildir string) error
	RemoveRemoteMaildir(nodeID int, maildir string) error
	RemoveRemoteDomainHomedir(nodeID int, homedir string) error
	GetRemoteDelegates(nodeID int, userAddr string) ([]string, error)
	SetRemoteDelegates(nodeID int, userAddr string, delegates []string, syncSendOnBehalf bool) error
}

// SetClusterHooks installs optional cluster forwarding hooks for cross-node store ops.
func (d *SQLDirectory) SetClusterHooks(h ClusterHooks) {
	if h == nil {
		d.clusterHooks.Store(nil)
		return
	}
	d.clusterHooks.Store(&h)
}

func (d *SQLDirectory) activeClusterHooks() ClusterHooks {
	ptr := d.clusterHooks.Load()
	if ptr == nil {
		return nil
	}
	return *ptr
}

func (d *SQLDirectory) provisionForNode(nodeID int, maildir string) error {
	if strings.TrimSpace(maildir) == "" {
		return nil
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(nodeID) {
		return h.ProvisionRemoteMailbox(nodeID, maildir)
	}
	return provisionMailbox(maildir)
}

func (d *SQLDirectory) removeMaildirForNode(nodeID int, maildir string) error {
	if strings.TrimSpace(maildir) == "" {
		return nil
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(nodeID) {
		return h.RemoveRemoteMaildir(nodeID, maildir)
	}
	return removeDirStrict(maildir)
}

func (d *SQLDirectory) removeDomainHomedirForNode(nodeID int, homedir string) error {
	if strings.TrimSpace(homedir) == "" {
		return nil
	}
	if h := d.activeClusterHooks(); h != nil && !h.IsLocalNode(nodeID) {
		return h.RemoveRemoteDomainHomedir(nodeID, homedir)
	}
	return removeDirStrict(homedir)
}
