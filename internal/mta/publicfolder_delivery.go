package mta

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/sendas"
	"hermex/internal/smtp"
)

type publicFolderDeliveryCfg struct {
	paths  publicfolder.Paths
	logger *logging.Logger
}

var publicFolderDeliveryCtx atomic.Pointer[publicFolderDeliveryCfg]

// EnablePublicFolderDelivery installs the public store path resolver used when
// delivering mail or Sent copies to mail-enabled public folders.
func EnablePublicFolderDelivery(paths publicfolder.Paths, logger *logging.Logger) {
	if paths == nil {
		publicFolderDeliveryCtx.Store(nil)
		return
	}
	publicFolderDeliveryCtx.Store(&publicFolderDeliveryCfg{paths: paths, logger: logger})
}

func resolvePublicFolderTarget(accounts directory.Accounts, addr string) (directory.PublicFolderMailConfig, bool) {
	if accounts == nil {
		return directory.PublicFolderMailConfig{}, false
	}
	res, ok := accounts.(directory.PublicFolderMailResolver)
	if !ok {
		return directory.PublicFolderMailConfig{}, false
	}
	cfg, found, err := res.ResolvePublicFolderMail(addr)
	if err != nil || !found || !cfg.Enabled {
		return directory.PublicFolderMailConfig{}, false
	}
	return cfg, true
}

func (s *session) routePublicFolder(to, notify, orcpt string, cfg directory.PublicFolderMailConfig) error {
	if cfg.RequireAuth && s.authUser == "" {
		return &smtp.PermError{Message: fmt.Sprintf("5.7.1 <%s> requires sender authentication", to)}
	}
	if err := s.checkTransactionalRecipientQuota(); err != nil {
		return err
	}
	if s.authUser == "" && s.greylist != nil && s.greylist.ShouldDefer(clientIP(s.remoteAddr), s.from, to) {
		return &smtp.TempError{Message: "4.7.1 greylisted, please retry shortly"}
	}
	pfCopy := cfg
	s.targets = append(s.targets, target{addr: to, notify: notify, orcpt: orcpt, publicFolder: &pfCopy})
	return nil
}

func (s *session) routeListPublicFolderMember(m, notify string, cfg directory.PublicFolderMailConfig) error {
	if cfg.RequireAuth && s.authUser == "" {
		return nil
	}
	if err := s.checkTransactionalRecipientQuota(); err != nil {
		return err
	}
	pfCopy := cfg
	s.targets = append(s.targets, target{addr: m, notify: notify, publicFolder: &pfCopy})
	return nil
}

func deliverToPublicFolder(rcpt string, cfg directory.PublicFolderMailConfig, raw []byte, received time.Time, flags int64) error {
	if br := podBridgeHook.Load(); br != nil {
		if nodeID, remote := br.ResolveDomainRemote(cfg.DomainName); remote {
			return deliverRemotePublicFolder(br, nodeID, cfg, raw)
		}
	}
	dCfg := publicFolderDeliveryCtx.Load()
	if dCfg == nil || dCfg.paths == nil {
		return errors.New("public folder delivery service not configured")
	}
	st, err := publicfolder.New(dCfg.paths).OpenForDomain(cfg.DomainName)
	if err != nil {
		return err
	}
	return appendPublicFolderMessage(st, dCfg.logger, rcpt, cfg, raw, received, flags)
}

func appendPublicFolderMessage(st *objectstore.Store, logger *logging.Logger, rcpt string, cfg directory.PublicFolderMailConfig, raw []byte, received time.Time, flags int64) error {
	_, found, fErr := st.FolderInfoByID(cfg.FolderID)
	if fErr != nil || !found {
		return finishMissingPublicFolder(st, cfg, fErr)
	}
	if _, err := st.AppendMessage(cfg.FolderID, raw, received, flags); err != nil {
		if cErr := st.Close(); cErr != nil && logger != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "publicfolder.close_fail", User: rcpt, Err: cErr.Error()})
		}
		return err
	}
	return st.Close()
}

func finishMissingPublicFolder(st *objectstore.Store, cfg directory.PublicFolderMailConfig, fErr error) error {
	if cErr := st.Close(); cErr != nil && fErr == nil {
		fErr = cErr
	}
	if fErr != nil {
		return fErr
	}
	return fmt.Errorf("public folder %d not found in %s", cfg.FolderID, cfg.DomainName)
}

func deliverRemotePublicFolder(br *podbridge.Client, nodeID int, cfg directory.PublicFolderMailConfig, raw []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := br.PublicFolderCall(ctx, nodeID, podbridge.PublicFolderReq{
		Op:     "append",
		Domain: cfg.DomainName,
		FID:    cfg.FolderID,
		RawB64: base64.StdEncoding.EncodeToString(raw),
	})
	return err
}

// filePublicFolderSentCopy files a read copy inside the mail-enabled public folder
// when CopySentToFolder is enabled on the From address. It never suppresses the
// sender's own Sent Items copy.
func filePublicFolderSentCopy(accounts directory.Accounts, envelopeFrom string, raw []byte, sent time.Time) {
	fromAddr, ok := singleFromAddress(raw)
	if !ok {
		return
	}
	cfg, found := resolvePublicFolderTarget(accounts, fromAddr)
	if !found || !cfg.CopySentToFolder {
		return
	}
	if err := deliverToPublicFolder(fromAddr, cfg, raw, sent, objectstore.FlagSeen); err != nil {
		logSentCopy(envelopeFrom, "publicfolder-append", err)
	}
}

func singleFromAddress(raw []byte) (string, bool) {
	from, claim := sendas.HeaderFrom(raw)
	if claim != sendas.FromOne || strings.TrimSpace(from) == "" {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(from)), true
}
