package ews

import (
	"context"
	"sort"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

// delegateEssdnPrefix matches the GAL X500 DN stem used by NSPI and parsed by
// RopLogon so RPC/HTTP clients can open delegated and shared mailboxes directly.
const delegateEssdnPrefix = "/o=hermex/ou=hermex/cn=Recipients/cn="

type delegateMailboxInfo struct {
	Address     string
	DisplayName string
	AutoMap     bool
}

func (s *Server) listCandidateMailboxes(caller string) []directory.SharedMailbox {
	if sl, ok := s.accounts.(directory.ScopedMailboxLister); ok {
		list, err := sl.ScopedMailboxes(caller)
		if err != nil {
			s.logAutodiscoverWarn("autodiscover.scoped_list.fail", caller, err)
			return nil
		}
		return list
	}
	if vl, ok := s.accounts.(directory.SharedMailboxLister); ok {
		list, err := vl.SharedMailboxes(caller)
		if err != nil {
			s.logAutodiscoverWarn("autodiscover.shared_list.fail", caller, err)
			return nil
		}
		return list
	}
	return nil
}

func (s *Server) discoverDelegateMailboxes(ctx context.Context, caller string, onlyAutoMap bool) []delegateMailboxInfo {
	candidates := s.listCandidateMailboxes(caller)
	if len(candidates) == 0 {
		return nil
	}
	canonCaller := strings.ToLower(strings.TrimSpace(caller))
	seen := make(map[string]bool, len(candidates))
	var matched []delegateMailboxInfo
	for i := range candidates {
		addr := strings.TrimSpace(candidates[i].Address)
		key := strings.ToLower(addr)
		if key == "" || key == canonCaller || seen[key] {
			continue
		}
		seen[key] = true
		eligible, autoMap := s.probeDelegateMailbox(ctx, caller, candidates[i])
		if !eligible || (onlyAutoMap && !autoMap) {
			continue
		}
		matched = append(matched, delegateMailboxInfo{
			Address:     addr,
			DisplayName: addr,
			AutoMap:     autoMap,
		})
	}
	if len(matched) == 0 {
		return nil
	}
	sort.Slice(matched, func(i, j int) bool {
		return strings.ToLower(matched[i].Address) < strings.ToLower(matched[j].Address)
	})
	s.populateMailboxDisplayNames(matched)
	return matched
}

func (s *Server) probeDelegateMailbox(ctx context.Context, caller string, cand directory.SharedMailbox) (eligible, autoMap bool) {
	if nodeID, remote := s.remoteUserNode(cand.Address); remote {
		pr, err := s.Bridge.ProbeSharedMailbox(ctx, nodeID, caller, cand.Address)
		if err != nil {
			s.logAutodiscoverWarn("autodiscover.remote_probe.fail", cand.Address, err)
			return false, false
		}
		return pr.IsOwner || pr.IsDelegate, pr.AutoMap
	}
	if cand.StorePath == "" {
		return false, false
	}
	st, err := objectstore.OpenExisting(cand.StorePath)
	if err != nil {
		return false, false
	}
	eligible, autoMap, err = st.AutoMapEligible(caller)
	s.closeAutodiscoverStore(st, cand.Address)
	if err != nil {
		s.logAutodiscoverWarn("autodiscover.probe.fail", cand.Address, err)
		return false, false
	}
	return eligible, autoMap
}

func (s *Server) populateMailboxDisplayNames(items []delegateMailboxInfo) {
	resolver, ok := s.accounts.(directory.MailboxDisplayNameResolver)
	if !ok {
		return
	}
	addrs := make([]string, len(items))
	for i := range items {
		addrs[i] = items[i].Address
	}
	names, err := resolver.ResolveDisplayNames(addrs)
	if err != nil {
		s.logAutodiscoverWarn("autodiscover.displaynames.fail", "", err)
		return
	}
	for i := range items {
		if dn := strings.TrimSpace(names[strings.ToLower(items[i].Address)]); dn != "" {
			items[i].DisplayName = dn
		}
	}
}

func (s *Server) resolveDisplayName(addr string) string {
	resolver, ok := s.accounts.(directory.MailboxDisplayNameResolver)
	if !ok {
		return addr
	}
	names, err := resolver.ResolveDisplayNames([]string{addr})
	if err != nil {
		s.logAutodiscoverWarn("autodiscover.displayname.fail", addr, err)
		return addr
	}
	if dn := strings.TrimSpace(names[strings.ToLower(strings.TrimSpace(addr))]); dn != "" {
		return dn
	}
	return addr
}

// resolveAutodiscoverTarget resolves the effective mailbox for an Autodiscover
// lookup. Unauthorized, unknown, or cross-organization targets fall back to the
// authenticated caller so no mailbox existence or configuration leaks.
func (s *Server) resolveAutodiscoverTarget(ctx context.Context, caller, requested string) (target, displayName string, isSecondary bool) {
	req := strings.TrimSpace(requested)
	if req == "" || strings.EqualFold(req, caller) {
		return caller, s.resolveDisplayName(caller), false
	}
	for _, info := range s.discoverDelegateMailboxes(ctx, caller, false) {
		if strings.EqualFold(info.Address, req) {
			return info.Address, info.DisplayName, true
		}
	}
	return caller, s.resolveDisplayName(caller), false
}

func (s *Server) closeAutodiscoverStore(st *objectstore.Store, user string) {
	if err := st.Close(); err != nil {
		s.logAutodiscoverWarn("autodiscover.store_close.fail", user, err)
	}
}

func (s *Server) logAutodiscoverWarn(name, user string, err error) {
	s.Logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.EWS,
		Name:      name,
		User:      user,
		Err:       err.Error(),
	})
}
