package signature

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
)

// Directory declares the narrow read-only directory operations needed to match
// and render central signatures and campaign banners.
type Directory interface {
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	SenderProfile(email string) (map[string]string, error)
	UserGroupAddresses(email string) ([]string, error)
	ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error)
	ListActiveCampaignBanners(nowUnix int64) ([]directory.CampaignBanner, error)
}

// MatchResult describes the winning central signature template and all active
// campaign banners matched for a sender and traffic direction.
type MatchResult struct {
	Template         *directory.CentralSignatureTemplate
	Banners          []directory.CampaignBanner
	Profile          map[string]string
	Direction        string
	SuppressPersonal bool
}

// Resolve selects the highest-priority central signature template (lowest
// priority, then lowest ID) and every active campaign banner matching sender
// and direction at now.
func Resolve(dir Directory, sender, direction string, now time.Time) (MatchResult, error) {
	dir = normalizeDir(dir)
	cleanSender := strings.ToLower(strings.TrimSpace(sender))
	normDir := normalizeDirection(direction)
	res := MatchResult{Direction: normDir}
	if dir == nil || cleanSender == "" {
		return res, nil
	}
	domID, orgID, found, err := dir.DomainScope(domainOf(cleanSender))
	if err != nil {
		return res, err
	}
	if !found {
		return res, nil
	}
	prof, err := dir.SenderProfile(cleanSender)
	if err != nil {
		return res, err
	}
	res.Profile = ensureProfileDefaults(prof, cleanSender)
	groups, err := dir.UserGroupAddresses(cleanSender)
	if err != nil {
		return res, err
	}
	tpls, err := dir.ListActiveCentralSignatureTemplates()
	if err != nil {
		return res, err
	}
	banners, err := dir.ListActiveCampaignBanners(now.Unix())
	if err != nil {
		return res, err
	}
	res.Template = pickWinningTemplate(tpls, cleanSender, domID, orgID, normDir, res.Profile["department"], groups)
	if res.Template != nil {
		res.SuppressPersonal = res.Template.SuppressPersonal
	}
	res.Banners = pickMatchingBanners(banners, cleanSender, domID, orgID, normDir, res.Profile["department"], groups)
	return res, nil
}

func normalizeDir(dir Directory) Directory {
	return dir
}

func normalizeDirection(dir string) string {
	switch strings.ToLower(strings.TrimSpace(dir)) {
	case directory.SignatureDirectionInternal:
		return directory.SignatureDirectionInternal
	default:
		return directory.SignatureDirectionExternal
	}
}

func ensureProfileDefaults(prof map[string]string, sender string) map[string]string {
	out := make(map[string]string, len(prof)+4)
	for k, v := range prof {
		out[k] = v
	}
	if strings.TrimSpace(out["email"]) == "" {
		out["email"] = sender
	}
	if strings.TrimSpace(out["domain"]) == "" {
		out["domain"] = domainOf(sender)
	}
	if strings.TrimSpace(out["phone"]) == "" {
		if op := strings.TrimSpace(out["office_phone"]); op != "" {
			out["phone"] = op
		} else {
			out["phone"] = strings.TrimSpace(out["mobile_phone"])
		}
	}
	return out
}

func pickWinningTemplate(tpls []directory.CentralSignatureTemplate, sender string, domID, orgID int64, dir, dept string, groups []string) *directory.CentralSignatureTemplate {
	var best *directory.CentralSignatureTemplate
	for i := range tpls {
		t := tpls[i]
		if !t.Enabled || !matchesScope(t.ScopeType, t.ScopeID, domID, orgID) || !matchesDirection(t.Direction, dir) {
			continue
		}
		if !matchesAudience(t.Departments, t.Groups, t.Senders, dept, groups, sender) {
			continue
		}
		if best == nil || t.Priority < best.Priority || (t.Priority == best.Priority && t.ID < best.ID) {
			chosen := t
			best = &chosen
		}
	}
	return best
}

func pickMatchingBanners(banners []directory.CampaignBanner, sender string, domID, orgID int64, dir, dept string, groups []string) []directory.CampaignBanner {
	var out []directory.CampaignBanner
	for i := range banners {
		b := banners[i]
		if !b.Enabled || !matchesScope(b.ScopeType, b.ScopeID, domID, orgID) || !matchesDirection(b.Direction, dir) {
			continue
		}
		if !matchesAudience(b.Departments, b.Groups, b.Senders, dept, groups, sender) {
			continue
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b directory.CampaignBanner) int {
		if a.Priority != b.Priority {
			return a.Priority - b.Priority
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out
}

func matchesScope(scopeType string, scopeID, domID, orgID int64) bool {
	switch scopeType {
	case directory.RuleScopeGlobal:
		return true
	case directory.RuleScopeOrg:
		return orgID > 0 && scopeID == orgID
	case directory.RuleScopeDomain:
		return domID > 0 && scopeID == domID
	default:
		return false
	}
}

func matchesDirection(ruleDir, actualDir string) bool {
	if ruleDir == "" || ruleDir == directory.SignatureDirectionAll {
		return true
	}
	return strings.EqualFold(ruleDir, actualDir)
}

func matchesAudience(depts, targetGroups, targetSenders []string, dept string, userGroups []string, sender string) bool {
	if len(depts) > 0 && !containsFold(depts, strings.TrimSpace(dept)) {
		return false
	}
	if len(targetSenders) > 0 && !containsFold(targetSenders, sender) {
		return false
	}
	if len(targetGroups) > 0 && !intersectsFold(targetGroups, userGroups) {
		return false
	}
	return true
}

func containsFold(list []string, target string) bool {
	if target == "" {
		return false
	}
	return slices.ContainsFunc(list, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), target)
	})
}

func intersectsFold(want, have []string) bool {
	for i := range want {
		if containsFold(have, want[i]) {
			return true
		}
	}
	return false
}

func domainOf(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 && i+1 < len(addr) {
		return strings.ToLower(strings.TrimSpace(addr[i+1:]))
	}
	return ""
}
