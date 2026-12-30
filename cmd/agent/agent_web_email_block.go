package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"sentinel/pkg/common"
)

const (
	hostsBlockBegin = "# BEGIN SENTINEL EDR BLOCKLIST"
	hostsBlockEnd   = "# END SENTINEL EDR BLOCKLIST"
)

var (
	hostsFilePathFn     = defaultHostsFilePath
	flushDNSCacheFn     = platformFlushDNSCache
	syncBrowserPolicyFn = platformSyncBrowserBlocklist
	lookupIPFn          = net.LookupIP
	blockIPFn           = blockNetworkTarget
	unblockIPFn         = unblockNetworkTarget
)

var (
	blocklistMu         sync.RWMutex
	localBlockedDomains = make(map[string]bool)
	localBlockedURLs    = make(map[string]bool)
	domainBlockedIPs    = make(map[string][]string)
)

func init() {
	loadLocalBlockedDomains()
}

func blockedDomainsFilePath() string {
	return filepath.Join(stateDirectory(), "blocked_domains.json")
}

func loadLocalBlockedDomains() {
	raw, err := os.ReadFile(blockedDomainsFilePath())
	if err != nil {
		return
	}
	var saved struct {
		Domains []string `json:"domains"`
		URLs    []string `json:"urls"`
	}
	if json.Unmarshal(raw, &saved) != nil {
		return
	}
	blocklistMu.Lock()
	pruned := false
	for _, d := range saved.Domains {
		nd := common.NormalizeDomain(d)
		if nd == "" {
			continue
		}
		if common.IsSharedHostingDomain(nd) || isAllowlistedLocally(nd, "") {
			pruned = true
			continue
		}
		localBlockedDomains[nd] = true
	}
	for _, u := range saved.URLs {
		if nu, host, ok := common.NormalizeURL(u); ok {
			if isAllowlistedLocally(nu, "") || (host != "" && isAllowlistedLocally(host, "")) {
				pruned = true
				continue
			}
			localBlockedURLs[nu] = true
		}
	}
	if pruned {
		saveLocalBlockedDomainsLocked()
	}
	blocklistMu.Unlock()
}

func saveLocalBlockedDomainsLocked() {
	path := blockedDomainsFilePath()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	domains := make([]string, 0, len(localBlockedDomains))
	for d := range localBlockedDomains {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	urls := make([]string, 0, len(localBlockedURLs))
	for u := range localBlockedURLs {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	raw, err := json.MarshalIndent(map[string]interface{}{
		"domains": domains,
		"urls":    urls,
	}, "", "  ")
	if err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}

func isProtectedBlockHost(domain string) bool {
	d := common.NormalizeDomain(domain)
	if d == "" || d == "localhost" || d == "127.0.0.1" || d == "::1" {
		return true
	}
	if hn, err := os.Hostname(); err == nil && strings.EqualFold(d, common.NormalizeDomain(hn)) {
		return true
	}
	if srvHost, _, err := net.SplitHostPort(serverAddress()); err == nil {
		if strings.EqualFold(d, common.NormalizeDomain(srvHost)) {
			return true
		}
	} else if strings.EqualFold(d, common.NormalizeDomain(serverAddress())) {
		return true
	}
	return isAllowlistedLocally(d, "")
}

func blockDomainOrURL(target string) actionResult {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return actionFail("missing domain or URL target")
	}

	normURL, host, isURL := common.NormalizeURL(trimmed)
	domain := host
	if !isURL {
		domain = common.NormalizeDomain(trimmed)
	}
	if domain == "" {
		return actionFail("invalid domain or URL %q", target)
	}
	if isProtectedBlockHost(domain) {
		return actionFail("refusing to block protected host %s", domain)
	}

	if ip := net.ParseIP(domain); ip != nil {
		return blockIPFn(ip.String())
	}

	blocklistMu.Lock()
	if isURL && normURL != "" {
		localBlockedURLs[normURL] = true
	}
	isShared := common.IsSharedHostingDomain(domain)
	if !isShared {
		localBlockedDomains[domain] = true
	}
	saveLocalBlockedDomainsLocked()
	domains := snapshotHostsDomainsLocked()
	urls := snapshotBlockedURLsLocked()
	blocklistMu.Unlock()

	if isShared {
		if isURL && normURL != "" {
			syncBrowserPolicyFn(domains, urls)
			return actionOK("URL %s blocked via browser policy (shared hosting domain %s not sinkholed)", normURL, domain)
		}
		return actionFail("refusing to sinkhole shared hosting domain %s", domain)
	}

	// Best-effort firewall IP block for active connections / DoH bypasses.
	// Resolve BEFORE writing the hosts sinkhole so we capture the real public IPs
	// rather than 0.0.0.0. Track blocked IPs per domain so unblockDomainOrURL can
	// cleanly reverse them.
	var resolvedIPs []string
	if ips, err := lookupIPFn(domain); err == nil {
		for _, ip := range ips {
			if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() {
				if validIP, _ := validateBlockableIP(ip.String(), serverAddress()); validIP != nil {
					resolvedIPs = append(resolvedIPs, validIP.String())
				}
			}
		}
	}

	if err := writeManagedHostsBlock(hostsFilePathFn(), domains); err != nil {
		return actionFail("failed to update hosts file: %v", err)
	}
	flushDNSCacheFn()
	syncBrowserPolicyFn(domains, urls)

	if len(resolvedIPs) > 0 {
		var recorded []string
		for _, ipStr := range resolvedIPs {
			if r := blockIPFn(ipStr); r.Success {
				recorded = append(recorded, ipStr)
			}
		}
		if len(recorded) > 0 {
			blocklistMu.Lock()
			domainBlockedIPs[domain] = recorded
			blocklistMu.Unlock()
		}
	}

	return actionOK("domain %s blocked via hosts sinkhole and DNS flush", domain)
}

func unblockDomainOrURL(target string) actionResult {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return actionFail("missing domain or URL target")
	}
	normURL, host, isURL := common.NormalizeURL(trimmed)
	domain := host
	if !isURL {
		domain = common.NormalizeDomain(trimmed)
	}

	blocklistMu.Lock()
	var ipsToUnblock []string
	if isURL && normURL != "" {
		delete(localBlockedURLs, normURL)
	}
	if domain != "" {
		delete(localBlockedDomains, domain)
		if prevIPs, ok := domainBlockedIPs[domain]; ok {
			delete(domainBlockedIPs, domain)
			stillUsed := make(map[string]bool)
			for _, otherList := range domainBlockedIPs {
				for _, oip := range otherList {
					stillUsed[oip] = true
				}
			}
			for _, ipStr := range prevIPs {
				if !stillUsed[ipStr] {
					ipsToUnblock = append(ipsToUnblock, ipStr)
				}
			}
		}
		if !isURL {
			for u := range localBlockedURLs {
				if _, uHost, ok := common.NormalizeURL(u); ok {
					if uHost == domain || strings.HasSuffix(uHost, "."+domain) {
						delete(localBlockedURLs, u)
					}
				}
			}
		}
	}
	saveLocalBlockedDomainsLocked()
	domains := snapshotHostsDomainsLocked()
	urls := snapshotBlockedURLsLocked()
	blocklistMu.Unlock()

	for _, ipStr := range ipsToUnblock {
		if unblockIPFn != nil {
			_ = unblockIPFn(ipStr)
		}
	}

	if err := writeManagedHostsBlock(hostsFilePathFn(), domains); err != nil {
		return actionFail("failed to update hosts file: %v", err)
	}
	flushDNSCacheFn()
	syncBrowserPolicyFn(domains, urls)
	return actionOK("domain/URL %s unblocked", trimmed)
}

func syncURLBlocklistAction(payload *common.URLBlocklistSyncPayload) actionResult {
	if payload == nil {
		return actionFail("missing url_blocklist_sync payload")
	}
	allowlistDir := filepath.Join(stateDirectory(), "allowlist")

	blocklistMu.Lock()
	for _, ad := range payload.AllowedDomains {
		nd := common.NormalizeDomain(ad)
		if nd == "" {
			continue
		}
		_, _ = appendAllowlist(allowlistDir, nd)
		for bd := range localBlockedDomains {
			if bd == nd || strings.HasSuffix(bd, "."+nd) {
				delete(localBlockedDomains, bd)
			}
		}
		for bu := range localBlockedURLs {
			if _, uHost, ok := common.NormalizeURL(bu); ok {
				if uHost == nd || strings.HasSuffix(uHost, "."+nd) {
					delete(localBlockedURLs, bu)
				}
			}
		}
	}
	for _, au := range payload.AllowedURLs {
		if nu, _, ok := common.NormalizeURL(au); ok && nu != "" {
			_, _ = appendAllowlist(allowlistDir, nu)
			delete(localBlockedURLs, nu)
		}
	}
	for _, d := range payload.Domains {
		nd := common.NormalizeDomain(d)
		if nd != "" && !common.IsSharedHostingDomain(nd) && !isProtectedBlockHost(nd) && !isAllowlistedLocally(nd, "") {
			localBlockedDomains[nd] = true
		}
	}
	for _, u := range payload.URLs {
		if nu, host, ok := common.NormalizeURL(u); ok {
			if !isAllowlistedLocally(nu, "") && (host == "" || (!isProtectedBlockHost(host) && !isAllowlistedLocally(host, ""))) {
				localBlockedURLs[nu] = true
			}
		}
	}
	saveLocalBlockedDomainsLocked()
	domains := snapshotHostsDomainsLocked()
	urls := snapshotBlockedURLsLocked()
	blocklistMu.Unlock()

	if payload.EnforceHosts {
		if err := writeManagedHostsBlock(hostsFilePathFn(), domains); err != nil {
			return actionFail("failed to sync hosts file: %v", err)
		}
		flushDNSCacheFn()
	}
	syncBrowserPolicyFn(domains, urls)
	return actionOK("synced %d blocked domains and %d blocked URLs", len(payload.Domains), len(payload.URLs))
}

func isLocallyBlockedURLOrDomain(rawURL, domain string) (string, bool) {
	blocklistMu.RLock()
	defer blocklistMu.RUnlock()

	if rawURL != "" {
		if norm, host, ok := common.NormalizeURL(rawURL); ok {
			if localBlockedURLs[norm] {
				return norm, true
			}
			if domain == "" {
				domain = host
			}
		}
	}
	d := common.NormalizeDomain(domain)
	if d == "" || common.IsSharedHostingDomain(d) {
		return "", false
	}
	if localBlockedDomains[d] {
		return d, true
	}
	parts := strings.Split(d, ".")
	for i := 1; i+1 < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if common.IsSharedHostingDomain(parent) {
			break
		}
		if localBlockedDomains[parent] {
			return parent, true
		}
	}
	return "", false
}

func snapshotHostsDomainsLocked() []string {
	out := make([]string, 0, len(localBlockedDomains))
	for d := range localBlockedDomains {
		if !common.IsSharedHostingDomain(d) && !isProtectedBlockHost(d) {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func snapshotBlockedURLsLocked() []string {
	out := make([]string, 0, len(localBlockedURLs))
	for u := range localBlockedURLs {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func writeManagedHostsBlock(hostsPath string, domains []string) error {
	existing := ""
	if raw, err := os.ReadFile(hostsPath); err == nil {
		existing = string(raw)
	} else if !os.IsNotExist(err) {
		return err
	}

	lines := strings.Split(strings.ReplaceAll(existing, "\r\n", "\n"), "\n")
	var kept []string
	inManaged := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == hostsBlockBegin {
			inManaged = true
			continue
		}
		if trimmed == hostsBlockEnd {
			inManaged = false
			continue
		}
		if !inManaged {
			kept = append(kept, line)
		}
	}

	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}

	if len(domains) > 0 {
		if len(kept) > 0 {
			kept = append(kept, "")
		}
		kept = append(kept, hostsBlockBegin)
		for _, d := range domains {
			kept = append(kept, "0.0.0.0 "+d)
			kept = append(kept, ":: "+d)
		}
		kept = append(kept, hostsBlockEnd)
	}

	out := strings.Join(kept, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if err := os.MkdirAll(filepath.Dir(hostsPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(hostsPath, []byte(out), 0o644)
}
