package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	proxyTransferVersion  = 1
	maxProxyTransferSize  = 10 << 20
	maxProxyTransferRules = 500
)

func sendProxyTransferError(w http.ResponseWriter, message string) {
	data, _ := json.Marshal(map[string]string{"error": message})
	utils.SendJSONResponse(w, string(data))
}

type proxyRuleTransferFile struct {
	Version    int                           `json:"version"`
	ExportedAt string                        `json:"exportedAt,omitempty"`
	Rules      []*dynamicproxy.ProxyEndpoint `json:"rules"`
}

type proxyRuleImportResponse struct {
	RequiresConfirmation bool     `json:"requiresConfirmation,omitempty"`
	Conflicts            []string `json:"conflicts"`
	NewRules             []string `json:"newRules"`
	Imported             []string `json:"imported,omitempty"`
	Warning              string   `json:"warning,omitempty"`
}

func handleProxyRuleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request struct {
		Domains []string `json:"domains"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := decoder.Decode(&request); err != nil {
		sendProxyTransferError(w, "invalid export request")
		return
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		sendProxyTransferError(w, "export request contains trailing data")
		return
	}
	if len(request.Domains) == 0 || len(request.Domains) > maxProxyTransferRules {
		sendProxyTransferError(w, "select between 1 and 500 proxy rules to export")
		return
	}
	username, err := authAgent.GetUsernameFromRequest(r)
	if err != nil {
		sendProxyTransferError(w, "user not logged in")
		return
	}
	seen := map[string]bool{}
	rules := make([]*dynamicproxy.ProxyEndpoint, 0, len(request.Domains))
	for _, domain := range request.Domains {
		domain = strings.TrimSpace(domain)
		key := strings.ToLower(domain)
		if !validProxyHostRule(domain) || seen[key] {
			sendProxyTransferError(w, "invalid or duplicate proxy domain in export request")
			return
		}
		seen[key] = true
		if !authAgent.UserCanAccessDomain(username, domain) {
			sendProxyTransferError(w, "insufficient permission for domain: "+domain)
			return
		}
		endpoint, err := dynamicProxyRouter.LoadProxy(domain)
		if err != nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost {
			sendProxyTransferError(w, "proxy rule not found: "+domain)
			return
		}
		for _, alias := range endpoint.MatchingDomainAlias {
			if !authAgent.UserCanAccessDomain(username, alias) {
				sendProxyTransferError(w, "insufficient permission for hostname alias: "+alias)
				return
			}
		}
		rule := dynamicproxy.CopyEndpoint(endpoint)
		if rule == nil {
			sendProxyTransferError(w, "unable to copy proxy rule: "+domain)
			return
		}
		redactProxyRuleSecrets(rule)
		rules = append(rules, rule)
	}
	setAdminAuditTarget(r, "domains="+strings.Join(request.Domains, ","))
	sort.Slice(rules, func(i, j int) bool {
		return strings.ToLower(rules[i].RootOrMatchingDomain) < strings.ToLower(rules[j].RootOrMatchingDomain)
	})
	transfer := proxyRuleTransferFile{
		Version:    proxyTransferVersion,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Rules:      rules,
	}
	data, err := json.MarshalIndent(transfer, "", "  ")
	if err != nil {
		sendProxyTransferError(w, "unable to encode proxy rules")
		return
	}
	if len(data) > maxProxyTransferSize {
		sendProxyTransferError(w, "selected proxy rules exceed the 10 MB export limit; export a smaller selection")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="zoraxy-proxy-rules.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func redactProxyRuleSecrets(endpoint *dynamicproxy.ProxyEndpoint) {
	if endpoint == nil {
		return
	}
	if endpoint.AuthenticationProvider != nil {
		provider := endpoint.AuthenticationProvider
		provider.LDAPBindPassword = ""
		provider.ForwardAuthURL, _ = stripUpstreamCredentials(provider.ForwardAuthURL)
		for _, credential := range provider.BasicAuthCredentials {
			if credential != nil {
				credential.PasswordHash = ""
			}
		}
	}
	if endpoint.CaptchaConfig != nil {
		endpoint.CaptchaConfig.SecretKey = ""
	}
	endpoint.DDoSNtfyTopic = ""
	redactUpstreamList(endpoint.ActiveOrigins)
	redactUpstreamList(endpoint.InactiveOrigins)
	for _, directory := range endpoint.VirtualDirectories {
		if directory != nil {
			directory.Domain, _ = stripUpstreamCredentials(directory.Domain)
		}
	}
	endpoint.DefaultSiteValue, _ = stripUpstreamCredentials(endpoint.DefaultSiteValue)
	if endpoint.HeaderRewriteRules != nil {
		for _, header := range endpoint.HeaderRewriteRules.UserDefinedHeaders {
			if header != nil && isSensitiveProxyHeader(header.Key) {
				header.Value = ""
			}
		}
	}
}

func handleProxyRuleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxProxyTransferSize))
	if err != nil {
		sendProxyTransferError(w, "proxy rules file is too large or could not be read")
		return
	}
	transfer, err := decodeProxyTransfer(data)
	if err != nil {
		sendProxyTransferError(w, err.Error())
		return
	}
	username, err := authAgent.GetUsernameFromRequest(r)
	if err != nil {
		sendProxyTransferError(w, "user not logged in")
		return
	}
	canManageIngress := authAgent.UserHasPermission(r, auth.PermissionIngress) &&
		!authAgent.UserViewOnly(r, auth.PermissionIngress)
	proxyQuotaMu.Lock()
	defer proxyQuotaMu.Unlock()
	staged, conflicts, newRules, err := prepareImportedProxyRules(username, transfer.Rules, canManageIngress)
	if err != nil {
		sendProxyTransferError(w, err.Error())
		return
	}
	allDomains := append(append([]string{}, conflicts...), newRules...)
	sort.Strings(allDomains)
	setAdminAuditTarget(r, "domains="+strings.Join(allDomains, ","))
	response := proxyRuleImportResponse{
		Conflicts: conflicts,
		NewRules:  newRules,
		Warning:   "Basic Auth hashes, LDAP bind passwords, CAPTCHA secrets, notification topics and embedded upstream credentials are excluded. Existing same-host secrets are kept during overwrite; new rules may need secrets configured.",
	}
	if r.URL.Query().Get("apply") != "1" {
		writeProxyImportResponse(w, response)
		return
	}
	if r.URL.Query().Get("confirmImport") != "true" {
		sendProxyTransferError(w, "explicit import confirmation is required")
		return
	}
	if len(conflicts) > 0 && r.URL.Query().Get("overwriteConfirmed") != "true" {
		response.RequiresConfirmation = true
		writeProxyImportResponse(w, response)
		return
	}
	confirmedConflicts := []string{}
	if rawConfirmed := r.Header.Get("X-Confirmed-Conflicts"); rawConfirmed != "" {
		if err := json.Unmarshal([]byte(rawConfirmed), &confirmedConflicts); err != nil {
			sendProxyTransferError(w, "invalid confirmed conflict list")
			return
		}
	}
	sort.Strings(confirmedConflicts)
	if !equalProxyDomainLists(conflicts, confirmedConflicts) {
		response.RequiresConfirmation = true
		writeProxyImportResponse(w, response)
		return
	}
	additions := make(map[string]int)
	for _, rule := range staged {
		if rule.previous == nil {
			additions[rule.endpoint.CreatedBy]++
		}
	}
	for owner, count := range additions {
		if err := checkHTTPProxyQuota(owner, count); err != nil {
			sendProxyTransferError(w, err.Error())
			return
		}
	}
	if err := applyImportedProxyRules(staged); err != nil {
		sendProxyTransferError(w, err.Error())
		return
	}
	response.Imported = append(append([]string{}, conflicts...), newRules...)
	sort.Strings(response.Imported)
	writeProxyImportResponse(w, response)
}

func decodeProxyTransfer(data []byte) (proxyRuleTransferFile, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var transfer proxyRuleTransferFile
	if err := decoder.Decode(&transfer); err != nil {
		return transfer, errors.New("invalid proxy rules file")
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); err != io.EOF {
		return transfer, errors.New("proxy rules file contains trailing data")
	}
	if transfer.Version != proxyTransferVersion {
		return transfer, fmt.Errorf("unsupported proxy rules version: %d", transfer.Version)
	}
	if len(transfer.Rules) == 0 || len(transfer.Rules) > maxProxyTransferRules {
		return transfer, errors.New("proxy rules file must contain between 1 and 500 rules")
	}
	return transfer, nil
}

type stagedProxyRule struct {
	endpoint   *dynamicproxy.ProxyEndpoint
	prepared   *dynamicproxy.ProxyEndpoint
	previous   *dynamicproxy.ProxyEndpoint
	configPath string
	oldConfig  []byte
	hadConfig  bool
}

func prepareImportedProxyRules(username string, rules []*dynamicproxy.ProxyEndpoint, canManageIngress bool) ([]*stagedProxyRule, []string, []string, error) {
	seen := map[string]bool{}
	staged := make([]*stagedProxyRule, 0, len(rules))
	conflicts := make([]string, 0)
	newRules := make([]string, 0)
	for _, endpoint := range rules {
		if endpoint == nil || endpoint.ProxyType != dynamicproxy.ProxyTypeHost || !validProxyHostRule(endpoint.RootOrMatchingDomain) {
			return nil, nil, nil, errors.New("import contains an invalid or unsupported proxy rule")
		}
		if utf8.RuneCountInString(endpoint.UnderAttackMessage) > 1000 {
			return nil, nil, nil, fmt.Errorf("under-attack message for %s exceeds 1,000 characters", endpoint.RootOrMatchingDomain)
		}
		domain := strings.TrimSpace(endpoint.RootOrMatchingDomain)
		key := strings.ToLower(domain)
		if seen[key] {
			return nil, nil, nil, fmt.Errorf("import contains duplicate proxy rule: %s", domain)
		}
		seen[key] = true
		if !authAgent.UserCanAccessDomain(username, domain) {
			return nil, nil, nil, fmt.Errorf("insufficient permission for domain: %s", domain)
		}
		for _, alias := range endpoint.MatchingDomainAlias {
			if !validProxyHostRule(alias) {
				return nil, nil, nil, fmt.Errorf("invalid hostname alias on proxy rule %s", domain)
			}
			if !authAgent.UserCanAccessDomain(username, alias) {
				return nil, nil, nil, fmt.Errorf("insufficient permission for hostname alias: %s", alias)
			}
		}
		if endpoint.AuthenticationProvider == nil {
			endpoint.AuthenticationProvider = &dynamicproxy.AuthenticationProvider{}
		}
		switch endpoint.AuthenticationProvider.AuthMethod {
		case dynamicproxy.AuthMethodNone, dynamicproxy.AuthMethodBasic, dynamicproxy.AuthMethodForward,
			dynamicproxy.AuthMethodOauth2, dynamicproxy.AuthMethodZorxAuth, dynamicproxy.AuthMethodLDAP:
		default:
			return nil, nil, nil, fmt.Errorf("unsupported authentication method on proxy rule %s", domain)
		}
		path, err := proxyConfigPath(domain, dynamicproxy.ProxyTypeHost)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("invalid proxy rule domain: %s", domain)
		}
		previous, _ := dynamicProxyRouter.LoadProxy(domain)
		oldConfig, readErr := os.ReadFile(path)
		hadConfig := readErr == nil
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("unable to read current proxy rule %s: %w", domain, readErr)
		}
		secretSource := previous
		if secretSource == nil && hadConfig {
			secretSource, err = decodeProxyEndpoint(oldConfig)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("unable to read current proxy rule %s: %w", domain, err)
			}
		}
		if secretSource != nil {
			endpoint.CreatedBy = secretSource.CreatedBy
			if !canManageIngress && proxyRuleListeningPortsChanged(endpoint, secretSource) {
				return nil, nil, nil, fmt.Errorf("insufficient ingress permission to change listening ports for proxy rule %s", domain)
			}
			preserveProxyRuleSecrets(endpoint, secretSource)
		} else {
			endpoint.CreatedBy = username
			if !canManageIngress && proxyRuleListeningPortsChanged(endpoint, nil) {
				return nil, nil, nil, fmt.Errorf("insufficient ingress permission to set listening ports for proxy rule %s", domain)
			}
		}
		if previous != nil || hadConfig {
			conflicts = append(conflicts, domain)
		} else {
			newRules = append(newRules, domain)
		}
		if endpoint.AuthenticationProvider.AuthMethod == dynamicproxy.AuthMethodLDAP &&
			endpoint.AuthenticationProvider.LDAPRealmID != "" {
			if authRealms == nil {
				return nil, nil, nil, errors.New("LDAP realm store is unavailable")
			}
			if _, err := authRealms.get(endpoint.AuthenticationProvider.LDAPRealmID); err != nil {
				return nil, nil, nil, fmt.Errorf("LDAP realm %q used by %s is not configured", endpoint.AuthenticationProvider.LDAPRealmID, domain)
			}
		}
		staged = append(staged, &stagedProxyRule{
			endpoint:   endpoint,
			previous:   previous,
			configPath: path,
			oldConfig:  oldConfig,
			hadConfig:  hadConfig,
		})
	}
	sort.Strings(conflicts)
	sort.Strings(newRules)
	return staged, conflicts, newRules, nil
}

func preserveProxyRuleSecrets(incoming, previous *dynamicproxy.ProxyEndpoint) {
	if incoming == nil || previous == nil {
		return
	}
	if incoming.AuthenticationProvider != nil && previous.AuthenticationProvider != nil {
		incomingProvider := incoming.AuthenticationProvider
		previousProvider := previous.AuthenticationProvider
		if incomingProvider.LDAPBindPassword == "" &&
			incomingProvider.AuthMethod == dynamicproxy.AuthMethodLDAP &&
			previousProvider.AuthMethod == dynamicproxy.AuthMethodLDAP &&
			incomingProvider.LDAPRealmID == previousProvider.LDAPRealmID &&
			incomingProvider.LDAPServerURL == previousProvider.LDAPServerURL &&
			incomingProvider.LDAPBindDN == previousProvider.LDAPBindDN {
			incomingProvider.LDAPBindPassword = previousProvider.LDAPBindPassword
		}
		normalizedForwardAuth, _ := stripUpstreamCredentials(previousProvider.ForwardAuthURL)
		if incomingProvider.ForwardAuthURL == normalizedForwardAuth {
			incomingProvider.ForwardAuthURL = previousProvider.ForwardAuthURL
		}
		previousCredentials := map[string]string{}
		for _, credential := range previousProvider.BasicAuthCredentials {
			if credential != nil {
				previousCredentials[credential.Username] = credential.PasswordHash
			}
		}
		for _, credential := range incomingProvider.BasicAuthCredentials {
			if credential != nil && credential.PasswordHash == "" {
				credential.PasswordHash = previousCredentials[credential.Username]
			}
		}
	}
	if incoming.CaptchaConfig != nil && previous.CaptchaConfig != nil && incoming.CaptchaConfig.SecretKey == "" {
		incoming.CaptchaConfig.SecretKey = previous.CaptchaConfig.SecretKey
	}
	if incoming.DDoSNtfyTopic == "" {
		incoming.DDoSNtfyTopic = previous.DDoSNtfyTopic
	}
	preserveUpstreamCredentials(incoming.ActiveOrigins, previous.ActiveOrigins)
	preserveUpstreamCredentials(incoming.InactiveOrigins, previous.InactiveOrigins)
	preserveVirtualDirectoryCredentials(incoming.VirtualDirectories, previous.VirtualDirectories)
	normalizedDefaultSiteValue, _ := stripUpstreamCredentials(previous.DefaultSiteValue)
	if incoming.DefaultSiteValue == normalizedDefaultSiteValue {
		incoming.DefaultSiteValue = previous.DefaultSiteValue
	}
	if incoming.HeaderRewriteRules != nil && previous.HeaderRewriteRules != nil {
		previousHeaders := map[string]string{}
		for _, header := range previous.HeaderRewriteRules.UserDefinedHeaders {
			if header != nil && isSensitiveProxyHeader(header.Key) {
				previousHeaders[fmt.Sprintf("%d|%s", header.Direction, strings.ToLower(header.Key))] = header.Value
			}
		}
		for _, header := range incoming.HeaderRewriteRules.UserDefinedHeaders {
			if header != nil && isSensitiveProxyHeader(header.Key) && header.Value == "" {
				header.Value = previousHeaders[fmt.Sprintf("%d|%s", header.Direction, strings.ToLower(header.Key))]
			}
		}
	}
}

func preserveVirtualDirectoryCredentials(incoming, previous []*dynamicproxy.VirtualDirectoryEndpoint) {
	credentials := map[string]string{}
	for _, directory := range previous {
		if directory == nil {
			continue
		}
		normalized, userInfo := stripUpstreamCredentials(directory.Domain)
		if userInfo != nil {
			credentials[directory.MatchingPath+"|"+normalized] = directory.Domain
		}
	}
	for _, directory := range incoming {
		if directory == nil {
			continue
		}
		normalized, userInfo := stripUpstreamCredentials(directory.Domain)
		if userInfo == nil {
			if origin, ok := credentials[directory.MatchingPath+"|"+normalized]; ok {
				directory.Domain = origin
			}
		}
	}
}

func redactUpstreamList(upstreams []*loadbalance.Upstream) {
	for _, upstream := range upstreams {
		if upstream == nil {
			continue
		}
		redacted, _ := stripUpstreamCredentials(upstream.OriginIpOrDomain)
		upstream.OriginIpOrDomain = redacted
	}
}

func proxyRuleListeningPortsChanged(incoming, previous *dynamicproxy.ProxyEndpoint) bool {
	if incoming == nil {
		return false
	}
	if previous == nil {
		return len(incoming.ListeningPorts) > 0
	}
	if len(incoming.ListeningPorts) != len(previous.ListeningPorts) {
		return true
	}
	ports := make(map[string]int, len(previous.ListeningPorts))
	for _, port := range previous.ListeningPorts {
		ports[strings.ToLower(port)]++
	}
	for _, port := range incoming.ListeningPorts {
		key := strings.ToLower(port)
		if ports[key] == 0 {
			return true
		}
		ports[key]--
	}
	return false
}

func preserveUpstreamCredentials(incoming, previous []*loadbalance.Upstream) {
	credentials := map[string]*url.Userinfo{}
	for _, upstream := range previous {
		if upstream == nil {
			continue
		}
		normalized, userInfo := stripUpstreamCredentials(upstream.OriginIpOrDomain)
		if userInfo != nil {
			credentials[normalized] = userInfo
		}
	}
	for _, upstream := range incoming {
		if upstream == nil {
			continue
		}
		normalized, incomingUserInfo := stripUpstreamCredentials(upstream.OriginIpOrDomain)
		if incomingUserInfo == nil {
			if userInfo := credentials[normalized]; userInfo != nil {
				upstream.OriginIpOrDomain = addUpstreamCredentials(normalized, userInfo)
			}
		}
	}
}

func stripUpstreamCredentials(origin string) (string, *url.Userinfo) {
	hasScheme := strings.Contains(origin, "://")
	candidate := origin
	if !hasScheme {
		candidate = "//" + origin
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.User == nil {
		return origin, nil
	}
	userInfo := parsed.User
	parsed.User = nil
	normalized := parsed.String()
	if !hasScheme {
		normalized = strings.TrimPrefix(normalized, "//")
	}
	return normalized, userInfo
}

func addUpstreamCredentials(origin string, userInfo *url.Userinfo) string {
	hasScheme := strings.Contains(origin, "://")
	candidate := origin
	if !hasScheme {
		candidate = "//" + origin
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return origin
	}
	parsed.User = userInfo
	result := parsed.String()
	if !hasScheme {
		result = strings.TrimPrefix(result, "//")
	}
	return result
}

func isSensitiveProxyHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token":
		return true
	default:
		return false
	}
}

func applyImportedProxyRules(rules []*stagedProxyRule) error {
	for _, rule := range rules {
		prepared, err := dynamicProxyRouter.PrepareProxyRoute(rule.endpoint)
		if err != nil {
			return fmt.Errorf("unable to prepare proxy rule %s: %w", rule.endpoint.RootOrMatchingDomain, err)
		}
		rule.prepared = prepared
	}

	applied := make([]*stagedProxyRule, 0, len(rules))
	for _, rule := range rules {
		if rule.previous != nil {
			rule.previous.Remove()
		}
		if err := dynamicProxyRouter.AddProxyRouteToRuntime(rule.prepared); err != nil {
			rollbackImportedProxyRules(applied)
			if rule.previous != nil {
				rule.previous.UpdateToRuntime()
			}
			return fmt.Errorf("unable to activate imported proxy rule %s: %w", rule.endpoint.RootOrMatchingDomain, err)
		}
		if err := SaveReverseProxyConfig(rule.prepared); err != nil {
			rule.prepared.Remove()
			if rule.previous != nil {
				rule.previous.UpdateToRuntime()
			}
			rollbackImportedProxyRules(applied)
			return fmt.Errorf("unable to save imported proxy rule %s: %w", rule.endpoint.RootOrMatchingDomain, err)
		}
		applied = append(applied, rule)
		if ddosProtectionManager != nil {
			ddosProtectionManager.RemoveDomain(rule.endpoint.RootOrMatchingDomain)
			ddosProtectionManager.ResumeAutoUnblock(rule.prepared)
		}
	}
	if loadBalancer != nil {
		loadBalancer.ResetSessions()
	}
	dynamicProxyRouter.UpdateSecondaryListeners()
	UpdateUptimeMonitorTargets()
	return nil
}

func rollbackImportedProxyRules(applied []*stagedProxyRule) {
	for i := len(applied) - 1; i >= 0; i-- {
		rule := applied[i]
		rule.prepared.Remove()
		if rule.previous != nil {
			rule.previous.UpdateToRuntime()
		}
		if ddosProtectionManager != nil {
			ddosProtectionManager.RemoveDomain(rule.endpoint.RootOrMatchingDomain)
			if rule.previous != nil {
				ddosProtectionManager.ResumeAutoUnblock(rule.previous)
			}
		}
		if rule.hadConfig {
			if err := writeProxyConfigAtomically(rule.configPath, rule.oldConfig); err != nil && SystemWideLogger != nil {
				SystemWideLogger.PrintAndLog("proxy-import", "Unable to restore previous proxy config "+rule.endpoint.RootOrMatchingDomain, err)
			}
		} else if err := os.Remove(rule.configPath); err != nil && !errors.Is(err, os.ErrNotExist) && SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("proxy-import", "Unable to remove partially imported proxy config "+rule.endpoint.RootOrMatchingDomain, err)
		}
	}
}

func validProxyHostRule(host string) bool {
	if host == "" || len(host) > 253 || strings.TrimSpace(host) != host || strings.ContainsAny(host, `/\?#:@`) {
		return false
	}
	if strings.HasPrefix(host, "*.") {
		host = host[2:]
	} else if strings.Contains(host, "*") {
		return false
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < 'A' || character > 'Z') &&
				(character < '0' || character > '9') &&
				character != '-' && character != '_' {
				return false
			}
		}
	}
	return true
}

func equalProxyDomainLists(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !strings.EqualFold(left[i], right[i]) {
			return false
		}
	}
	return true
}

func writeProxyImportResponse(w http.ResponseWriter, response proxyRuleImportResponse) {
	js, err := json.Marshal(response)
	if err != nil {
		sendProxyTransferError(w, "unable to encode import preview")
		return
	}
	utils.SendJSONResponse(w, string(js))
}
