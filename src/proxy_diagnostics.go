package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
)

type proxyDiagnostic struct {
	Steps    []string `json:"steps"`
	Warnings []string `json:"warnings"`
}

func diagnosticTarget(value string) string {
	if !strings.Contains(value, "://") {
		value = "//" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return "(invalid target)"
	}
	return parsed.Host
}

func describeHostRoute(endpoint *dynamicproxy.ProxyEndpoint, requestURI string, showVdir bool) []string {
	if endpoint == nil || endpoint.Disabled {
		return []string{"No active host rule matched. The default site may handle the request."}
	}
	steps := []string{"Host rule: " + endpoint.RootOrMatchingDomain, "Access controls, attack protection, authentication and plugins"}
	directory := endpoint.GetVirtualDirectoryHandlerFromRequestURI(requestURI)
	if directory != nil && !directory.Disabled {
		if showVdir {
			steps = append(steps, "Virtual directory: "+directory.MatchingPath, "Configured target: "+diagnosticTarget(directory.Domain))
		} else {
			steps = append(steps, "A virtual directory may handle the request (details require permission).")
		}
		return steps
	}
	if !strings.HasSuffix(requestURI, "/") {
		directory = endpoint.GetVirtualDirectoryHandlerFromRequestURI(requestURI + "/")
		if directory != nil && !directory.Disabled {
			return append(steps, "A trailing-slash redirect may be returned.")
		}
	}
	targets := make([]string, 0, len(endpoint.ActiveOrigins))
	for _, origin := range endpoint.ActiveOrigins {
		if origin != nil {
			targets = append(targets, diagnosticTarget(origin.OriginIpOrDomain))
		}
	}
	if len(targets) > 0 {
		steps = append(steps, "Possible upstreams: "+strings.Join(targets, ", "))
	}
	return append(steps, "The load balancer selects an upstream; a configured fallback may be used.")
}

func handleProxyDiagnostic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw := r.URL.Query().Get("url")
	if len(raw) > 8192 {
		http.Error(w, "URL is too long", http.StatusBadRequest)
		return
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || strings.Contains(parsed.Hostname(), ":") {
		http.Error(w, "enter a valid HTTP or HTTPS URL without credentials or an IPv6 host", http.StatusBadRequest)
		return
	}
	endpoint := dynamicProxyRouter.GetProxyEndpointFromHostname(parsed.Hostname())
	if requireAuth {
		username, err := authAgent.GetUsernameFromRequest(r)
		if err != nil || username == "" {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if endpoint != nil && !authAgent.UserCanAccessDomain(username, endpoint.RootOrMatchingDomain) {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
	}
	path := parsed.RequestURI()
	if path == "" {
		path = "/"
	}
	showVdir := !requireAuth || authAgent.UserHasPermission(r, auth.PermissionVdir)
	result := proxyDiagnostic{
		Steps: append([]string{"Browser request", "Zoraxy HTTP listener", "Special routes and redirects take priority"}, describeHostRoute(endpoint, path, showVdir)...),
		Warnings: []string{
			"Conditional simulation only: special routes and redirects are not evaluated and may handle the request first.",
			"Access policies, plugins, upstream health, load balancing, sticky sessions and network or TLS failures may change the result. No request was sent.",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(result); err != nil && authAgent.Logger != nil {
		authAgent.Logger.PrintAndLog("proxy", "Unable to write routing diagnostic", err)
	}
}
