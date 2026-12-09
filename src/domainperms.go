package main

/*
	domainperms.go

	API pro správu oprávnění na konkrétní proxy domény. Admin může u každé
	domény nastavit, kteří uživatelé ji vidí / můžou spravovat. Uživatel pak
	vidí jen domény, které mu admin přiřadil.
*/

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

func RegisterDomainPermissionAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/proxy/domainPermissions", handleDomainPermissions)
}

// requireDomainAccess ověří, že aktuální uživatel smí přistupovat k dané doméně.
// Pokud ne, pošle chybu a vrátí false.
func requireDomainAccess(w http.ResponseWriter, r *http.Request, host string) bool {
	username, err := authAgent.GetUsernameFromRequest(r)
	if err != nil {
		utils.SendErrorResponse(w, "user not logged in")
		return false
	}
	if authAgent.UserCanAccessDomain(username, host) {
		return true
	}
	utils.SendErrorResponse(w, "insufficient permission for this domain")
	return false
}

func requireProxyDomain(parameter string, allowRootType bool, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if requireAuth && !(allowRootType && r.FormValue("type") == "root") {
			host := r.FormValue(parameter)
			if host == "" {
				utils.SendErrorResponse(w, "endpoint not defined")
				return
			}
			if !requireDomainAccess(w, r, host) {
				return
			}
		}
		handler(w, r)
	}
}

func requireUpstreamAccess(method string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if requireAuth {
			var endpoint string
			var err error
			if method == http.MethodGet {
				endpoint, err = utils.GetPara(r, "ep")
			} else {
				endpoint, err = utils.PostPara(r, "ep")
			}
			if err != nil {
				utils.SendErrorResponse(w, "endpoint not defined")
				return
			}
			if !requireDomainAccess(w, r, endpoint) {
				return
			}
		}
		handler(w, r)
	}
}

func requireVdirAccess(method, endpointParameter string, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if requireAuth {
			endpointType, err := utils.PostPara(r, "type")
			if err != nil {
				utils.SendErrorResponse(w, "type not defined")
				return
			}
			if endpointType == "host" {
				endpoint, err := utils.PostPara(r, endpointParameter)
				if err != nil {
					utils.SendErrorResponse(w, "endpoint not defined")
					return
				}
				if !requireDomainAccess(w, r, endpoint) {
					return
				}
			}
		}
		handler(w, r)
	}
}

// handleDomainPermissions - GET vrací seznam uživatelů a kdo má k doméně přístup,
// POST uloží, kteří uživatelé k doméně přístup mají.
func handleDomainPermissions(w http.ResponseWriter, r *http.Request) {
	if !authAgent.IsAdmin(r) {
		utils.SendErrorResponse(w, "insufficient permission")
		return
	}

	if r.Method == http.MethodGet {
		host, err := utils.GetPara(r, "host")
		if err != nil {
			utils.SendErrorResponse(w, "host not defined")
			return
		}

		users := authAgent.ListUserObjects()
		result := []map[string]interface{}{}
		for _, u := range users {
			result = append(result, map[string]interface{}{
				"username":  u.Username,
				"hasAccess": authAgent.UserCanAccessDomain(u.Username, host),
			})
		}
		js, _ := json.Marshal(result)
		utils.SendJSONResponse(w, string(js))
		return
	}

	if r.Method == http.MethodPost {
		host, err := utils.PostPara(r, "host")
		if err != nil {
			utils.SendErrorResponse(w, "host not defined")
			return
		}
		host = strings.TrimSpace(host)

		// comma separated seznam uživatelů, kteří k doméně mají mít přístup
		allowedUsers := map[string]bool{}
		for _, u := range strings.Split(r.FormValue("users"), ",") {
			u = strings.TrimSpace(u)
			if u != "" {
				allowedUsers[u] = true
			}
		}

		// Admin má vždy přístup, takže ho přeskakujeme.
		for _, username := range authAgent.ListUsers() {
			if authAgent.GetUserRole(username) == auth.DefaultRoleName {
				continue
			}
			domains := authAgent.GetUserDomains(username)
			newDomains := addOrRemoveDomain(domains, host, allowedUsers[username])
			_ = authAgent.SetUserDomains(username, newDomains)
		}

		utils.SendOK(w)
		return
	}

	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// HandleUnderAttack zapne / vypne režim "under attack" pro dané domény.
// Když je zapnutý, návštěvníci uvidí interstitial místo cílového webu.
func HandleUnderAttack(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	enable := r.FormValue("enable") == "true" || r.FormValue("enable") == "1"
	message := strings.TrimSpace(r.FormValue("message"))
	if utf8.RuneCountInString(message) > 1000 {
		utils.SendErrorResponse(w, "message must be 1,000 characters or fewer")
		return
	}

	domains := []string{}
	for _, d := range strings.Split(r.FormValue("domains"), ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		utils.SendErrorResponse(w, "no domains given")
		return
	}

	type selectedEndpoint struct {
		domain   string
		endpoint *dynamicproxy.ProxyEndpoint
	}
	selectedEndpoints := make([]selectedEndpoint, 0, len(domains))
	for _, domain := range domains {
		if !requireDomainAccess(w, r, domain) {
			return
		}
		ep, err := dynamicProxyRouter.LoadProxy(domain)
		if err != nil {
			utils.SendErrorResponse(w, "domain not found: "+domain)
			return
		}
		selectedEndpoints = append(selectedEndpoints, selectedEndpoint{domain: domain, endpoint: ep})
	}

	for _, selected := range selectedEndpoints {
		if err := ddosProtectionManager.SetManualUnderAttack(selected.endpoint, enable, message); err != nil {
			utils.SendErrorResponse(w, "failed to save: "+selected.domain)
			return
		}
	}

	utils.SendOK(w)
}

// addOrRemoveDomain přidá / odebere host ze seznamu domén (bez duplicit).
func addOrRemoveDomain(domains []string, host string, add bool) []string {
	out := []string{}
	found := false
	for _, d := range domains {
		if d == host {
			found = true
			if add {
				out = append(out, d)
			}
			continue
		}
		out = append(out, d)
	}
	if add && !found {
		out = append(out, host)
	}
	return out
}
