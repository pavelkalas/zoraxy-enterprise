package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

type proxyQuotas struct {
	HTTP   int `json:"http"`
	Stream int `json:"stream"`
}

var proxyQuotaMu sync.Mutex

func getProxyQuotas(username string) (proxyQuotas, error) {
	var quotas proxyQuotas
	key := "proxyquotas/" + username
	if !authAgent.Database.KeyExists("auth", key) {
		return quotas, nil
	}
	if err := authAgent.Database.Read("auth", key, &quotas); err != nil {
		return quotas, err
	}
	if quotas.HTTP < 0 || quotas.Stream < 0 {
		return quotas, errors.New("invalid stored proxy quota")
	}
	return quotas, nil
}

func checkHTTPProxyQuota(username string, additional int) error {
	if username == "" || additional == 0 {
		return nil
	}
	quotas, err := getProxyQuotas(username)
	if err != nil {
		return err
	}
	if quotas.HTTP == 0 {
		return nil
	}
	count := 0
	dynamicProxyRouter.ProxyEndpoints.Range(func(_, value interface{}) bool {
		if endpoint, ok := value.(*dynamicproxy.ProxyEndpoint); ok && endpoint.CreatedBy == username {
			count++
		}
		return true
	})
	if count+additional > quotas.HTTP {
		return errors.New("HTTP proxy rule quota exceeded")
	}
	return nil
}

func handleUpdateProxyQuotas(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	if !authAgent.UserExists(username) {
		utils.SendErrorResponse(w, "user not found")
		return
	}
	httpLimit, err := strconv.Atoi(r.FormValue("http"))
	if err != nil || httpLimit < 0 {
		utils.SendErrorResponse(w, "HTTP quota must be a non-negative integer")
		return
	}
	streamLimit, err := strconv.Atoi(r.FormValue("stream"))
	if err != nil || streamLimit < 0 {
		utils.SendErrorResponse(w, "stream quota must be a non-negative integer")
		return
	}
	proxyQuotaMu.Lock()
	defer proxyQuotaMu.Unlock()
	if err := authAgent.Database.Write("auth", "proxyquotas/"+username, proxyQuotas{HTTP: httpLimit, Stream: streamLimit}); err != nil {
		utils.SendErrorResponse(w, "unable to save proxy quotas")
		return
	}
	utils.SendOK(w)
}

func handleStreamProxyAdd(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request form", http.StatusBadRequest)
		return
	}
	proxyQuotaMu.Lock()
	defer proxyQuotaMu.Unlock()
	username := ""
	if requireAuth {
		var err error
		username, err = authAgent.GetUsernameFromRequest(r)
		if err != nil || username == "" {
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		quotas, err := getProxyQuotas(username)
		if err != nil {
			utils.SendErrorResponse(w, "unable to read proxy quotas")
			return
		}
		if quotas.Stream > 0 {
			count := 0
			for _, rule := range streamProxyManager.Configs {
				if rule.CreatedBy == username {
					count++
				}
			}
			if count >= quotas.Stream {
				utils.SendErrorResponse(w, "stream proxy rule quota exceeded")
				return
			}
		}
	}
	streamProxyManager.HandleAddProxyConfigForUser(w, r, username)
}

func handleStreamProxyDelete(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request form", http.StatusBadRequest)
		return
	}
	proxyQuotaMu.Lock()
	defer proxyQuotaMu.Unlock()
	streamProxyManager.HandleRemoveProxy(w, r)
}

func withStreamProxyLock(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request form", http.StatusBadRequest)
			return
		}
		proxyQuotaMu.Lock()
		defer proxyQuotaMu.Unlock()
		handler(w, r)
	}
}

func writeUsersWithQuotas(w http.ResponseWriter) {
	users := authAgent.ListUserObjects()
	type userWithQuotas struct {
		auth.UserInfo
		ProxyQuotas proxyQuotas `json:"proxyQuotas"`
	}
	result := make([]userWithQuotas, 0, len(users))
	for _, user := range users {
		quotas, err := getProxyQuotas(user.Username)
		if err != nil {
			utils.SendErrorResponse(w, "unable to read proxy quotas")
			return
		}
		result = append(result, userWithQuotas{UserInfo: user, ProxyQuotas: quotas})
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil && authAgent.Logger != nil {
		authAgent.Logger.PrintAndLog("auth", "Unable to write user list", err)
	}
}
