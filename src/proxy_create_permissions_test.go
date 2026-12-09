package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
)

func TestCreateHTTPProxyRulePermissions(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDatabase(filepath.Join(dir, "test.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	log, err := logger.NewLogger("test", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)

	originalAgent, originalRequireAuth := authAgent, requireAuth
	t.Cleanup(func() { authAgent, requireAuth = originalAgent, originalRequireAuth })
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not authenticated", http.StatusUnauthorized)
	})
	if err := authAgent.SaveRole(&auth.Role{Name: "operator"}); err != nil {
		t.Fatal(err)
	}
	if err := authAgent.CreateUserAccountFull("operator", "test-password", "", "operator", false); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	authAgent.LoginUserByRequest(login, httptest.NewRequest(http.MethodGet, "/", nil), "operator", false)
	cookies := login.Result().Cookies()

	cases := []struct {
		name        string
		httpProxy   auth.TabPermission
		rules       auth.TabPermission
		endpoint    string
		requireAuth bool
		wantStatus  int
	}{
		{"allowed", auth.TabPermission{Allow: true}, auth.TabPermission{Allow: true}, "host", true, http.StatusOK},
		{"missing rules", auth.TabPermission{Allow: true}, auth.TabPermission{}, "host", true, http.StatusForbidden},
		{"rules read only", auth.TabPermission{Allow: true}, auth.TabPermission{Allow: true, ViewOnly: true}, "host", true, http.StatusForbidden},
		{"missing http proxy", auth.TabPermission{}, auth.TabPermission{Allow: true}, "host", true, http.StatusForbidden},
		{"http proxy read only", auth.TabPermission{Allow: true, ViewOnly: true}, auth.TabPermission{Allow: true}, "host", true, http.StatusForbidden},
		{"default site unchanged", auth.TabPermission{Allow: true}, auth.TabPermission{}, "root", true, http.StatusOK},
		{"no auth mode", auth.TabPermission{}, auth.TabPermission{}, "host", false, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := authAgent.SetUserTabPermissions("operator", map[string]auth.TabPermission{
				auth.PermissionHttpRp: tc.httpProxy,
				auth.PermissionRules:  tc.rules,
			}); err != nil {
				t.Fatal(err)
			}
			requireAuth = tc.requireAuth
			mux := http.NewServeMux()
			router := auth.NewManagedHTTPRouter(auth.RouterOption{AuthAgent: authAgent, RequireAuth: tc.requireAuth, TargetMux: mux})
			if err := router.HandleFunc("/api/proxy/add", ReverseProxyHandleAddEndpoint); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/proxy/add", strings.NewReader(url.Values{"type": {tc.endpoint}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, req)
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			if tc.wantStatus == http.StatusOK && !strings.Contains(recorder.Body.String(), "endpoint not defined") {
				t.Fatalf("request did not reach endpoint validation: %s", recorder.Body.String())
			}
		})
	}
}
