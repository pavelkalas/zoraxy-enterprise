package main

import (
	"encoding/json"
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

func TestPasswordChangeForDirectorySessions(t *testing.T) {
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
	previousAgent := authAgent
	t.Cleanup(func() { authAgent = previousAgent })
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(http.ResponseWriter, *http.Request) {})
	if err := authAgent.CreateUserAccountFull("alice", "old-password", "", "admin", false); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterAuthAPIs(true, mux)

	for _, tc := range []struct {
		name, realm string
		linked      bool
		allowed     bool
	}{
		{"local account", "local", false, true},
		{"linked directory account", "local", true, false},
		{"directory session after unlink", "directory", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := authAgent.ChangePassword("alice", "old-password"); err != nil {
				t.Fatal(err)
			}
			var link *auth.UserRealmLink
			if tc.linked {
				link = &auth.UserRealmLink{RealmID: "directory", DirectoryUsername: "alice"}
			}
			if err := authAgent.SetUserRealmLink("alice", link); err != nil {
				t.Fatal(err)
			}
			login := httptest.NewRecorder()
			authAgent.LoginUserByRequestInRealm(login, httptest.NewRequest(http.MethodGet, "/", nil), "alice", false, tc.realm)
			cookies := login.Result().Cookies()

			req := httptest.NewRequest(http.MethodGet, "/api/auth/passwordChangeCapability", nil)
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, req)
			var capability struct {
				Allowed bool `json:"allowed"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &capability); err != nil || capability.Allowed != tc.allowed {
				t.Fatalf("capability = %s, error = %v; want allowed=%t", response.Body.String(), err, tc.allowed)
			}

			form := url.Values{"oldPassword": {"old-password"}, "newPassword": {"new-password"}, "confirmPassword": {"new-password"}}
			req = httptest.NewRequest(http.MethodPost, "/api/auth/changePassword", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
			response = httptest.NewRecorder()
			mux.ServeHTTP(response, req)
			passwordChanged, _ := authAgent.ValidateUsernameAndPasswordWithReason("alice", "new-password")
			if passwordChanged != tc.allowed {
				t.Fatalf("password changed = %t, want %t; response: %s", passwordChanged, tc.allowed, response.Body.String())
			}
		})
	}
}
