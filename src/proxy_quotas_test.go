package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/streamproxy"
)

func TestHTTPProxyQuota(t *testing.T) {
	db, err := database.NewDatabase(filepath.Join(t.TempDir(), "test.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := db.NewTable("auth"); err != nil {
		t.Fatal(err)
	}
	oldAgent, oldRouter := authAgent, dynamicProxyRouter
	t.Cleanup(func() { authAgent, dynamicProxyRouter = oldAgent, oldRouter })
	authAgent = &auth.AuthAgent{Database: db}
	dynamicProxyRouter = &dynamicproxy.Router{ProxyEndpoints: &sync.Map{}}
	dynamicProxyRouter.ProxyEndpoints.Store("legacy", &dynamicproxy.ProxyEndpoint{})
	dynamicProxyRouter.ProxyEndpoints.Store("other", &dynamicproxy.ProxyEndpoint{CreatedBy: "other"})

	if err := checkHTTPProxyQuota("alice", 100); err != nil {
		t.Fatalf("default quota should be unlimited: %v", err)
	}
	if err := db.Write("auth", "proxyquotas/alice", proxyQuotas{HTTP: 2}); err != nil {
		t.Fatal(err)
	}
	if err := checkHTTPProxyQuota("alice", 2); err != nil {
		t.Fatalf("creation up to the quota should succeed: %v", err)
	}
	dynamicProxyRouter.ProxyEndpoints.Store("alice", &dynamicproxy.ProxyEndpoint{CreatedBy: "alice"})
	if err := checkHTTPProxyQuota("alice", 2); err == nil {
		t.Fatal("creation above the quota should fail")
	}
	dynamicProxyRouter.ProxyEndpoints.Delete("alice")
	if err := checkHTTPProxyQuota("alice", 2); err != nil {
		t.Fatalf("deleting an owned rule should free quota: %v", err)
	}
	if err := checkHTTPProxyQuota("other", 100); err != nil {
		t.Fatalf("another user's quota should be independent: %v", err)
	}
}

func TestStreamQuotaConcurrentCreation(t *testing.T) {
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
	oldAgent, oldManager, oldRequireAuth := authAgent, streamProxyManager, requireAuth
	t.Cleanup(func() { authAgent, streamProxyManager, requireAuth = oldAgent, oldManager, oldRequireAuth })
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(http.ResponseWriter, *http.Request) {})
	if err := authAgent.CreateUserAccountFull("alice", "test-password", "", auth.DefaultRoleName, false); err != nil {
		t.Fatal(err)
	}
	if err := db.Write("auth", "proxyquotas/alice", proxyQuotas{Stream: 1}); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	authAgent.LoginUserByRequest(login, httptest.NewRequest(http.MethodGet, "/", nil), "alice", false)
	cookies := login.Result().Cookies()
	streamProxyManager = &streamproxy.Manager{Options: &streamproxy.Options{ConfigStore: dir}}
	requireAuth = true
	var workers sync.WaitGroup
	for i := 0; i < 12; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			form := url.Values{"name": {"test"}, "listenAddr": {":1000"}, "proxyAddr": {"localhost:2000"}}
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, cookie := range cookies {
				request.AddCookie(cookie)
			}
			handleStreamProxyAdd(httptest.NewRecorder(), request)
		}()
	}
	workers.Wait()
	if len(streamProxyManager.Configs) != 1 || streamProxyManager.Configs[0].CreatedBy != "alice" {
		t.Fatalf("concurrent requests exceeded quota or lost owner: %+v", streamProxyManager.Configs)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.config"))
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected saved stream rules: %v, %v", files, err)
	}
	if _, err := os.Stat(files[0]); err != nil {
		t.Fatal(err)
	}
}

func TestImportedRulesCannotForgeOwner(t *testing.T) {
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
	oldAgent, oldRouter, oldDir := authAgent, dynamicProxyRouter, CONF_HTTP_PROXY
	t.Cleanup(func() { authAgent, dynamicProxyRouter, CONF_HTTP_PROXY = oldAgent, oldRouter, oldDir })
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(http.ResponseWriter, *http.Request) {})
	if err := authAgent.CreateUserAccountFull("admin", "test-password", "", auth.DefaultRoleName, false); err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = &dynamicproxy.Router{ProxyEndpoints: &sync.Map{}}
	CONF_HTTP_PROXY = dir
	dynamicProxyRouter.ProxyEndpoints.Store("existing.example", &dynamicproxy.ProxyEndpoint{
		ProxyType: dynamicproxy.ProxyTypeHost, RootOrMatchingDomain: "existing.example", CreatedBy: "alice",
	})
	rules := []*dynamicproxy.ProxyEndpoint{
		{ProxyType: dynamicproxy.ProxyTypeHost, RootOrMatchingDomain: "existing.example", CreatedBy: "forged"},
		{ProxyType: dynamicproxy.ProxyTypeHost, RootOrMatchingDomain: "new.example", CreatedBy: "forged"},
	}
	staged, _, _, err := prepareImportedProxyRules("admin", rules, true)
	if err != nil {
		t.Fatal(err)
	}
	if staged[0].endpoint.CreatedBy != "alice" || staged[1].endpoint.CreatedBy != "admin" {
		t.Fatalf("import accepted forged owners: %q, %q", staged[0].endpoint.CreatedBy, staged[1].endpoint.CreatedBy)
	}
}
