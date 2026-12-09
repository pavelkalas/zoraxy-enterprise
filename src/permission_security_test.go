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

	"imuslab.com/zoraxy/mod/acme"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/tlscert"
)

func TestManagementPermissionBoundaries(t *testing.T) {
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
	oldAgent, oldAuth, oldRouter, oldCerts := authAgent, requireAuth, dynamicProxyRouter, tlsCertManager
	t.Cleanup(func() {
		authAgent, requireAuth, dynamicProxyRouter, tlsCertManager = oldAgent, oldAuth, oldRouter, oldCerts
	})
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not authenticated", http.StatusUnauthorized)
	})
	if err := authAgent.SaveRole(&auth.Role{Name: "operator"}); err != nil {
		t.Fatal(err)
	}
	for _, user := range []struct{ name, role string }{{"admin", "admin"}, {"operator", "operator"}} {
		if err := authAgent.CreateUserAccountFull(user.name, "test-password", "", user.role, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := authAgent.SetUserDomains("operator", []string{"allowed.example"}); err != nil {
		t.Fatal(err)
	}
	login := func(username string) []*http.Cookie {
		recorder := httptest.NewRecorder()
		authAgent.LoginUserByRequest(recorder, httptest.NewRequest(http.MethodGet, "/", nil), username, false)
		return recorder.Result().Cookies()
	}
	adminCookies, operatorCookies := login("admin"), login("operator")

	makeRequest := func(mux *http.ServeMux, method, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, req)
		return recorder
	}
	newMux := func(authEnabled bool) *http.ServeMux {
		requireAuth = authEnabled
		mux := http.NewServeMux()
		router := auth.NewManagedHTTPRouter(auth.RouterOption{AuthAgent: authAgent, RequireAuth: authEnabled, TargetMux: mux})
		RegisterUserManagementAPIs(router)
		RegisterAccessRuleAPIs(router)
		RegisterHTTPProxyAPIs(router)
		RegisterTLSAPIs(router)
		renewer := &acme.AutoRenewer{AcmeHandler: &acme.ACMEHandler{Database: db}}
		router.HandleMutation("/api/acme/autoRenew/setEAB", renewer.HanldeSetEAB)
		return mux
	}

	tlsCertManager = &tlscert.Manager{CertStore: dir}
	for _, domain := range []string{"allowed.example", "other.example"} {
		for _, ext := range []string{".pem", ".key"} {
			if err := os.WriteFile(filepath.Join(dir, domain+ext), []byte("test"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	dynamicProxyRouter = &dynamicproxy.Router{Option: &dynamicproxy.RouterOption{}, ProxyEndpoints: &sync.Map{}, Root: &dynamicproxy.ProxyEndpoint{}}
	for _, domain := range []string{"allowed.example", "other.example"} {
		dynamicProxyRouter.ProxyEndpoints.Store(domain, &dynamicproxy.ProxyEndpoint{
			RootOrMatchingDomain: domain,
			MatchingDomainAlias:  []string{"alias." + domain},
			AuthenticationProvider: &dynamicproxy.AuthenticationProvider{
				AuthMethod:           dynamicproxy.AuthMethodForward,
				BasicAuthCredentials: []*dynamicproxy.BasicAuthCredentials{{Username: domain}},
			},
			VirtualDirectories: []*dynamicproxy.VirtualDirectoryEndpoint{{MatchingPath: "/auth", Domain: "existing-target"}},
		})
	}

	mux := newMux(true)
	for _, viewOnly := range []bool{false, true} {
		if err := authAgent.SetUserTabPermissions("operator", map[string]auth.TabPermission{
			auth.PermissionUsers:   {Allow: true, ViewOnly: viewOnly},
			auth.PermissionHttpRp:  {Allow: true},
			auth.PermissionCert:    {Allow: true},
			auth.PermissionVdir:    {Allow: true},
			auth.PermissionAccess:  {Allow: true},
			auth.PermissionIngress: {Allow: true},
		}); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/api/users/create", "/api/users/update", "/api/users/delete", "/api/users/roles/create", "/api/users/roles/update", "/api/users/roles/delete"} {
			response := makeRequest(mux, http.MethodGet, path+"?username=attacker&password=secret&role=admin", nil, operatorCookies)
			if response.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET %s (viewOnly=%t): status %d, body %s", path, viewOnly, response.Code, response.Body.String())
			}
			response = makeRequest(mux, http.MethodPost, path, url.Values{"username": {"operator"}, "role": {"admin"}, "password": {"secret"}}, operatorCookies)
			if response.Code != http.StatusForbidden {
				t.Errorf("POST %s (viewOnly=%t): status %d, body %s", path, viewOnly, response.Code, response.Body.String())
			}
		}
		if authAgent.UserExists("attacker") || authAgent.GetUserRole("operator") != "operator" {
			t.Fatal("non-admin was able to create or promote an administrator")
		}
	}
	response := makeRequest(mux, http.MethodPost, "/api/users/update", url.Values{"username": {"operator"}, "role": {"admin"}}, adminCookies)
	if response.Code != http.StatusOK || authAgent.GetUserRole("operator") != "admin" {
		t.Fatalf("admin update failed: %d %s", response.Code, response.Body.String())
	}
	if err := authAgent.SetUserRole("operator", "operator"); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		path, want string
	}{
		{"/api/proxy/updateCredentials?ep=allowed.example", "allowed.example"},
		{"/api/proxy/updateCredentials?ep=other.example", "insufficient permission"},
		{"/api/proxy/upstream/list?ep=other.example", "insufficient permission"},
		{"/api/proxy/vdir/list?type=host&ep=allowed.example", "existing-target"},
		{"/api/proxy/vdir/list?type=host&ep=other.example", "insufficient permission"},
		{"/api/proxy/header/list?type=host&domain=other.example", "insufficient permission"},
		{"/api/proxy/auth/exceptions/list?ep=other.example", "insufficient permission"},
		{"/api/proxy/listeningPorts/get?domain=other.example", "insufficient permission"},
		{"/api/cert/download?seek=true&certname=allowed.example", "OK"},
		{"/api/cert/download?seek=true&certname=other.example", "insufficient permission"},
		{"/api/cert/download?seek=true&certname=../other.example", "insufficient permission"},
		{"/api/cert/resolve?domain=alias.other.example", "insufficient permission"},
	} {
		response := makeRequest(mux, http.MethodGet, tc.path, nil, operatorCookies)
		if !strings.Contains(response.Body.String(), tc.want) {
			t.Errorf("GET %s: got %s, want %s", tc.path, response.Body.String(), tc.want)
		}
	}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/updateCredentials", url.Values{"ep": {"other.example"}, "creds": {"[]"}}, operatorCookies)
	if !strings.Contains(response.Body.String(), "insufficient permission") {
		t.Fatalf("cross-domain credential update: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodGet, "/api/proxy/toggle?ep=other.example&enable=false", nil, operatorCookies)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET proxy toggle: %d %s", response.Code, response.Body.String())
	}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/toggle", url.Values{"ep": {"other.example"}, "enable": {"false"}}, operatorCookies)
	if !strings.Contains(response.Body.String(), "insufficient permission") {
		t.Fatalf("cross-domain proxy toggle: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodGet, "/api/proxy/upstream/add?ep=allowed.example&origin=example.com", nil, operatorCookies)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET upstream add: %d %s", response.Code, response.Body.String())
	}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/upstream/add", url.Values{"ep": {"other.example"}, "origin": {"example.com"}}, operatorCookies)
	if !strings.Contains(response.Body.String(), "insufficient permission") {
		t.Fatalf("cross-domain upstream add: %s", response.Body.String())
	}
	for _, tc := range []struct {
		path, field string
	}{
		{"/api/proxy/setAlias", "ep"},
		{"/api/proxy/setTags", "rootname"},
		{"/api/proxy/setHostname", "oldHostname"},
		{"/api/proxy/header/add", "domain"},
		{"/api/access/attach", "host"},
		{"/api/cert/delete", "domain"},
		{"/api/cert/setDefault", "certname"},
		{"/api/cert/selfsign", "cn"},
	} {
		response = makeRequest(mux, http.MethodPost, tc.path, url.Values{tc.field: {"other.example"}}, operatorCookies)
		if !strings.Contains(response.Body.String(), "insufficient permission") {
			t.Errorf("cross-domain %s: %s", tc.path, response.Body.String())
		}
		response = makeRequest(mux, http.MethodPost, "/api/cert/upload?domain=other.example&ktype=pri", nil, operatorCookies)
		if !strings.Contains(response.Body.String(), "insufficient permission") {
			t.Fatalf("cross-domain certificate upload: %s", response.Body.String())
		}
		response = makeRequest(mux, http.MethodPost, "/api/cert/setPreferredCertificate", url.Values{"domain": {"alias.other.example"}, "certname": {"allowed.example"}}, operatorCookies)
		if !strings.Contains(response.Body.String(), "insufficient permission") {
			t.Fatalf("cross-domain preferred certificate: %s", response.Body.String())
		}
	}
	response = makeRequest(mux, http.MethodGet, "/api/cert/selfsign?cn=other.example", nil, operatorCookies)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET self-sign: %d %s", response.Code, response.Body.String())
	}

	for _, tc := range []struct {
		path, field string
	}{
		{"/api/proxy/vdir/add", "endpoint"},
		{"/api/proxy/vdir/del", "path"},
		{"/api/proxy/vdir/edit", "path"},
	} {
		response = makeRequest(mux, http.MethodGet, tc.path+"?type=host&"+tc.field+"=other.example", nil, operatorCookies)
		if response.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d %s", tc.path, response.Code, response.Body.String())
		}
		response = makeRequest(mux, http.MethodPost, tc.path, url.Values{"type": {"host"}, tc.field: {"other.example"}}, operatorCookies)
		if !strings.Contains(response.Body.String(), "insufficient permission") {
			t.Errorf("cross-domain %s: %s", tc.path, response.Body.String())
		}
	}
	bulk := url.Values{"action": {"add"}, "path": {"/auth"}, "domain": {"new-target"}}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/vdir/bulkForwardAuth", bulk, operatorCookies)
	if !strings.Contains(response.Body.String(), "allowed.example") || strings.Contains(response.Body.String(), "other.example") {
		t.Fatalf("bulk vdir included forbidden hosts: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/vdir/bulkForwardAuth", bulk, adminCookies)
	if !strings.Contains(response.Body.String(), "allowed.example") || !strings.Contains(response.Body.String(), "other.example") {
		t.Fatalf("admin bulk vdir omitted hosts: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodGet, "/api/proxy/vdir/bulkForwardAuth?action=add&path=/auth&domain=new-target", nil, operatorCookies)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET bulk vdir: %d %s", response.Code, response.Body.String())
	}
	if err := authAgent.SetUserTabPermissions("operator", map[string]auth.TabPermission{
		auth.PermissionAccess:     {Allow: true, ViewOnly: true},
		auth.PermissionTrustProxy: {Allow: true, ViewOnly: true},
		auth.PermissionAcme:       {Allow: true, ViewOnly: true},
		auth.PermissionVdir:       {Allow: true, ViewOnly: true},
		auth.PermissionIngress:    {Allow: true, ViewOnly: true},
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/access/create?name=changed",
		"/api/trustedproxy/reset",
		"/api/blacklist/enable?enable=true",
		"/api/whitelist/enable?enable=true",
		"/api/acme/autoRenew/setEAB?kid=x&hmacEncoded=y&acmeDirectoryURL=z",
		"/api/proxy/vdir/add?type=host&endpoint=allowed.example&path=/x&domain=target",
	} {
		response = makeRequest(mux, http.MethodGet, path, nil, operatorCookies)
		if response.Code != http.StatusMethodNotAllowed {
			t.Errorf("read-only GET %s: %d %s", path, response.Code, response.Body.String())
		}
		for _, path := range []string{"/api/proxy/developmentMode?enable=true", "/api/proxy/proxyProtocol?enable=true"} {
			response = makeRequest(mux, http.MethodGet, path, nil, operatorCookies)
			if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != "false" {
				t.Errorf("read-only setting GET %s: %d %s", path, response.Code, response.Body.String())
			}
		}
		if dynamicProxyRouter.Option.NoCache || dynamicProxyRouter.Option.UseProxyProtocol {
			t.Fatal("GET modified global proxy settings")
		}
	}
	eabForm := url.Values{"kid": {"test-kid"}, "hmacEncoded": {"test-hmac"}, "acmeDirectoryURL": {"test-directory"}}
	response = makeRequest(mux, http.MethodPost, "/api/acme/autoRenew/setEAB", eabForm, operatorCookies)
	if response.Code != http.StatusForbidden {
		t.Fatalf("read-only EAB update: %d %s", response.Code, response.Body.String())
	}
	response = makeRequest(mux, http.MethodPost, "/api/acme/autoRenew/setEAB", eabForm, adminCookies)
	var storedHMAC string
	if err := db.Read("acme", "test-directory_hmacEncoded", &storedHMAC); err != nil || storedHMAC != "test-hmac" {
		t.Fatalf("admin EAB update: %d %s, stored=%q, err=%v", response.Code, response.Body.String(), storedHMAC, err)
	}
	allowedRead := false
	reader := requirePostForParameter("enable", func(w http.ResponseWriter, r *http.Request) {
		allowedRead = true
	})
	reader(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/?id=one", nil))
	if !allowedRead {
		t.Fatal("read-only request to mixed endpoint was blocked")
	}
	allowedRead = false
	domainReader := requireProxyDomain("domain", true, func(w http.ResponseWriter, r *http.Request) {
		allowedRead = true
	})
	request := httptest.NewRequest(http.MethodGet, "/?domain=allowed.example", nil)
	for _, cookie := range operatorCookies {
		request.AddCookie(cookie)
	}
	domainReader(httptest.NewRecorder(), request)
	if !allowedRead {
		t.Fatal("assigned domain was blocked")
	}
	allowedRead = false
	request = httptest.NewRequest(http.MethodGet, "/?type=root&domain=other.example", nil)
	for _, cookie := range operatorCookies {
		request.AddCookie(cookie)
	}
	domainReader(httptest.NewRecorder(), request)
	if !allowedRead {
		t.Fatal("default-site header listing was blocked")
	}

	mux = newMux(false)
	response = makeRequest(mux, http.MethodGet, "/api/cert/download?seek=true&certname=other.example", nil, nil)
	if !strings.Contains(response.Body.String(), "OK") {
		t.Fatalf("no-auth certificate download: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodGet, "/api/proxy/updateCredentials?ep=other.example", nil, nil)
	if !strings.Contains(response.Body.String(), "other.example") {
		t.Fatalf("no-auth credential list: %s", response.Body.String())
	}
	response = makeRequest(mux, http.MethodPost, "/api/proxy/vdir/bulkForwardAuth", bulk, nil)
	if !strings.Contains(response.Body.String(), "other.example") {
		t.Fatalf("no-auth bulk vdir omitted hosts: %s", response.Body.String())
	}
}
