package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

func TestReverseProxyStatusWithRuntimeCallbacks(t *testing.T) {
	originalRouter := dynamicProxyRouter
	t.Cleanup(func() { dynamicProxyRouter = originalRouter })

	for _, running := range []bool{true, false} {
		dynamicProxyRouter = &dynamicproxy.Router{
			Running: running,
			Option: &dynamicproxy.RouterOption{
				Port: 8080,
				LDAPRealmResolver: func(string) (*dynamicproxy.AuthenticationProvider, error) {
					return nil, nil
				},
				DDoSRequestHandler: func(*dynamicproxy.ProxyEndpoint) bool { return false },
			},
			Root: &dynamicproxy.ProxyEndpoint{
				AuthenticationProvider: &dynamicproxy.AuthenticationProvider{LDAPBindPassword: "secret"},
			},
		}

		recorder := httptest.NewRecorder()
		ReverseProxyStatus(recorder, httptest.NewRequest(http.MethodGet, "/api/proxy/status", nil))

		var status struct {
			Running bool
			Option  struct {
				Port int
			}
			Root struct {
				AuthenticationProvider struct {
					LDAPBindPassword string
				}
			}
			Error string `json:"error"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &status); err != nil {
			t.Fatalf("decode status for running=%t: %v", running, err)
		}
		if status.Error != "" || status.Running != running || status.Option.Port != 8080 {
			t.Fatalf("unexpected status for running=%t: %s", running, recorder.Body.String())
		}
		if status.Root.AuthenticationProvider.LDAPBindPassword != "" {
			t.Fatal("status response exposed the root LDAP password")
		}
		if dynamicProxyRouter.Root.AuthenticationProvider.LDAPBindPassword != "secret" {
			t.Fatal("status request modified the live LDAP password")
		}
	}
}
