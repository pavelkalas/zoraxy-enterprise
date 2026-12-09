package main

import (
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

func TestPreserveProxyRuleSecretsRequiresSameLDAPIdentity(t *testing.T) {
	tests := []struct {
		name       string
		incoming   *dynamicproxy.AuthenticationProvider
		wantSecret string
	}{
		{
			name: "same LDAP target",
			incoming: &dynamicproxy.AuthenticationProvider{
				AuthMethod:       dynamicproxy.AuthMethodLDAP,
				LDAPServerURL:    "ldaps://directory.example.com:636",
				LDAPBindDN:       "CN=proxy,DC=example,DC=com",
				LDAPRealmID:      "realm-a",
				LDAPBindPassword: "",
			},
			wantSecret: "existing-secret",
		},
		{
			name: "changed LDAP server",
			incoming: &dynamicproxy.AuthenticationProvider{
				AuthMethod:    dynamicproxy.AuthMethodLDAP,
				LDAPServerURL: "ldaps://attacker.example.com:636",
				LDAPBindDN:    "CN=proxy,DC=example,DC=com",
				LDAPRealmID:   "realm-a",
			},
		},
		{
			name: "changed bind identity",
			incoming: &dynamicproxy.AuthenticationProvider{
				AuthMethod:    dynamicproxy.AuthMethodLDAP,
				LDAPServerURL: "ldaps://directory.example.com:636",
				LDAPBindDN:    "CN=attacker,DC=example,DC=com",
				LDAPRealmID:   "realm-a",
			},
		},
		{
			name: "changed realm",
			incoming: &dynamicproxy.AuthenticationProvider{
				AuthMethod:    dynamicproxy.AuthMethodLDAP,
				LDAPServerURL: "ldaps://directory.example.com:636",
				LDAPBindDN:    "CN=proxy,DC=example,DC=com",
				LDAPRealmID:   "realm-b",
			},
		},
		{
			name: "changed authentication method",
			incoming: &dynamicproxy.AuthenticationProvider{
				AuthMethod:    dynamicproxy.AuthMethodBasic,
				LDAPServerURL: "ldaps://directory.example.com:636",
				LDAPBindDN:    "CN=proxy,DC=example,DC=com",
				LDAPRealmID:   "realm-a",
			},
		},
	}

	previous := &dynamicproxy.ProxyEndpoint{
		AuthenticationProvider: &dynamicproxy.AuthenticationProvider{
			AuthMethod:       dynamicproxy.AuthMethodLDAP,
			LDAPServerURL:    "ldaps://directory.example.com:636",
			LDAPBindDN:       "CN=proxy,DC=example,DC=com",
			LDAPRealmID:      "realm-a",
			LDAPBindPassword: "existing-secret",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			incoming := &dynamicproxy.ProxyEndpoint{AuthenticationProvider: test.incoming}
			preserveProxyRuleSecrets(incoming, previous)
			if got := incoming.AuthenticationProvider.LDAPBindPassword; got != test.wantSecret {
				t.Errorf("LDAPBindPassword = %q, want %q", got, test.wantSecret)
			}
		})
	}
}

func TestProxyRuleListeningPortsChanged(t *testing.T) {
	tests := []struct {
		name     string
		incoming []string
		previous []string
		want     bool
	}{
		{name: "new rule without ports"},
		{name: "new rule with ports", incoming: []string{":8080"}, want: true},
		{name: "same ports in different order", incoming: []string{":8443", ":8080"}, previous: []string{":8080", ":8443"}},
		{name: "changed port", incoming: []string{":8081"}, previous: []string{":8080"}, want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			incoming := &dynamicproxy.ProxyEndpoint{ListeningPorts: test.incoming}
			var previous *dynamicproxy.ProxyEndpoint
			if test.previous != nil {
				previous = &dynamicproxy.ProxyEndpoint{ListeningPorts: test.previous}
			}
			if got := proxyRuleListeningPortsChanged(incoming, previous); got != test.want {
				t.Errorf("proxyRuleListeningPortsChanged() = %t, want %t", got, test.want)
			}
		})
	}
}
