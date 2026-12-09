package main

import (
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
)

func TestDescribeHostRoute(t *testing.T) {
	endpoint := &dynamicproxy.ProxyEndpoint{
		RootOrMatchingDomain: "example.com",
		ActiveOrigins: []*loadbalance.Upstream{
			{OriginIpOrDomain: "https://user:secret@backend.example:8443/path?token=secret"},
		},
		VirtualDirectories: []*dynamicproxy.VirtualDirectoryEndpoint{
			{MatchingPath: "/app/", Domain: "internal.example:8080"},
		},
	}
	host := strings.Join(describeHostRoute(endpoint, "/", true), "\n")
	if !strings.Contains(host, "backend.example:8443") || strings.Contains(host, "secret") {
		t.Fatalf("unexpected host route: %s", host)
	}
	vdir := strings.Join(describeHostRoute(endpoint, "/app/index", true), "\n")
	if !strings.Contains(vdir, "/app/") || !strings.Contains(vdir, "internal.example:8080") {
		t.Fatalf("missing virtual directory route: %s", vdir)
	}
	restricted := strings.Join(describeHostRoute(endpoint, "/app/index", false), "\n")
	if strings.Contains(restricted, "internal.example") || strings.Contains(restricted, "/app/") {
		t.Fatalf("virtual directory details disclosed: %s", restricted)
	}
	redirect := strings.Join(describeHostRoute(endpoint, "/app", true), "\n")
	if !strings.Contains(redirect, "trailing-slash redirect") {
		t.Fatalf("missing trailing-slash redirect: %s", redirect)
	}
}
