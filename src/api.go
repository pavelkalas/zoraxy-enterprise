package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/pprof"

	"imuslab.com/zoraxy/mod/acme/acmedns"
	"imuslab.com/zoraxy/mod/acme/acmewizard"
	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/dynamicproxy/domainsniff"
	"imuslab.com/zoraxy/mod/info/hardwareinfo"
	"imuslab.com/zoraxy/mod/ipscan"
	"imuslab.com/zoraxy/mod/netstat"
	"imuslab.com/zoraxy/mod/netutils"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	API.go

	This file contains all the API called by the web management interface

	**Important Notes**
	If you are adding new plugin api, add them in plugin_api.go instead of this file
*/

func requirePostForParameter(parameter string, handler http.HandlerFunc, otherParameters ...string) http.HandlerFunc {
	parameters := append([]string{parameter}, otherParameters...)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodGet {
			for _, name := range parameters {
				if r.URL.Query().Get(name) != "" {
					http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
					return
				}
			}
		}
		handler(w, r)
	}
}

// Register the APIs for HTTP proxy management functions
func RegisterHTTPProxyAPIs(authRouter *auth.RouterDef) {
	/* Reverse Proxy Settings & Status */
	authRouter.HandleMutation("/api/proxy/enable", ReverseProxyHandleOnOff)
	authRouter.HandleMutation("/api/proxy/add", ReverseProxyHandleAddEndpoint)
	authRouter.HandleFunc("/api/proxy/status", ReverseProxyStatus)
	authRouter.HandleFunc("/api/proxy/diagnostic", handleProxyDiagnostic)
	authRouter.HandleFunc("/api/proxy/toggle", ReverseProxyToggleRuleSet)
	authRouter.HandleFunc("/api/proxy/list", ReverseProxyList)
	authRouter.HandleFunc("/api/proxy/listTags", ReverseProxyListTags)
	authRouter.HandleFunc("/api/proxy/detail", ReverseProxyListDetail)
	authRouter.HandleMutation("/api/proxy/edit", ReverseProxyHandleEditEndpoint)
	authRouter.HandleFunc("/api/proxy/setTags", requireProxyDomain("rootname", false, ReverseProxyHandleSetTags))
	authRouter.HandleMutation("/api/proxy/setAlias", requireProxyDomain("ep", false, ReverseProxyHandleAlias))
	authRouter.HandleFunc("/api/proxy/setTlsConfig", requireProxyDomain("ep", false, ReverseProxyHandleSetTlsConfig))
	authRouter.HandleFunc("/api/proxy/setHostname", requireProxyDomain("oldHostname", false, ReverseProxyHandleSetHostname))
	authRouter.HandleMutation("/api/proxy/del", DeleteProxyEndpoint)
	authRouter.HandleFunc("/api/proxy/updateCredentials", UpdateProxyBasicAuthCredentials)
	authRouter.HandleFunc("/api/proxy/auth/ldap", HandleProxyLDAPSettings)
	authRouter.HandleFunc("/api/proxy/listeningPorts/get", requireProxyDomain("domain", false, HandleGetListeningPorts))
	authRouter.HandleMutation("/api/proxy/listeningPorts/set", requireProxyDomain("domain", false, HandleSetListeningPorts))
	authRouter.HandleFunc("/api/proxy/listeningPorts/list", HandleListSecondaryListeners)
	authRouter.HandleFunc("/api/proxy/tlscheck", domainsniff.HandleCheckSiteSupportTLS)
	authRouter.HandleMutation("/api/proxy/setIncoming", HandleIncomingPortSet)
	authRouter.HandleFunc("/api/proxy/useHttpsRedirect", HandleUpdateHttpsRedirect)
	authRouter.HandleFunc("/api/proxy/listenPort80", HandleUpdatePort80Listener)
	authRouter.HandleFunc("/api/proxy/requestIsProxied", HandleManagementProxyCheck)
	authRouter.HandleFunc("/api/proxy/developmentMode", HandleDevelopmentModeChange)
	authRouter.HandleFunc("/api/proxy/proxyProtocol", HandleProxyProtocolChange)
	authRouter.HandleFunc("/api/proxy/quic", HandleQuicToggle)
	authRouter.HandleFunc("/api/proxy/timeouts", HandleGlobalProxyTimeoutSettings)
	authRouter.HandleFunc("/api/proxy/underAttack", HandleUnderAttack)
	authRouter.HandleFunc("/api/proxy/ddosSettings", HandleProxyDDoSSettings)
	/* Reverse proxy upstream (load balance) */
	authRouter.HandleFunc("/api/proxy/upstream/list", requireUpstreamAccess(http.MethodGet, ReverseProxyUpstreamList))
	authRouter.HandleFunc("/api/proxy/upstream/add", requireUpstreamAccess(http.MethodPost, ReverseProxyUpstreamAdd))
	authRouter.HandleFunc("/api/proxy/upstream/setPriority", requireUpstreamAccess(http.MethodPost, ReverseProxyUpstreamSetPriority))
	authRouter.HandleFunc("/api/proxy/upstream/update", requireUpstreamAccess(http.MethodPost, ReverseProxyUpstreamUpdate))
	authRouter.HandleFunc("/api/proxy/upstream/remove", requireUpstreamAccess(http.MethodPost, ReverseProxyUpstreamDelete))
	/* Reverse proxy virtual directory */
	authRouter.HandleFunc("/api/proxy/vdir/list", requireVdirAccess(http.MethodGet, "ep", ReverseProxyListVdir))
	authRouter.HandleFunc("/api/proxy/vdir/add", requireVdirAccess(http.MethodPost, "endpoint", ReverseProxyAddVdir))
	authRouter.HandleFunc("/api/proxy/vdir/del", requireVdirAccess(http.MethodPost, "path", ReverseProxyDeleteVdir))
	authRouter.HandleFunc("/api/proxy/vdir/edit", requireVdirAccess(http.MethodPost, "path", ReverseProxyEditVdir))
	authRouter.HandleFunc("/api/proxy/vdir/bulkForwardAuth", ReverseProxyBulkApplyVdirByForwardAuth)
	/* Reverse proxy user-defined header */
	authRouter.HandleFunc("/api/proxy/header/list", requireProxyDomain("domain", true, HandleCustomHeaderList))
	authRouter.HandleMutation("/api/proxy/header/add", requireProxyDomain("domain", false, HandleCustomHeaderAdd))
	authRouter.HandleMutation("/api/proxy/header/remove", requireProxyDomain("domain", false, HandleCustomHeaderRemove))
	authRouter.HandleFunc("/api/proxy/header/handleHSTS", requireProxyDomain("domain", false, HandleHSTSState))
	authRouter.HandleFunc("/api/proxy/header/handleHopByHop", requireProxyDomain("domain", false, HandleHopByHop))
	authRouter.HandleFunc("/api/proxy/header/handleUserAgent", requireProxyDomain("domain", false, HandleUserAgent))
	authRouter.HandleFunc("/api/proxy/header/handleHostOverwrite", requireProxyDomain("domain", false, HandleHostOverwrite))
	authRouter.HandleFunc("/api/proxy/header/handlePermissionPolicy", requireProxyDomain("domain", false, HandlePermissionPolicy))
	authRouter.HandleFunc("/api/proxy/header/handleWsHeaderBehavior", requireProxyDomain("domain", false, HandleWsHeaderBehavior))
	/* Reverse proxy auth related */
	authRouter.HandleFunc("/api/proxy/auth/exceptions/list", requireProxyDomain("ep", false, ListProxyBasicAuthExceptionPaths))
	authRouter.HandleMutation("/api/proxy/auth/exceptions/add", requireProxyDomain("ep", false, AddProxyBasicAuthExceptionPaths))
	authRouter.HandleMutation("/api/proxy/auth/exceptions/delete", requireProxyDomain("ep", false, RemoveProxyBasicAuthExceptionPaths))
	/* ZorxAuth SSO per-endpoint exception rules */
	authRouter.HandleFunc("/api/proxy/auth/zorxauth/exceptions/list", requireProxyDomain("ep", false, ListProxyZorxAuthExceptionRules))
	authRouter.HandleMutation("/api/proxy/auth/zorxauth/exceptions/add", requireProxyDomain("ep", false, AddProxyZorxAuthExceptionRule))
	authRouter.HandleMutation("/api/proxy/auth/zorxauth/exceptions/delete", requireProxyDomain("ep", false, RemoveProxyZorxAuthExceptionRule))
}

// Register the APIs for TLS / SSL certificate management functions
func RegisterTLSAPIs(authRouter *auth.RouterDef) {
	//Global certificate settings
	authRouter.HandleFunc("/api/cert/tls", handleToggleTLSProxy)
	authRouter.HandleFunc("/api/cert/tlsMinVersion", handleSetTlsMinVersion)
	authRouter.HandleFunc("/api/cert/tlsCipherProfile", handleSetTlsCipherProfile)
	authRouter.HandleFunc("/api/cert/resolve", handleCertTryResolve)
	authRouter.HandleMutation("/api/cert/setPreferredCertificate", handleSetDomainPreferredCertificate)

	//Certificate store functions
	authRouter.HandleMutation("/api/cert/setDefault", requireCertificateAccess("certname", false, "", tlsCertManager.SetCertAsDefault))
	authRouter.HandleFunc("/api/cert/getCommonName", tlsCertManager.HandleGetCertCommonName)
	authRouter.HandleFunc("/api/cert/upload", requireCertificateAccess("domain", true, "default", tlsCertManager.HandleCertUpload))
	authRouter.HandleFunc("/api/cert/download", handleCertDownloadFiltered)
	authRouter.HandleFunc("/api/cert/list", handleCertListFiltered)
	authRouter.HandleFunc("/api/cert/listdomains", tlsCertManager.HandleListDomains)
	authRouter.HandleFunc("/api/cert/checkDefault", tlsCertManager.HandleDefaultCertCheck)
	authRouter.HandleMutation("/api/cert/delete", requireCertificateAccess("domain", false, "", tlsCertManager.HandleCertRemove))
	authRouter.HandleMutation("/api/cert/selfsign", requireProxyDomain("cn", false, tlsCertManager.HandleSelfSignCertGenerate))
}

// Register the APIs for Authentication handlers like Forward Auth and OAUTH2
func RegisterAuthenticationHandlerAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/sso/forward-auth", forwardAuthRouter.HandleAPIOptions)
	authRouter.HandleFunc("/api/sso/OAuth2", oauth2Router.HandleSetOAuth2Settings)
	authRouter.HandleFunc("/api/sso/zorxauth/provider", zorxAuthRouter.HandleAuthProviderSettings)
	authRouter.HandleFunc("/api/sso/zorxauth/gateway", zorxAuthRouter.HandleGatewaySettings)

	// Login page branding customization
	authRouter.HandleFunc("/api/sso/zorxauth/customization", zorxAuthRouter.HandleCustomizationSettings)
	authRouter.HandleFunc("/api/sso/zorxauth/customization/upload", zorxAuthRouter.HandleCustomizationUpload)
	authRouter.HandleFunc("/api/sso/zorxauth/customization/reset", zorxAuthRouter.HandleCustomizationReset)
	authRouter.HandleFunc("/api/sso/zorxauth/customization/preview", zorxAuthRouter.HandleCustomizationPreview)
}

// Register ZorxAuth user management APIs separately from generic SSO provider settings routes
func RegisterZorxAuthUserManagementAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/sso/zorxauth/users/list", zorxAuthRouter.HandleUsersList)
	authRouter.HandleFunc("/api/sso/zorxauth/users/create", zorxAuthRouter.HandleUserCreate)
	authRouter.HandleFunc("/api/sso/zorxauth/users/update", zorxAuthRouter.HandleUserUpdate)
	authRouter.HandleFunc("/api/sso/zorxauth/users/delete", zorxAuthRouter.HandleUserDelete)
	authRouter.HandleFunc("/api/sso/zorxauth/users/logoutAll", zorxAuthRouter.HandleLogoutAllUsers)
	authRouter.HandleFunc("/api/sso/zorxauth/users/disable2fa", zorxAuthRouter.HandleDisableUserTOTP)

	// Group Policy management
	authRouter.HandleFunc("/api/sso/zorxauth/grouppolicy/list", zorxAuthRouter.HandleGroupPolicyList)
	authRouter.HandleFunc("/api/sso/zorxauth/grouppolicy/create", zorxAuthRouter.HandleGroupPolicyCreate)
	authRouter.HandleFunc("/api/sso/zorxauth/grouppolicy/update", zorxAuthRouter.HandleGroupPolicyUpdate)
	authRouter.HandleFunc("/api/sso/zorxauth/grouppolicy/delete", zorxAuthRouter.HandleGroupPolicyDelete)
}

// Register the APIs for redirection rules management functions
func RegisterRedirectionAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/redirect/list", handleListRedirectionRules)
	authRouter.HandleMutation("/api/redirect/add", handleAddRedirectionRule)
	authRouter.HandleMutation("/api/redirect/delete", handleDeleteRedirectionRule)
	authRouter.HandleMutation("/api/redirect/edit", handleEditRedirectionRule)
	authRouter.HandleMutation("/api/redirect/toggle", handleToggleRedirectionRuleEnable)
	authRouter.HandleFunc("/api/redirect/regex", requirePostForParameter("enable", handleToggleRedirectRegexpSupport))
	authRouter.HandleFunc("/api/redirect/case_sensitive", requirePostForParameter("enable", handleToggleRedirectCaseSensitivity))
}

// Register the APIs for access rules management functions
func RegisterAccessRuleAPIs(authRouter *auth.RouterDef) {
	/* Access Rules Settings & Status */
	authRouter.HandleFunc("/api/access/list", handleListAccessRules)
	authRouter.HandleMutation("/api/access/attach", requireProxyDomain("host", false, handleAttachRuleToHost))
	authRouter.HandleMutation("/api/access/create", handleCreateAccessRule)
	authRouter.HandleMutation("/api/access/remove", handleRemoveAccessRule)
	authRouter.HandleMutation("/api/access/update", handleUpadateAccessRule)
	/* Blacklist */
	authRouter.HandleFunc("/api/blacklist/list", handleListBlacklisted)
	authRouter.HandleMutation("/api/blacklist/country/add", handleCountryBlacklistAdd)
	authRouter.HandleMutation("/api/blacklist/country/remove", handleCountryBlacklistRemove)
	authRouter.HandleMutation("/api/blacklist/ip/add", handleIpBlacklistAdd)
	authRouter.HandleMutation("/api/blacklist/ip/remove", handleIpBlacklistRemove)
	authRouter.HandleFunc("/api/blacklist/enable", requirePostForParameter("enable", handleBlacklistEnable))
	/* Whitelist */
	authRouter.HandleFunc("/api/whitelist/list", handleListWhitelisted)
	authRouter.HandleMutation("/api/whitelist/country/add", handleCountryWhitelistAdd)
	authRouter.HandleMutation("/api/whitelist/country/remove", handleCountryWhitelistRemove)
	authRouter.HandleMutation("/api/whitelist/ip/add", handleIpWhitelistAdd)
	authRouter.HandleMutation("/api/whitelist/ip/remove", handleIpWhitelistRemove)
	authRouter.HandleFunc("/api/whitelist/enable", requirePostForParameter("enable", handleWhitelistEnable))
	authRouter.HandleFunc("/api/whitelist/allowLocal", requirePostForParameter("enable", handleWhitelistAllowLoopback))
	authRouter.HandleFunc("/api/whitelist/trustProxy", requirePostForParameter("enable", handleWhitelistTrustProxy))
	/* Quick Ban List */
	authRouter.HandleFunc("/api/quickban/list", handleListQuickBan)
	/* Trusted Proxies */
	authRouter.HandleFunc("/api/trustedproxy/list", handleListTrustedProxies)
	authRouter.HandleMutation("/api/trustedproxy/add", handleAddTrustedProxy)
	authRouter.HandleMutation("/api/trustedproxy/remove", handleRemoveTrustedProxy)
	authRouter.HandleMutation("/api/trustedproxy/update", handleUpdateTrustedProxy)
	authRouter.HandleMutation("/api/trustedproxy/bulkUpdate", handleBulkUpdateTrustedProxies)
	authRouter.HandleMutation("/api/trustedproxy/reset", handleResetDefaultTrustedProxies)
}

// Register the APIs for path blocking rules management functions, WIP
func RegisterPathRuleAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleMutation("/api/pathrule/add", pathRuleHandler.HandleAddBlockingPath)
	authRouter.HandleFunc("/api/pathrule/list", pathRuleHandler.HandleListBlockingPath)
	authRouter.HandleMutation("/api/pathrule/remove", pathRuleHandler.HandleRemoveBlockingPath)
}

// Register the APIs statistic anlysis and uptime monitoring functions
func RegisterStatisticalAPIs(authRouter *auth.RouterDef) {
	/* Traffic Summary */
	authRouter.HandleFunc("/api/stats/summary", statisticCollector.HandleTodayStatLoad)
	authRouter.HandleFunc("/api/stats/overview", HandleDashboardOverview)
	authRouter.HandleFunc("/api/stats/trafficmap", HandleTrafficMapData)
	authRouter.HandleFunc("/api/stats/countries", HandleCountryDistrSummary)
	authRouter.HandleFunc("/api/stats/netstat", netstatBuffers.HandleGetNetworkInterfaceStats)
	authRouter.HandleFunc("/api/stats/netstatgraph", netstatBuffers.HandleGetBufferedNetworkInterfaceStats)
	authRouter.HandleFunc("/api/stats/listnic", netstat.HandleListNetworkInterfaces)
	/* Host System Information */
	authRouter.HandleFunc("/api/stats/system", HandleSystemResourceUsage)
	authRouter.HandleFunc("/api/sysinfo/cpu", hardwareinfo.CachedGetCPUInfo)
	authRouter.HandleFunc("/api/sysinfo/ram", hardwareinfo.CachedGetRamInfo)
	authRouter.HandleFunc("/api/sysinfo/drives", hardwareinfo.CachedGetDriveStat)
	authRouter.HandleFunc("/api/sysinfo/nic", hardwareinfo.CachedIfconfig)
	authRouter.HandleFunc("/api/sysinfo/usb", hardwareinfo.CachedGetUSB)
	/* Zoraxy Analytic */
	authRouter.HandleFunc("/api/analytic/list", AnalyticLoader.HandleSummaryList)
	authRouter.HandleFunc("/api/analytic/load", AnalyticLoader.HandleLoadTargetDaySummary)
	authRouter.HandleFunc("/api/analytic/loadRange", AnalyticLoader.HandleLoadTargetRangeSummary)
	authRouter.HandleFunc("/api/analytic/exportRange", AnalyticLoader.HandleRangeExport)
	authRouter.HandleFunc("/api/analytic/resetRange", AnalyticLoader.HandleRangeReset)
	authRouter.HandleFunc("/api/analytic/resetAll", AnalyticLoader.HandleResetAllStats)
	/* UpTime Monitor */
	authRouter.HandleFunc("/api/utm/list", HandleUptimeMonitorListing)
}

// Register the APIs for Stream (TCP / UDP) Proxy management functions
func RegisterStreamProxyAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleMutation("/api/streamprox/config/add", handleStreamProxyAdd)
	authRouter.HandleMutation("/api/streamprox/config/edit", withStreamProxyLock(streamProxyManager.HandleEditProxyConfigs))
	authRouter.HandleFunc("/api/streamprox/config/list", withStreamProxyLock(streamProxyManager.HandleListConfigs))
	authRouter.HandleMutation("/api/streamprox/config/start", withStreamProxyLock(streamProxyManager.HandleStartProxy))
	authRouter.HandleMutation("/api/streamprox/config/stop", withStreamProxyLock(streamProxyManager.HandleStopProxy))
	authRouter.HandleMutation("/api/streamprox/config/delete", handleStreamProxyDelete)
	authRouter.HandleFunc("/api/streamprox/config/status", withStreamProxyLock(streamProxyManager.HandleGetProxyStatus))
}

// Register the APIs for mDNS service management functions
func RegisterMDNSAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/mdns/list", HandleMdnsListing)
	authRouter.HandleFunc("/api/mdns/discover", HandleMdnsScanning)
}

// Register the APIs for ACME and Auto Renewer management functions
func RegisterACMEAndAutoRenewerAPIs(authRouter *auth.RouterDef) {
	/* ACME Core */
	authRouter.HandleFunc("/api/acme/listExpiredDomains", acmeHandler.HandleGetExpiredDomains)
	authRouter.HandleMutation("/api/acme/obtainCert", AcmeCheckAndHandleRenewCertificate)
	/* Auto Renewer */
	authRouter.HandleFunc("/api/acme/autoRenew/enable", acmeAutoRenewer.HandleAutoRenewEnable)
	authRouter.HandleFunc("/api/acme/autoRenew/ca", requirePostForParameter("set", HandleACMEPreferredCA))
	authRouter.HandleFunc("/api/acme/autoRenew/email", acmeAutoRenewer.HandleACMEEmail)
	authRouter.HandleMutation("/api/acme/autoRenew/setDomains", acmeAutoRenewer.HandleSetAutoRenewDomains)
	authRouter.HandleMutation("/api/acme/autoRenew/setEAB", acmeAutoRenewer.HanldeSetEAB)
	authRouter.HandleMutation("/api/acme/autoRenew/setDNS", acmeAutoRenewer.HandleSetDNS)
	authRouter.HandleFunc("/api/acme/autoRenew/listDomains", acmeAutoRenewer.HandleLoadAutoRenewDomains)
	authRouter.HandleFunc("/api/acme/autoRenew/renewPolicy", acmeAutoRenewer.HandleRenewPolicy)
	authRouter.HandleFunc("/api/acme/autoRenew/renewNow", acmeAutoRenewer.HandleRenewNow)
	authRouter.HandleFunc("/api/acme/dns/providers", acmedns.HandleServeProvidersJson)
	/* ACME Wizard */
	authRouter.HandleFunc("/api/acme/wizard", acmewizard.HandleGuidedStepCheck)
}

// Register the APIs for Static Web Server management functions
func RegisterStaticWebServerAPIs(authRouter *auth.RouterDef) {
	/* Static Web Server Controls */
	authRouter.HandleFunc("/api/webserv/status", staticWebServer.HandleGetStatus)
	authRouter.HandleMutation("/api/webserv/start", staticWebServer.HandleStartServer)
	authRouter.HandleMutation("/api/webserv/stop", staticWebServer.HandleStopServer)
	authRouter.HandleMutation("/api/webserv/setPort", HandleStaticWebServerPortChange)
	authRouter.HandleMutation("/api/webserv/setDirList", staticWebServer.SetEnableDirectoryListing)
	authRouter.HandleMutation("/api/webserv/disableListenAllInterface", staticWebServer.SetDisableListenToAllInterface)

	/* WebDAV Server Controls */
	authRouter.HandleMutation("/api/webserv/webdav/start", staticWebServer.HandleStartWebDAV)
	authRouter.HandleMutation("/api/webserv/webdav/stop", staticWebServer.HandleStopWebDAV)
	authRouter.HandleMutation("/api/webserv/webdav/setPort", staticWebServer.HandleWebDAVPortChange)
	authRouter.HandleMutation("/api/webserv/webdav/setUseCustomCredentials", staticWebServer.HandleSetUseCustomCredentials)
	authRouter.HandleMutation("/api/webserv/webdav/setCustomCredentials", staticWebServer.HandleSetCustomCredentials)
}

// Register the APIs for Network Utilities functions
func RegisterNetworkUtilsAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/tools/ipscan", ipscan.HandleIpScan)
	authRouter.HandleFunc("/api/tools/portscan", ipscan.HandleScanPort)
	authRouter.HandleFunc("/api/tools/traceroute", netutils.HandleTraceRoute)
	authRouter.HandleFunc("/api/tools/ping", netutils.HandlePing)
	authRouter.HandleFunc("/api/tools/whois", netutils.HandleWhois)
	authRouter.HandleMutation("/api/tools/webssh", HandleCreateProxySession)
	authRouter.HandleFunc("/api/tools/websshSupported", HandleWebSshSupportCheck)
	authRouter.HandleFunc("/api/tools/wol", requirePostForParameter("set", HandleWakeOnLan, "del", "wake"))
	authRouter.HandleFunc("/api/tools/fwdproxy/enable", requirePostForParameter("enable", forwardProxy.HandleToogle))
	authRouter.HandleFunc("/api/tools/fwdproxy/port", requirePostForParameter("port", forwardProxy.HandlePort))
}

func RegisterPluginAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/plugins/list", pluginManager.HandleListPlugins)
	authRouter.HandleMutation("/api/plugins/enable", pluginManager.HandleEnablePlugin)
	authRouter.HandleMutation("/api/plugins/disable", pluginManager.HandleDisablePlugin)
	authRouter.HandleMutation("/api/plugins/rebuild", pluginManager.HandleRebuildPlugin)
	authRouter.HandleFunc("/api/plugins/icon", pluginManager.HandleLoadPluginIcon)
	authRouter.HandleFunc("/api/plugins/info", pluginManager.HandlePluginInfo)

	authRouter.HandleFunc("/api/plugins/groups/list", pluginManager.HandleListPluginGroups)
	authRouter.HandleMutation("/api/plugins/groups/add", pluginManager.HandleAddPluginToGroup)
	authRouter.HandleMutation("/api/plugins/groups/remove", pluginManager.HandleRemovePluginFromGroup)
	authRouter.HandleMutation("/api/plugins/groups/deleteTag", pluginManager.HandleRemovePluginGroup)

	authRouter.HandleFunc("/api/plugins/store/list", pluginManager.HandleListDownloadablePlugins)
	authRouter.HandleFunc("/api/plugins/store/resync", pluginManager.HandleResyncPluginList)
	authRouter.HandleFunc("/api/plugins/store/install", pluginManager.HandleInstallPlugin)
	authRouter.HandleFunc("/api/plugins/store/uninstall", pluginManager.HandleUninstallPlugin)
	authRouter.HandleFunc("/api/plugins/store/checkUpdates", pluginManager.HandleCheckPluginUpdates)
	authRouter.HandleFunc("/api/plugins/store/update", pluginManager.HandleUpdatePlugin)
	authRouter.HandleFunc("/api/plugins/store/sources", pluginManager.HandleListStoreSources)
	authRouter.HandleFunc("/api/plugins/store/sources/add", pluginManager.HandleAddStoreSource)
	authRouter.HandleFunc("/api/plugins/store/sources/remove", pluginManager.HandleRemoveStoreSource)

	// Developer options
	authRouter.HandleFunc("/api/plugins/developer/enableAutoReload", pluginManager.HandleEnableHotReload)
	authRouter.HandleFunc("/api/plugins/developer/setAutoReloadInterval", pluginManager.HandleSetHotReloadInterval)
}

func canChangeManagementPassword(r *http.Request, username string) (bool, error) {
	if realmID := authAgent.GetLoginRealm(r); realmID != "" && realmID != localAccountRealmID {
		return false, nil
	}
	link, err := authAgent.GetUserRealmLink(username)
	if err != nil {
		return false, err
	}
	return link == nil, nil
}

// Register the APIs for Auth functions, due to scoping issue some functions are defined here
func RegisterAuthAPIs(requireAuth bool, targetMux *http.ServeMux) {
	targetMux.HandleFunc("/api/auth/login", HandleAuthenticationRealmLogin)
	targetMux.HandleFunc("/api/auth/realms", HandleAuthenticationRealmOptions)
	targetMux.HandleFunc("/api/auth/logout", authAgent.HandleLogout)
	targetMux.HandleFunc("/api/auth/checkLogin", func(w http.ResponseWriter, r *http.Request) {
		if requireAuth {
			authAgent.CheckLogin(w, r)
		} else {
			utils.SendJSONResponse(w, "true")
		}
	})
	targetMux.HandleFunc("/api/auth/authEnabled", func(w http.ResponseWriter, r *http.Request) {
		//Report if the management interface authentication is enabled
		//so the UI can hide auth related elements (e.g. logout button) in noauth mode
		js, _ := json.Marshal(requireAuth)
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/username", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(username)
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/userCount", func(w http.ResponseWriter, r *http.Request) {
		js, _ := json.Marshal(authAgent.GetUserCounts())
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/register", func(w http.ResponseWriter, r *http.Request) {
		if authAgent.GetUserCounts() == 0 {
			//Allow register root admin
			authAgent.HandleRegisterWithoutEmail(w, r, func(username, reserved string) {})
		} else {
			//This function is disabled
			utils.SendErrorResponse(w, "Root management account already exists")
		}
	})
	targetMux.HandleFunc("/api/auth/changePassword", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
			return
		}
		allowed, err := canChangeManagementPassword(r, username)
		if err != nil {
			utils.SendErrorResponse(w, "Unable to load account realm")
			return
		}
		if !allowed {
			utils.SendErrorResponse(w, "Change this password in the linked directory")
			return
		}

		oldPassword, err := utils.PostPara(r, "oldPassword")
		if err != nil {
			utils.SendErrorResponse(w, "empty current password")
			return
		}
		newPassword, err := utils.PostPara(r, "newPassword")
		if err != nil {
			utils.SendErrorResponse(w, "empty new password")
			return
		}
		confirmPassword, _ := utils.PostPara(r, "confirmPassword")

		if newPassword != confirmPassword {
			utils.SendErrorResponse(w, "confirm password not match")
			return
		}

		//Check if the old password correct
		oldPasswordCorrect, _ := authAgent.ValidateUsernameAndPasswordWithReason(username, oldPassword)
		if !oldPasswordCorrect {
			utils.SendErrorResponse(w, "Invalid current password given")
			return
		}

		//Change the password and clear the "must change password" flag
		if err := authAgent.ChangePassword(username, newPassword); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		utils.SendOK(w)
	})
	targetMux.HandleFunc("/api/auth/passwordChangeCapability", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		allowed, err := canChangeManagementPassword(r, username)
		if err != nil {
			http.Error(w, "Unable to load account realm", http.StatusInternalServerError)
			return
		}
		js, err := json.Marshal(struct {
			Allowed bool `json:"allowed"`
		}{Allowed: allowed})
		if err != nil {
			http.Error(w, "Unable to encode password change capability", http.StatusInternalServerError)
			return
		}
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/myPermissions", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(authAgent.GetUserPermissions(username))
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/myTabPermissions", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(authAgent.GetUserFullTabPermissions(username))
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/myRole", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(map[string]string{
			"username": username,
			"role":     authAgent.GetUserRole(username),
		})
		utils.SendJSONResponse(w, string(js))
	})
	targetMux.HandleFunc("/api/auth/mustChangePassword", func(w http.ResponseWriter, r *http.Request) {
		username, err := authAgent.GetUserName(w, r)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}
		js, _ := json.Marshal(authAgent.GetUserMustChangePassword(username))
		utils.SendJSONResponse(w, string(js))
	})
}

/* Register all the APIs */
func initAPIs(targetMux *http.ServeMux) {
	authRouter := auth.NewManagedHTTPRouter(auth.RouterOption{
		AuthAgent:     authAgent,
		RequireAuth:   requireAuth,
		TargetMux:     targetMux,
		AuditMutation: recordAdminMutationAudit,
		DeniedHandler: func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
		},
	})

	// Register the standard web services URLs
	var staticWebRes http.Handler
	webFolderExists := utils.FileExists("web")
	if *development_build && !webFolderExists {
		fmt.Println("Warning: Development build is enabled but 'web' folder does not exist. Falling back to embedded static resources.")
		fmt.Println("If you are developing the web UI, please make sure to have the 'web' folder in the same directory as the executable for a better development experience with hot reload.")
	}
	if *development_build && webFolderExists {
		staticWebRes = http.FileServer(http.Dir("web/"))
	} else {
		subFS, err := fs.Sub(webres, "web")
		if err != nil {
			panic("Failed to strip 'web/' from embedded resources: " + err.Error())
		}
		staticWebRes = http.FileServer(http.FS(subFS))
	}

	//Add a layer of middleware for advance control
	advHandler := FSHandler(staticWebRes)
	targetMux.Handle("/", advHandler)

	//Register the APIs
	RegisterAuthAPIs(requireAuth, targetMux)
	RegisterHTTPProxyAPIs(authRouter)
	RegisterTLSAPIs(authRouter)
	RegisterAuthenticationHandlerAPIs(authRouter)
	RegisterZorxAuthUserManagementAPIs(authRouter)
	RegisterUserManagementAPIs(authRouter)
	RegisterAuthenticationRealmAPIs(authRouter)
	RegisterDomainPermissionAPIs(authRouter)
	RegisterAdminToolsAPIs(authRouter)
	RegisterRedirectionAPIs(authRouter)
	RegisterAccessRuleAPIs(authRouter)
	RegisterPathRuleAPIs(authRouter)
	RegisterStatisticalAPIs(authRouter)
	RegisterStreamProxyAPIs(authRouter)
	RegisterMDNSAPIs(authRouter)
	RegisterNetworkUtilsAPIs(authRouter)
	RegisterACMEAndAutoRenewerAPIs(authRouter)
	RegisterStaticWebServerAPIs(authRouter)
	RegisterPluginAPIs(authRouter)

	//Docker UX Optimizations
	authRouter.HandleFunc("/api/docker/available", DockerUXOptimizer.HandleDockerAvailable)
	authRouter.HandleFunc("/api/docker/containers", DockerUXOptimizer.HandleDockerContainersList)

	//Others
	targetMux.HandleFunc("/api/info/x", HandleZoraxyInfo)
	authRouter.HandleFunc("/api/info/geoip", HandleGeoIpLookup)
	authRouter.HandleFunc("/api/info/ipcheck", HandleIpAccessCheck)
	authRouter.HandleFunc("/api/geodb/updateStatus", HandleGeoDBUpdateStatus)
	authRouter.HandleFunc("/api/geodb/updateNow", HandleGeoDBUpdateNow)
	authRouter.HandleFunc("/api/geodb/autoUpdate", requirePostForParameter("enable", HandleGeoDBAutoUpdate))
	authRouter.HandleFunc("/api/conf/export", ExportConfigAsZip)
	authRouter.HandleFunc("/api/conf/import", ImportConfigFromZip)
	authRouter.HandleFunc("/api/conf/schedule", handleBackupSchedule)
	authRouter.HandleMutation("/api/conf/schedule/run", handleRunScheduledBackup)
	authRouter.HandleFunc("/api/conf/schedule/download", handleDownloadScheduledBackup)
	authRouter.HandleFunc("/api/log/list", LogViewer.HandleListLog)
	authRouter.HandleFunc("/api/log/read", LogViewer.HandleReadLog)
	authRouter.HandleFunc("/api/log/summary", LogViewer.HandleReadLogSummary)
	authRouter.HandleFunc("/api/log/errors", LogViewer.HandleLogErrorSummary)
	authRouter.HandleFunc("/api/log/rotate/trigger", SystemWideLogger.HandleDebugTriggerLogRotation)
	authRouter.HandleFunc("/api/logger/config", handleLoggerConfig)

	//Debug
	authRouter.HandleFunc("/api/info/pprof", pprof.Index)
}
