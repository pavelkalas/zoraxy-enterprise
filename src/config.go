package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/tlscert"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	Reverse Proxy Configs

	The following section handle
	the reverse proxy configs
*/

type Record struct {
	ProxyType               string
	Rootname                string
	ProxyTarget             string
	UseTLS                  bool
	BypassGlobalTLS         bool
	SkipTlsValidation       bool
	RequireBasicAuth        bool
	BasicAuthCredentials    []*dynamicproxy.BasicAuthCredentials
	BasicAuthExceptionRules []*dynamicproxy.BasicAuthExceptionRule
}

/*
Load Reverse Proxy Config from file and append it to current runtime proxy router
*/
func LoadReverseProxyConfig(configFilepath string) error {
	//Load the config file from disk
	endpointConfig, err := os.ReadFile(configFilepath)
	if err != nil {
		return err
	}

	//Parse it into dynamic proxy endpoint
	thisConfigEndpoint := dynamicproxy.GetDefaultProxyEndpoint()
	err = json.Unmarshal(endpointConfig, &thisConfigEndpoint)
	if err != nil {
		return err
	}

	//Make sure the tags are not nil
	if thisConfigEndpoint.Tags == nil {
		thisConfigEndpoint.Tags = []string{}
	}

	//Make sure the TLS options are not nil
	if thisConfigEndpoint.TlsOptions == nil {
		thisConfigEndpoint.TlsOptions = tlscert.GetDefaultHostSpecificTlsBehavior()
	}

	//Matching domain not set. Assume root
	if thisConfigEndpoint.RootOrMatchingDomain == "" {
		thisConfigEndpoint.RootOrMatchingDomain = "/"
	}

	switch thisConfigEndpoint.ProxyType {
	case dynamicproxy.ProxyTypeRoot:
		//This is a root config file
		rootProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&thisConfigEndpoint)
		if err != nil {
			return err
		}

		dynamicProxyRouter.SetProxyRouteAsRoot(rootProxyEndpoint)

	case dynamicproxy.ProxyTypeHost:
		//This is a host config file
		readyProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&thisConfigEndpoint)
		if err != nil {
			return err
		}

		if err := dynamicProxyRouter.AddProxyRouteToRuntime(readyProxyEndpoint); err != nil {
			return err
		}
		ddosProtectionManager.ResumeAutoUnblock(readyProxyEndpoint)
	default:
		return errors.New("not supported proxy type")
	}

	SystemWideLogger.PrintAndLog("proxy-config", thisConfigEndpoint.RootOrMatchingDomain+" -> "+loadbalance.GetUpstreamsAsString(thisConfigEndpoint.ActiveOrigins)+" routing rule loaded", nil)
	return nil
}

func filterProxyConfigFilename(filename string) string {
	//Filter out wildcard characters
	filename = strings.ReplaceAll(filename, "*", "(ST)")
	filename = strings.ReplaceAll(filename, "?", "(QM)")
	filename = strings.ReplaceAll(filename, "[", "(OB)")
	filename = strings.ReplaceAll(filename, "]", "(CB)")
	filename = strings.ReplaceAll(filename, "#", "(HT)")
	return filepath.ToSlash(filename)
}

func SaveReverseProxyConfig(endpoint *dynamicproxy.ProxyEndpoint) error {
	if endpoint == nil {
		return errors.New("proxy endpoint is nil")
	}
	filename, err := proxyConfigPath(endpoint.RootOrMatchingDomain, endpoint.ProxyType)
	if err != nil {
		return err
	}

	//Save config to file
	js, err := json.MarshalIndent(endpoint, "", " ")
	if err != nil {
		return err
	}

	existing, readErr := os.ReadFile(filename)
	if readErr == nil {
		if string(existing) == string(js) {
			return nil
		}
		if err := snapshotProxyConfig(endpoint.RootOrMatchingDomain, filename); err != nil {
			if SystemWideLogger != nil {
				SystemWideLogger.PrintAndLog("proxy-config", "Unable to snapshot proxy config before updating "+endpoint.RootOrMatchingDomain, err)
			}
			return fmt.Errorf("unable to create a proxy configuration snapshot: %w", err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	return writeProxyConfigAtomically(filename, js)
}

func RemoveReverseProxyConfig(endpoint string) error {
	proxyType := dynamicproxy.ProxyTypeHost
	if endpoint == "/" {
		proxyType = dynamicproxy.ProxyTypeRoot
	}
	filename, err := proxyConfigPath(endpoint, proxyType)
	if err != nil {
		return err
	}

	if !utils.FileExists(filename) {
		return errors.New("target endpoint not exists")
	}
	if err := snapshotProxyConfig(endpoint, filename); err != nil {
		if SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("proxy-config", "Unable to snapshot proxy config before removing "+endpoint, err)
		}
		return fmt.Errorf("unable to create a proxy configuration snapshot: %w", err)
	}
	return os.Remove(filename)
}

func writeProxyConfigAtomically(filename string, data []byte) error {
	directory := filepath.Dir(filename)
	if err := os.MkdirAll(directory, 0775); err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, ".proxy-config-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	mode := os.FileMode(0775)
	if info, err := os.Stat(filename); err == nil {
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		temp.Close()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}

	if runtime.GOOS != "windows" {
		return os.Rename(tempPath, filename)
	}
	if _, err := os.Stat(filename); errors.Is(err, os.ErrNotExist) {
		return os.Rename(tempPath, filename)
	} else if err != nil {
		return err
	}

	previousPath := tempPath + ".previous"
	if err := os.Rename(filename, previousPath); err != nil {
		return err
	}
	if err := os.Rename(tempPath, filename); err != nil {
		restoreErr := os.Rename(previousPath, filename)
		if restoreErr != nil {
			return fmt.Errorf("replace failed: %v; restoring previous config failed: %w", err, restoreErr)
		}
		return err
	}
	if err := os.Remove(previousPath); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("proxy-config", "Unable to remove previous atomic-write temporary file", err)
	}
	return nil
}

// Get the default root config that point to the internal static web server
// this will be used if root config is not found (new deployment / missing root.config file)
func GetDefaultRootConfig() (*dynamicproxy.ProxyEndpoint, error) {
	//Get the default proxy endpoint
	rootProxyEndpointConfig := dynamicproxy.GetDefaultProxyEndpoint()
	rootProxyEndpointConfig.ProxyType = dynamicproxy.ProxyTypeRoot
	rootProxyEndpointConfig.RootOrMatchingDomain = "/"
	rootProxyEndpointConfig.ActiveOrigins = []*loadbalance.Upstream{
		{
			OriginIpOrDomain:    "127.0.0.1:" + staticWebServer.GetListeningPort(),
			RequireTLS:          false,
			SkipCertValidations: false,
			Weight:              0,
		},
	}
	rootProxyEndpointConfig.DefaultSiteOption = dynamicproxy.DefaultSite_InternalStaticWebServer
	rootProxyEndpointConfig.DefaultSiteValue = ""

	//Default settings
	rootProxyEndpoint, err := dynamicProxyRouter.PrepareProxyRoute(&rootProxyEndpointConfig)
	if err != nil {
		return nil, err
	}

	return rootProxyEndpoint, nil
}

/*
	Importer and Exporter of Zoraxy proxy config
*/

func ExportConfigAsZip(w http.ResponseWriter, r *http.Request) {
	if !requireAdminToolsAccess(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	//Include the system database in backup snapshot?
	includeSysDB, _ := utils.GetBool(r, "includeDB")
	var snapshotWriter func(io.Writer) error
	if includeSysDB {
		var err error
		snapshotWriter, err = backupDatabaseWriter()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	// Specify the folder path to be zipped
	if !utils.FileExists(CONF_FOLDER) {
		SystemWideLogger.PrintAndLog("Backup", "Configuration folder not found", nil)
		http.Error(w, "configuration folder not found", http.StatusInternalServerError)
		return
	}
	folderPath := CONF_FOLDER

	temp, err := os.CreateTemp("", "zoraxy-config-*.zip")
	if err != nil {
		http.Error(w, "unable to create backup", http.StatusInternalServerError)
		return
	}
	defer func() {
		temp.Close()
		if err := os.Remove(temp.Name()); err != nil && SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to remove temporary backup", err)
		}
	}()
	confAbs, err := filepath.Abs(folderPath)
	if err != nil {
		http.Error(w, "invalid configuration directory", http.StatusInternalServerError)
		return
	}
	tempAbs, err := filepath.Abs(temp.Name())
	if err != nil {
		http.Error(w, "invalid temporary backup path", http.StatusInternalServerError)
		return
	}
	if relative, err := filepath.Rel(confAbs, tempAbs); err != nil || (relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))) {
		http.Error(w, "temporary backup must be outside the configuration directory", http.StatusInternalServerError)
		return
	}
	if err := writeConfigBackup(temp, folderPath, snapshotWriter); err != nil {
		if SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to create backup", err)
		}
		http.Error(w, "unable to create configuration backup", http.StatusInternalServerError)
		return
	}
	if _, err := temp.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "unable to read backup", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", "attachment; filename=\"zoraxy-config-"+time.Now().Format("2006-01-02-15-04-05")+".zip\"")
	if _, err := io.Copy(w, temp); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to send backup", err)
	}
}

func ImportConfigFromZip(w http.ResponseWriter, r *http.Request) {
	handleConfigRestore(w, r)
}

func handleLoggerConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		logger.HandleGetLogConfig(CONF_LOG_CONFIG)(w, r)
	case http.MethodPost:
		logger.HandleUpdateLogConfig(CONF_LOG_CONFIG, SystemWideLogger)(w, r)
	default:
		utils.SendErrorResponse(w, "Method not allowed")
	}
}
