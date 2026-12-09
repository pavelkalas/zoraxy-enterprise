package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/utils"
)

const (
	proxyBackupRetentionPerHost = 50
	proxyBackupRetentionTotal   = 1000
)

type proxyBackupRecord struct {
	ID        string    `json:"id"`
	Domain    string    `json:"domain"`
	CreatedAt time.Time `json:"createdAt"`
}

func proxyBackupDirectory() string {
	return filepath.Join(CONF_FOLDER, "backups", "proxy")
}

func proxyConfigPath(domain string, proxyType dynamicproxy.ProxyType) (string, error) {
	filename := domain
	if proxyType == dynamicproxy.ProxyTypeRoot {
		filename = "root"
	} else if strings.ContainsAny(domain, `/\`) || domain == "" {
		return "", errors.New("invalid proxy domain")
	}
	path := filepath.Join(CONF_HTTP_PROXY, filename+".config")
	return filterProxyConfigFilename(path), nil
}

func proxyBackupHash(domain string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(domain)))
	return hex.EncodeToString(sum[:8])
}

func snapshotProxyConfig(domain, filename string) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return err
	}
	if filepath.Base(filename) == "root.config" {
		domain = "/"
	}
	hash := proxyBackupHash(domain)
	directory := filepath.Join(proxyBackupDirectory(), hash)
	if err := os.MkdirAll(directory, 0775); err != nil {
		return err
	}
	timestamp := time.Now().UTC().UnixNano()
	for {
		snapshotPath := filepath.Join(directory, fmt.Sprintf("%019d.json", timestamp))
		file, err := os.OpenFile(snapshotPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(err, os.ErrExist) {
			timestamp++
			continue
		}
		if err != nil {
			return err
		}
		if _, err := file.Write(data); err != nil {
			file.Close()
			os.Remove(snapshotPath)
			return err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			os.Remove(snapshotPath)
			return err
		}
		if err := file.Close(); err != nil {
			os.Remove(snapshotPath)
			return err
		}
		break
	}
	if err := pruneProxySnapshots(directory); err != nil {
		return err
	}
	return pruneGlobalProxySnapshots()
}

func pruneProxySnapshots(directory string) error {
	files, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	if len(files) <= proxyBackupRetentionPerHost {
		return nil
	}
	for _, file := range files[:len(files)-proxyBackupRetentionPerHost] {
		if err := os.Remove(file); err != nil {
			return err
		}
	}
	return nil
}

func pruneGlobalProxySnapshots() error {
	files, err := filepath.Glob(filepath.Join(proxyBackupDirectory(), "*", "*.json"))
	if err != nil {
		return err
	}
	sort.Slice(files, func(i, j int) bool {
		left, right := filepath.Base(files[i]), filepath.Base(files[j])
		if left == right {
			return files[i] < files[j]
		}
		return left < right
	})
	if len(files) <= proxyBackupRetentionTotal {
		return nil
	}
	for _, file := range files[:len(files)-proxyBackupRetentionTotal] {
		if err := os.Remove(file); err != nil {
			return err
		}
	}
	return nil
}

func readProxyBackup(id string) ([]byte, proxyBackupRecord, error) {
	parts := strings.Split(id, "-")
	if len(parts) != 2 || len(parts[0]) != 16 || len(parts[1]) != 19 {
		return nil, proxyBackupRecord{}, errors.New("invalid snapshot id")
	}
	if _, err := hex.DecodeString(parts[0]); err != nil {
		return nil, proxyBackupRecord{}, errors.New("invalid snapshot id")
	}
	timestamp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, proxyBackupRecord{}, errors.New("invalid snapshot id")
	}
	path := filepath.Join(proxyBackupDirectory(), parts[0], parts[1]+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, proxyBackupRecord{}, err
	}
	endpoint, err := decodeProxyEndpoint(data)
	if err != nil {
		return nil, proxyBackupRecord{}, err
	}
	domain := endpoint.RootOrMatchingDomain
	if endpoint.ProxyType == dynamicproxy.ProxyTypeRoot {
		domain = "/"
	}
	if proxyBackupHash(domain) != parts[0] {
		return nil, proxyBackupRecord{}, errors.New("snapshot does not match its domain")
	}
	return data, proxyBackupRecord{
		ID:        id,
		Domain:    domain,
		CreatedAt: time.Unix(0, timestamp).UTC(),
	}, nil
}

func listProxyBackups() ([]proxyBackupRecord, error) {
	files, err := filepath.Glob(filepath.Join(proxyBackupDirectory(), "*", "*.json"))
	if err != nil {
		return nil, err
	}
	records := make([]proxyBackupRecord, 0, len(files))
	for _, file := range files {
		hash := filepath.Base(filepath.Dir(file))
		stamp := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
		if len(hash) != 16 || len(stamp) != 19 {
			continue
		}
		id := hash + "-" + stamp
		_, record, err := readProxyBackup(id)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy snapshot %q: %w", id, err)
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].CreatedAt.After(records[j].CreatedAt)
	})
	return records, nil
}

func decodeProxyEndpoint(data []byte) (*dynamicproxy.ProxyEndpoint, error) {
	endpoint := dynamicproxy.GetDefaultProxyEndpoint()
	if err := json.Unmarshal(data, &endpoint); err != nil {
		return nil, err
	}
	return &endpoint, nil
}

func handleProxyBackupList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminToolsAccess(w, r) {
		return
	}
	records, err := listProxyBackups()
	if err != nil {
		utils.SendErrorResponse(w, "unable to list proxy snapshots")
		return
	}
	js, err := json.Marshal(records)
	if err != nil {
		utils.SendErrorResponse(w, "unable to encode proxy snapshots")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

func handleProxyBackupCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminToolsAccess(w, r) {
		return
	}
	data, record, err := readProxyBackup(r.URL.Query().Get("id"))
	if err != nil {
		utils.SendErrorResponse(w, "unable to read selected proxy snapshot")
		return
	}
	endpoint, err := decodeProxyEndpoint(data)
	if err != nil {
		utils.SendErrorResponse(w, "unable to decode selected proxy snapshot")
		return
	}
	currentPath, err := proxyConfigPath(endpoint.RootOrMatchingDomain, endpoint.ProxyType)
	if err != nil {
		utils.SendErrorResponse(w, "snapshot contains an invalid proxy domain")
		return
	}
	current, readErr := os.ReadFile(currentPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		utils.SendErrorResponse(w, "unable to read current proxy configuration")
		return
	}
	changes, err := compareProxyConfigJSON(data, current)
	if err != nil {
		utils.SendErrorResponse(w, "unable to compare proxy configurations")
		return
	}
	response := struct {
		Record  proxyBackupRecord `json:"record"`
		Changes []string          `json:"changes"`
	}{Record: record, Changes: changes}
	js, err := json.Marshal(response)
	if err != nil {
		utils.SendErrorResponse(w, "unable to encode proxy configuration comparison")
		return
	}
	utils.SendJSONResponse(w, string(js))
}

func compareProxyConfigJSON(snapshot, current []byte) ([]string, error) {
	left := map[string]string{}
	right := map[string]string{}
	if err := flattenProxyJSON(snapshot, "$", left); err != nil {
		return nil, err
	}
	if len(current) > 0 {
		if err := flattenProxyJSON(current, "$", right); err != nil {
			return nil, err
		}
	}
	paths := map[string]bool{}
	for path, value := range left {
		if other, ok := right[path]; !ok || other != value {
			paths[path] = true
		}
	}
	for path := range right {
		if _, ok := left[path]; !ok {
			paths[path] = true
		}
	}
	changes := make([]string, 0, len(paths))
	for path := range paths {
		changes = append(changes, path)
	}
	sort.Strings(changes)
	return changes, nil
}

func flattenProxyJSON(data []byte, prefix string, values map[string]string) error {
	var value interface{}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	var visit func(interface{}, string)
	visit = func(node interface{}, path string) {
		switch typed := node.(type) {
		case map[string]interface{}:
			for key, child := range typed {
				visit(child, path+"."+key)
			}
		case []interface{}:
			for index, child := range typed {
				visit(child, fmt.Sprintf("%s[%d]", path, index))
			}
		default:
			encoded, _ := json.Marshal(typed)
			values[path] = string(encoded)
		}
	}
	visit(value, prefix)
	return nil
}

func handleProxyBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireAdminToolsAccess(w, r) {
		return
	}
	proxyQuotaMu.Lock()
	defer proxyQuotaMu.Unlock()
	data, _, err := readProxyBackup(r.FormValue("id"))
	if err != nil {
		utils.SendErrorResponse(w, "unable to read selected proxy snapshot")
		return
	}
	endpoint, err := decodeProxyEndpoint(data)
	if err != nil || (endpoint.ProxyType != dynamicproxy.ProxyTypeHost && endpoint.ProxyType != dynamicproxy.ProxyTypeRoot) {
		utils.SendErrorResponse(w, "snapshot contains an unsupported proxy rule")
		return
	}
	if endpoint.ProxyType == dynamicproxy.ProxyTypeRoot {
		endpoint.RootOrMatchingDomain = "/"
	}
	if _, err := proxyConfigPath(endpoint.RootOrMatchingDomain, endpoint.ProxyType); err != nil {
		utils.SendErrorResponse(w, "snapshot contains an invalid proxy domain")
		return
	}

	var previousEndpoint *dynamicproxy.ProxyEndpoint
	if endpoint.ProxyType == dynamicproxy.ProxyTypeHost {
		previousEndpoint, _ = dynamicProxyRouter.LoadProxy(endpoint.RootOrMatchingDomain)
		if previousEndpoint != nil {
			endpoint.CreatedBy = previousEndpoint.CreatedBy
		} else if err := checkHTTPProxyQuota(endpoint.CreatedBy, 1); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(endpoint)
	if err != nil {
		utils.SendErrorResponse(w, "unable to prepare proxy rule from snapshot")
		return
	}
	if endpoint.ProxyType == dynamicproxy.ProxyTypeHost {
		if previousEndpoint != nil {
			previousEndpoint.Remove()
		}
		if err := dynamicProxyRouter.AddProxyRouteToRuntime(prepared); err != nil {
			if previousEndpoint != nil {
				previousEndpoint.UpdateToRuntime()
			}
			utils.SendErrorResponse(w, "unable to restore proxy rule to runtime")
			return
		}
	} else {
		previousEndpoint = dynamicProxyRouter.Root
		if err := dynamicProxyRouter.SetProxyRouteAsRoot(prepared); err != nil {
			utils.SendErrorResponse(w, "unable to restore default site to runtime")
			return
		}
	}

	if err := SaveReverseProxyConfig(prepared); err != nil {
		if endpoint.ProxyType == dynamicproxy.ProxyTypeHost {
			prepared.Remove()
			if previousEndpoint != nil {
				previousEndpoint.UpdateToRuntime()
			}
		} else {
			dynamicProxyRouter.Root = previousEndpoint
		}
		utils.SendErrorResponse(w, "unable to save restored proxy configuration")
		return
	}
	if endpoint.ProxyType == dynamicproxy.ProxyTypeHost && ddosProtectionManager != nil {
		ddosProtectionManager.RemoveDomain(endpoint.RootOrMatchingDomain)
		ddosProtectionManager.ResumeAutoUnblock(prepared)
	}
	if loadBalancer != nil {
		loadBalancer.ResetSessions()
	}
	dynamicProxyRouter.UpdateSecondaryListeners()
	UpdateUptimeMonitorTargets()
	utils.SendOK(w)
}
