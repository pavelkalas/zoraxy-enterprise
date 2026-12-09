package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type backupSchedule struct {
	Enabled       bool `json:"enabled"`
	IntervalHours int  `json:"intervalHours"`
	Retention     int  `json:"retention"`
}

type backupScheduleStatus struct {
	LastAttempt string `json:"lastAttempt"`
	LastSuccess string `json:"lastSuccess"`
	LastError   string `json:"lastError"`
}

var backupScheduleMu sync.Mutex
var backupSchedulerLifecycleMu sync.Mutex
var backupSchedulerStop chan struct{}
var backupSchedulerDone chan struct{}

func loadBackupSchedule() (backupSchedule, backupScheduleStatus, error) {
	schedule := backupSchedule{IntervalHours: 24, Retention: 7}
	var status backupScheduleStatus
	if sysdb.KeyExists("settings", "backup/schedule") {
		if err := sysdb.Read("settings", "backup/schedule", &schedule); err != nil {
			return schedule, status, err
		}
	}
	if schedule.IntervalHours < 1 || schedule.IntervalHours > 168 || schedule.Retention < 1 || schedule.Retention > 30 {
		return schedule, status, errors.New("invalid scheduled backup settings")
	}
	if sysdb.KeyExists("settings", "backup/status") {
		if err := sysdb.Read("settings", "backup/status", &status); err != nil {
			return schedule, status, err
		}
	}
	return schedule, status, nil
}

func scheduledBackupDirectory(conf string) (string, error) {
	absolute, err := filepath.Abs(conf)
	if err != nil {
		return "", err
	}
	if absolute == filepath.Dir(absolute) {
		return "", errors.New("configuration cannot be a filesystem root")
	}
	return filepath.Join(filepath.Dir(absolute), "."+filepath.Base(absolute)+".zoraxy-backups"), nil
}

func listScheduledBackups(dir string) ([]string, error) {
	exists, err := restorePathExists(dir)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []string{}, nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	result := []string{}
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if validScheduledBackupName(name) && info.Mode().IsRegular() {
			result = append(result, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(result)))
	return result, nil
}

func validScheduledBackupName(name string) bool {
	const prefix = "zoraxy-auto-"
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".zip") {
		return false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".zip")
	parsed, err := time.Parse("20060102T150405.000000000Z", stamp)
	return err == nil && parsed.Format("20060102T150405.000000000Z") == stamp
}

func createScheduledBackup(retention int) error {
	directory, err := scheduledBackupDirectory(CONF_FOLDER)
	if err != nil {
		return err
	}
	exists, err := restorePathExists(directory)
	if err != nil {
		return err
	}
	if !exists {
		if err := os.Mkdir(directory, 0700); err != nil {
			return err
		}
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return errors.New("scheduled backup path is not a directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	databaseWriter, err := backupDatabaseWriter()
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, ".backup-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer func() {
		if err := os.Remove(tempName); err != nil && !errors.Is(err, os.ErrNotExist) && SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("Backup", "Unable to remove temporary scheduled backup", err)
		}
	}()
	writeErr := writeConfigBackup(temp, CONF_FOLDER, databaseWriter)
	syncErr := temp.Sync()
	closeErr := temp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	name := "zoraxy-auto-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".zip"
	if err := restoreRename(tempName, filepath.Join(directory, name)); err != nil {
		return err
	}
	files, err := listScheduledBackups(directory)
	if err != nil {
		return err
	}
	for _, name := range files[min(retention, len(files)):] {
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			return fmt.Errorf("backup saved but old backup could not be removed: %w", err)
		}
	}
	return syncRestoreDir(directory)
}

func runScheduledBackup(schedule backupSchedule, status backupScheduleStatus) error {
	status.LastAttempt = time.Now().UTC().Format(time.RFC3339)
	err := createScheduledBackup(schedule.Retention)
	if err != nil {
		status.LastError = err.Error()
	} else {
		status.LastError = ""
		status.LastSuccess = time.Now().UTC().Format(time.RFC3339)
	}
	if writeErr := sysdb.Write("settings", "backup/status", status); writeErr != nil {
		return errors.Join(err, fmt.Errorf("unable to save backup status: %w", writeErr))
	}
	return err
}

func checkScheduledBackup() {
	backupScheduleMu.Lock()
	defer backupScheduleMu.Unlock()
	schedule, status, err := loadBackupSchedule()
	if err == nil && schedule.Enabled {
		lastAttempt, parseErr := time.Parse(time.RFC3339, status.LastAttempt)
		if status.LastAttempt != "" && parseErr != nil {
			err = errors.New("invalid scheduled backup timestamp")
		} else if status.LastAttempt == "" || (status.LastError != "" && time.Since(lastAttempt) >= 5*time.Minute) ||
			(status.LastError == "" && time.Since(lastAttempt) >= time.Duration(schedule.IntervalHours)*time.Hour) {
			err = runScheduledBackup(schedule, status)
		}
	}
	if err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Scheduled backup failed", err)
	}
}

func startBackupScheduler() {
	backupSchedulerLifecycleMu.Lock()
	defer backupSchedulerLifecycleMu.Unlock()
	backupSchedulerStop = make(chan struct{})
	backupSchedulerDone = make(chan struct{})
	stop, done := backupSchedulerStop, backupSchedulerDone
	go func() {
		defer close(done)
		checkScheduledBackup()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				checkScheduledBackup()
			case <-stop:
				return
			}
		}
	}()
}

func stopBackupScheduler() {
	backupSchedulerLifecycleMu.Lock()
	stop, done := backupSchedulerStop, backupSchedulerDone
	backupSchedulerStop, backupSchedulerDone = nil, nil
	backupSchedulerLifecycleMu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}
}

func handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	if !requireAdminToolsAccess(w, r) {
		return
	}
	backupScheduleMu.Lock()
	defer backupScheduleMu.Unlock()
	schedule, status, err := loadBackupSchedule()
	if err != nil {
		http.Error(w, "unable to load backup schedule", http.StatusInternalServerError)
		return
	}
	switch r.Method {
	case http.MethodPost:
		enabled, err := strconv.ParseBool(r.FormValue("enabled"))
		if err != nil {
			http.Error(w, "invalid enabled value", http.StatusBadRequest)
			return
		}
		interval, err := strconv.Atoi(r.FormValue("intervalHours"))
		if err != nil || interval < 1 || interval > 168 {
			http.Error(w, "interval must be between 1 and 168 hours", http.StatusBadRequest)
			return
		}
		retention, err := strconv.Atoi(r.FormValue("retention"))
		if err != nil || retention < 1 || retention > 30 {
			http.Error(w, "retention must be between 1 and 30 backups", http.StatusBadRequest)
			return
		}
		schedule = backupSchedule{Enabled: enabled, IntervalHours: interval, Retention: retention}
		if err := sysdb.Write("settings", "backup/schedule", schedule); err != nil {
			http.Error(w, "unable to save backup schedule", http.StatusInternalServerError)
			return
		}
	case http.MethodGet:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	directory, err := scheduledBackupDirectory(CONF_FOLDER)
	if err != nil {
		http.Error(w, "invalid backup directory", http.StatusInternalServerError)
		return
	}
	files, err := listScheduledBackups(directory)
	if err != nil {
		http.Error(w, "unable to list scheduled backups", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(struct {
		Schedule  backupSchedule       `json:"schedule"`
		Status    backupScheduleStatus `json:"status"`
		Directory string               `json:"directory"`
		Files     []string             `json:"files"`
	}{schedule, status, directory, files}); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to write backup schedule response", err)
	}
}

func handleRunScheduledBackup(w http.ResponseWriter, r *http.Request) {
	if !requireAdminToolsAccess(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	backupScheduleMu.Lock()
	defer backupScheduleMu.Unlock()
	schedule, status, err := loadBackupSchedule()
	if err == nil {
		err = runScheduledBackup(schedule, status)
	}
	if err != nil {
		if SystemWideLogger != nil {
			SystemWideLogger.PrintAndLog("Backup", "Manual backup failed", err)
		}
		http.Error(w, "backup failed; see backup status or server log", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := io.WriteString(w, `{"ok":true}`); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to write backup response", err)
	}
}

func handleDownloadScheduledBackup(w http.ResponseWriter, r *http.Request) {
	if !requireAdminToolsAccess(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := r.URL.Query().Get("name")
	if filepath.Base(name) != name || !validScheduledBackupName(name) {
		http.Error(w, "invalid backup name", http.StatusBadRequest)
		return
	}
	directory, err := scheduledBackupDirectory(CONF_FOLDER)
	if err != nil {
		http.Error(w, "invalid backup directory", http.StatusInternalServerError)
		return
	}
	if exists, err := restorePathExists(directory); err != nil || !exists {
		http.Error(w, "backup directory unavailable", http.StatusNotFound)
		return
	}
	filename := filepath.Join(directory, name)
	info, err := os.Lstat(filename)
	if err != nil || !info.Mode().IsRegular() {
		http.Error(w, "backup not found", http.StatusNotFound)
		return
	}
	file, err := os.Open(filename)
	if err != nil {
		http.Error(w, "backup unavailable", http.StatusInternalServerError)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if _, err := io.Copy(w, file); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to send scheduled backup", err)
	}
}
