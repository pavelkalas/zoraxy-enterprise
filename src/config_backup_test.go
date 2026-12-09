package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
)

func TestFullBackupIncludesConsistentDatabase(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDatabase(filepath.Join(dir, "source.db"), database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	log, err := logger.NewLogger("test", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	oldDB, oldAgent, oldConf, oldLogger := sysdb, authAgent, CONF_FOLDER, SystemWideLogger
	oldDBPath := *path_database
	oldUUIDPath := *path_uuid
	t.Cleanup(func() {
		sysdb, authAgent, CONF_FOLDER, SystemWideLogger = oldDB, oldAgent, oldConf, oldLogger
		*path_database = oldDBPath
		*path_uuid = oldUUIDPath
	})
	sysdb, SystemWideLogger = db, log
	if err := db.NewTable("settings"); err != nil {
		t.Fatal(err)
	}
	*path_database = filepath.Join(dir, "source.db")
	*path_uuid = filepath.Join(dir, "sys.uuid")
	writeRestoreTestFile(t, *path_uuid, "12345678-1234-1234-1234-123456789abc")
	authAgent = auth.NewAuthenticationAgent("test-session", []byte("0123456789abcdef0123456789abcdef"), db, false, log, func(w http.ResponseWriter, r *http.Request) {})
	if err := authAgent.CreateUserAccountFull("admin", "test-password", "", auth.DefaultRoleName, false); err != nil {
		t.Fatal(err)
	}
	CONF_FOLDER = filepath.Join(dir, "custom-conf")
	if err := os.Mkdir(CONF_FOLDER, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(CONF_FOLDER, "test.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	ExportConfigAsZip(unauthorized, httptest.NewRequest(http.MethodGet, "/api/conf/export?includeDB=true", nil))
	if unauthorized.Header().Get("Content-Type") == "application/zip" {
		t.Fatal("unauthenticated request received a backup")
	}
	login := httptest.NewRecorder()
	authAgent.LoginUserByRequest(login, httptest.NewRequest(http.MethodGet, "/", nil), "admin", false)
	req := httptest.NewRequest(http.MethodGet, "/api/conf/export?includeDB=true", nil)
	for _, cookie := range login.Result().Cookies() {
		req.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	ExportConfigAsZip(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("backup failed: %d %s", response.Code, response.Body.String())
	}
	archive, err := zip.NewReader(bytes.NewReader(response.Body.Bytes()), int64(response.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	foundConfig, foundDB := false, false
	for _, item := range archive.File {
		switch item.Name {
		case "conf/test.json":
			foundConfig = true
		case "sys.db":
			reader, err := item.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "restored.db")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			restored, err := database.NewDatabase(path, database.GetRecommendedBackendType())
			if err != nil {
				t.Fatal(err)
			}
			foundDB = restored.TableExists("auth")
			restored.Close()
		}
	}
	if !foundConfig || !foundDB {
		t.Fatalf("missing config or valid database: config=%v db=%v", foundConfig, foundDB)
	}

	restore := func(confirm, digest string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("file", "backup.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(response.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		if confirm != "" {
			writer.WriteField("confirm", confirm)
			writer.WriteField("digest", digest)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/conf/import", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		for _, cookie := range login.Result().Cookies() {
			request.AddCookie(cookie)
		}
		recorder := httptest.NewRecorder()
		ImportConfigFromZip(recorder, request)
		return recorder
	}
	previewResponse := restore("", "")
	if previewResponse.Code != http.StatusOK {
		t.Fatalf("preview failed: %s", previewResponse.Body.String())
	}
	var preview restorePreview
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil || preview.Staged || !preview.Database || !preview.SystemUUID {
		t.Fatalf("unexpected preview: %+v, %v", preview, err)
	}
	if bad := restore("restore", "incorrect"); bad.Code != http.StatusConflict {
		t.Fatalf("restore accepted changed archive: %d", bad.Code)
	}
	staged := restore("restore", preview.Digest)
	if staged.Code != http.StatusOK {
		t.Fatalf("staging failed: %s", staged.Body.String())
	}
	if err := json.Unmarshal(staged.Body.Bytes(), &preview); err != nil || !preview.Staged {
		t.Fatalf("restore was not staged: %+v, %v", preview, err)
	}
	requireRestoreTestFile(t, filepath.Join(CONF_FOLDER, "test.json"), "{}")
	if !db.TableExists("auth") {
		t.Fatal("live database was altered during staging")
	}
	backupDir, err := scheduledBackupDirectory(CONF_FOLDER)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := createScheduledBackup(2); err != nil {
			t.Fatal(err)
		}
	}
	files, err := listScheduledBackups(backupDir)
	if err != nil || len(files) != 2 {
		t.Fatalf("retention did not keep two backups: %v, %v", files, err)
	}
	latest, err := zip.OpenReader(filepath.Join(backupDir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer latest.Close()
	foundSnapshot := false
	for _, file := range latest.File {
		if file.Name == "sys.db" {
			foundSnapshot = true
		}
	}
	if !foundSnapshot {
		t.Fatal("scheduled backup is missing the database")
	}
	scheduleForm := url.Values{"enabled": {"true"}, "intervalHours": {"24"}, "retention": {"2"}}
	scheduleRequest := httptest.NewRequest(http.MethodPost, "/api/conf/schedule", strings.NewReader(scheduleForm.Encode()))
	scheduleRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range login.Result().Cookies() {
		scheduleRequest.AddCookie(cookie)
	}
	scheduleResponse := httptest.NewRecorder()
	handleBackupSchedule(scheduleResponse, scheduleRequest)
	if scheduleResponse.Code != http.StatusOK {
		t.Fatalf("unable to configure schedule: %s", scheduleResponse.Body.String())
	}
	schedule, _, err := loadBackupSchedule()
	if err != nil || !schedule.Enabled || schedule.Retention != 2 || schedule.IntervalHours != 24 {
		t.Fatalf("schedule was not persisted: %+v, %v", schedule, err)
	}
	db.Close()
	if err := applyPendingRestore(CONF_FOLDER, *path_database); err != nil {
		t.Fatalf("unable to apply staged archive: %v", err)
	}
	restored, err := database.NewDatabase(*path_database, database.GetRecommendedBackendType())
	if err != nil {
		t.Fatal(err)
	}
	if !restored.TableExists("auth") {
		t.Fatal("restored database is missing authentication")
	}
	restored.Close()
	requireRestoreTestFile(t, *path_uuid, "12345678-1234-1234-1234-123456789abc")
}
