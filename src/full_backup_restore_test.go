package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testArchiveEntry struct {
	name string
	data string
	mode os.FileMode
}

func testRestoreArchive(t *testing.T, entries []testArchiveEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestRestoreArchiveValidation(t *testing.T) {
	tests := []struct {
		name    string
		entries []testArchiveEntry
		valid   bool
	}{
		{"valid", []testArchiveEntry{{name: "conf/proxy/example.config", data: `{"ProxyType":1}`}}, true},
		{"traversal", []testArchiveEntry{{name: "conf/../../escape", data: "x"}}, false},
		{"absolute", []testArchiveEntry{{name: "/conf/file", data: "x"}}, false},
		{"windows path", []testArchiveEntry{{name: `conf\..\escape`, data: "x"}}, false},
		{"duplicate", []testArchiveEntry{{name: "conf/a", data: "a"}, {name: "conf/A", data: "b"}}, false},
		{"symlink", []testArchiveEntry{{name: "conf/link", data: "/etc", mode: os.ModeSymlink | 0777}}, false},
		{"invalid json", []testArchiveEntry{{name: "conf/proxy/example.config", data: "broken"}}, false},
		{"invalid database", []testArchiveEntry{{name: "conf/a", data: "a"}, {name: "sys.db", data: "broken"}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := testRestoreArchive(t, tc.entries)
			_, err := extractRestoreArchive(bytes.NewReader(data), int64(len(data)), t.TempDir())
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func writeRestoreTestFile(t *testing.T, filename, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func requireRestoreTestFile(t *testing.T, filename, want string) {
	t.Helper()
	data, err := os.ReadFile(filename)
	if err != nil || string(data) != want {
		t.Fatalf("%s = %q, err=%v; want %q", filename, data, err, want)
	}
}

func writeRestoreTestMetadata(t *testing.T, conf, db, pending string) {
	t.Helper()
	uuidPath := filepath.Join(filepath.Dir(conf), "sys.uuid")
	old := *path_uuid
	*path_uuid = uuidPath
	t.Cleanup(func() { *path_uuid = old })
	metadata, err := json.Marshal(restoreMetadata{ConfigPath: conf, DatabasePath: db, UUIDPath: uuidPath})
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestFile(t, filepath.Join(pending, "metadata.json"), string(metadata))
}

func TestApplyPendingRestore(t *testing.T) {
	dir := t.TempDir()
	conf, db, pending, err := restorePaths(filepath.Join(dir, "conf"), filepath.Join(dir, "sys.db"))
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestFile(t, filepath.Join(conf, "settings.json"), "old config")
	writeRestoreTestFile(t, db, "old database")
	writeRestoreTestFile(t, filepath.Join(pending, "config", "settings.json"), "new config")
	writeRestoreTestFile(t, filepath.Join(pending, "database"), "new database")
	writeRestoreTestMetadata(t, conf, db, pending)
	writeRestoreTestFile(t, *path_uuid, "old uuid")
	writeRestoreTestFile(t, filepath.Join(pending, "uuid"), "new uuid")
	if err := applyPendingRestore(conf, db); err != nil {
		t.Fatal(err)
	}
	requireRestoreTestFile(t, filepath.Join(conf, "settings.json"), "new config")
	requireRestoreTestFile(t, db, "new database")
	requireRestoreTestFile(t, *path_uuid, "new uuid")
	oldConf, _ := filepath.Glob(conf + ".old_*")
	oldDB, _ := filepath.Glob(db + ".old_*")
	if len(oldConf) != 1 || len(oldDB) != 1 {
		t.Fatalf("previous files not retained: %v %v", oldConf, oldDB)
	}
	requireRestoreTestFile(t, filepath.Join(oldConf[0], "settings.json"), "old config")
	requireRestoreTestFile(t, oldDB[0], "old database")
	oldUUID, _ := filepath.Glob(*path_uuid + ".old_*")
	if len(oldUUID) != 1 {
		t.Fatalf("previous UUID not retained: %v", oldUUID)
	}
	requireRestoreTestFile(t, oldUUID[0], "old uuid")
}

func TestInterruptedRestoreRollsBack(t *testing.T) {
	dir := t.TempDir()
	conf, db, pending, err := restorePaths(filepath.Join(dir, "conf"), filepath.Join(dir, "sys.db"))
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestFile(t, filepath.Join(pending, "previous-config", "settings.json"), "old config")
	writeRestoreTestFile(t, filepath.Join(conf, "settings.json"), "new config")
	writeRestoreTestFile(t, db+".zoraxy-restore-previous", "old database")
	writeRestoreTestFile(t, db, "new database")
	writeRestoreTestMetadata(t, conf, db, pending)
	journal, err := json.Marshal(restoreJournal{HadConfig: true, HadDatabase: true, HasDatabase: true})
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestFile(t, filepath.Join(pending, "journal.json"), string(journal))
	if err := applyPendingRestore(conf, db); err != nil {
		t.Fatal(err)
	}
	requireRestoreTestFile(t, filepath.Join(conf, "settings.json"), "old config")
	requireRestoreTestFile(t, db, "old database")
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatalf("restore stage was not cleaned: %v", err)
	}
}

func TestRestorePreviewDoesNotChangeCurrentConfig(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "current")
	staged := filepath.Join(dir, "staged")
	writeRestoreTestFile(t, filepath.Join(current, "old.json"), "old")
	writeRestoreTestFile(t, filepath.Join(staged, "new.json"), "new")
	preview, err := compareRestoreConfig(current, staged, false)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Added != 1 || preview.Removed != 1 || !strings.Contains(strings.Join(preview.Files, " "), "old.json") {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	requireRestoreTestFile(t, filepath.Join(current, "old.json"), "old")
}

func TestRestoreDatabaseAndUUIDInsideConfig(t *testing.T) {
	dir := t.TempDir()
	conf, db, pending, err := restorePaths(filepath.Join(dir, "conf"), filepath.Join(dir, "conf", "sys.db"))
	if err != nil {
		t.Fatal(err)
	}
	oldUUID := *path_uuid
	*path_uuid = filepath.Join(conf, "sys.uuid")
	t.Cleanup(func() { *path_uuid = oldUUID })
	metadata, err := json.Marshal(restoreMetadata{ConfigPath: conf, DatabasePath: db, UUIDPath: *path_uuid})
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestFile(t, filepath.Join(conf, "settings.json"), "old")
	writeRestoreTestFile(t, db, "old database")
	writeRestoreTestFile(t, *path_uuid, "old uuid")
	writeRestoreTestFile(t, filepath.Join(pending, "metadata.json"), string(metadata))
	writeRestoreTestFile(t, filepath.Join(pending, "config", "settings.json"), "new")
	writeRestoreTestFile(t, filepath.Join(pending, "database"), "new database")
	writeRestoreTestFile(t, filepath.Join(pending, "uuid"), "new uuid")
	if err := applyPendingRestore(conf, db); err != nil {
		t.Fatal(err)
	}
	requireRestoreTestFile(t, db, "new database")
	requireRestoreTestFile(t, *path_uuid, "new uuid")
	old, _ := filepath.Glob(conf + ".old_*")
	if len(old) != 1 {
		t.Fatalf("previous configuration missing: %v", old)
	}
	requireRestoreTestFile(t, filepath.Join(old[0], "sys.db"), "old database")
	requireRestoreTestFile(t, filepath.Join(old[0], "sys.uuid"), "old uuid")
}

func TestRestoreRejectsChangedPaths(t *testing.T) {
	dir := t.TempDir()
	conf, db, pending, err := restorePaths(filepath.Join(dir, "conf"), filepath.Join(dir, "sys.db"))
	if err != nil {
		t.Fatal(err)
	}
	writeRestoreTestMetadata(t, conf, db, pending)
	writeRestoreTestFile(t, filepath.Join(conf, "settings.json"), "old")
	writeRestoreTestFile(t, filepath.Join(pending, "config", "settings.json"), "new")
	if err := applyPendingRestore(conf, filepath.Join(dir, "different.db")); err == nil {
		t.Fatal("restore accepted a changed database path")
	}
	requireRestoreTestFile(t, filepath.Join(conf, "settings.json"), "old")
}
