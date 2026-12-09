package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/database/dbbolt"
	"imuslab.com/zoraxy/mod/database/dbinc"
)

const (
	maxRestoreUpload     = 256 << 20
	maxRestoreExpanded   = 1 << 30
	maxRestoreFiles      = 20000
	maxRestoreDiffOutput = 200
)

var fullRestoreMu sync.Mutex

type restorePreview struct {
	Added      int      `json:"added"`
	Changed    int      `json:"changed"`
	Removed    int      `json:"removed"`
	Files      []string `json:"files"`
	Database   bool     `json:"database"`
	SystemUUID bool     `json:"systemUUID"`
	Truncated  bool     `json:"truncated"`
	Staged     bool     `json:"staged"`
	Digest     string   `json:"digest"`
}

type restoreJournal struct {
	State            string `json:"state"`
	HadConfig        bool   `json:"hadConfig"`
	HadDatabase      bool   `json:"hadDatabase"`
	HasDatabase      bool   `json:"hasDatabase"`
	DatabaseInConfig bool   `json:"databaseInConfig"`
	HadUUID          bool   `json:"hadUUID"`
	HasUUID          bool   `json:"hasUUID"`
	UUIDInConfig     bool   `json:"uuidInConfig"`
}

type restoreMetadata struct {
	ConfigPath   string `json:"configPath"`
	DatabasePath string `json:"databasePath"`
	UUIDPath     string `json:"uuidPath"`
}

func restorePaths(conf, database string) (string, string, string, error) {
	conf, err := filepath.Abs(conf)
	if err != nil {
		return "", "", "", err
	}
	database, err = filepath.Abs(database)
	if err != nil {
		return "", "", "", err
	}
	if conf == filepath.Dir(conf) || conf == database {
		return "", "", "", errors.New("configuration path cannot be a filesystem root or the database file")
	}
	return conf, database, conf + ".zoraxy-restore-pending", nil
}

func restoreWithin(root, target string) (string, bool) {
	rel, err := filepath.Rel(root, target)
	return rel, err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func restorePathExists(name string) (bool, error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("symbolic link is not supported: %s", name)
	}
	return true, nil
}

func extractRestoreArchive(reader io.ReaderAt, size int64, stage string) (bool, error) {
	archive, err := zip.NewReader(reader, size)
	if err != nil {
		return false, fmt.Errorf("invalid ZIP archive: %w", err)
	}
	if len(archive.File) == 0 || len(archive.File) > maxRestoreFiles {
		return false, errors.New("archive contains an invalid number of entries")
	}
	configDir := filepath.Join(stage, "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		return false, err
	}
	var expanded uint64
	hasDatabase, hasConfig := false, false
	seen := map[string]bool{}
	for _, entry := range archive.File {
		name := entry.Name
		if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
			return false, errors.New("archive contains an invalid path")
		}
		clean := path.Clean(name)
		if clean != strings.TrimSuffix(name, "/") || clean == "." || strings.HasPrefix(clean, "../") {
			return false, errors.New("archive contains an unsafe path")
		}
		key := strings.ToLower(clean)
		if seen[key] {
			return false, errors.New("archive contains duplicate paths")
		}
		seen[key] = true
		if entry.Mode()&os.ModeSymlink != 0 || (!entry.FileInfo().IsDir() && !entry.Mode().IsRegular()) {
			return false, errors.New("archive contains a non-regular file")
		}
		var destination string
		switch {
		case clean == "sys.db" && !entry.FileInfo().IsDir():
			destination = filepath.Join(stage, "database")
			hasDatabase = true
		case clean == "sys.uuid" && !entry.FileInfo().IsDir():
			if entry.UncompressedSize64 > 128 {
				return false, errors.New("system UUID is too large")
			}
			destination = filepath.Join(stage, "uuid")
		case clean == "conf" && entry.FileInfo().IsDir():
			continue
		case strings.HasPrefix(clean, "conf/"):
			rel := strings.TrimPrefix(clean, "conf/")
			destination = filepath.Join(configDir, filepath.FromSlash(rel))
		default:
			return false, errors.New("archive must contain only conf/ files and optional sys.db")
		}
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(destination, 0700); err != nil {
				return false, err
			}
			continue
		}
		if clean != "sys.db" && clean != "sys.uuid" {
			hasConfig = true
		}
		if entry.UncompressedSize64 > maxRestoreExpanded || expanded > maxRestoreExpanded-entry.UncompressedSize64 {
			return false, errors.New("archive exceeds the expanded size limit")
		}
		expanded += entry.UncompressedSize64
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return false, err
		}
		input, err := entry.Open()
		if err != nil {
			return false, err
		}
		mode := os.FileMode(0600)
		if entry.Mode().Perm()&0100 != 0 {
			mode |= 0100
		}
		output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			input.Close()
			return false, err
		}
		written, copyErr := io.Copy(output, io.LimitReader(input, int64(entry.UncompressedSize64)+1))
		inputErr := input.Close()
		outputErr := output.Close()
		if copyErr != nil || inputErr != nil || outputErr != nil {
			return false, errors.Join(copyErr, inputErr, outputErr)
		}
		if uint64(written) != entry.UncompressedSize64 {
			return false, errors.New("archive entry has an invalid size")
		}
		if clean == "sys.uuid" {
			value, err := os.ReadFile(destination)
			if err != nil {
				return false, err
			}
			if _, err := uuid.Parse(strings.TrimSpace(string(value))); err != nil {
				return false, errors.New("invalid system UUID")
			}
		}
		if backupJSONNeedsValidation(clean) {
			if entry.UncompressedSize64 > 64<<20 {
				return false, fmt.Errorf("JSON configuration is too large: %s", clean)
			}
			data, err := os.ReadFile(destination)
			if err != nil {
				return false, err
			}
			if err := validateBackupJSON(clean, data); err != nil {
				return false, err
			}
		}
	}
	if !hasConfig {
		return false, errors.New("archive contains no configuration files")
	}
	if hasDatabase {
		db, err := bolt.Open(filepath.Join(stage, "database"), 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
		if err != nil {
			return false, fmt.Errorf("invalid BoltDB database: %w", err)
		}
		err = db.View(func(tx *bolt.Tx) error {
			var checkFailure error
			for checkErr := range tx.Check() {
				if checkFailure == nil && checkErr != nil {
					checkFailure = checkErr
				}
			}
			if checkFailure != nil {
				return checkFailure
			}
			if tx.Bucket([]byte("auth")) == nil {
				return errors.New("database has no authentication table")
			}
			return nil
		})
		closeErr := db.Close()
		if err != nil || closeErr != nil {
			return false, fmt.Errorf("invalid database: %w", errors.Join(err, closeErr))
		}
	}
	return hasDatabase, nil
}

func syncRestoreDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(syncErr, closeErr)
}

func copyRestoreFile(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		input.Close()
		return err
	}
	_, copyErr := io.Copy(output, input)
	syncErr := output.Sync()
	closeErr := output.Close()
	inputErr := input.Close()
	if err := errors.Join(copyErr, syncErr, closeErr, inputErr); err != nil {
		if removeErr := os.Remove(target); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return errors.Join(err, removeErr)
		}
		return err
	}
	return syncRestoreDir(filepath.Dir(target))
}

func writeRestoreMarker(filename string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(filename), ".restore-marker-")
	if err != nil {
		return err
	}
	temp := file.Name()
	defer os.Remove(temp)
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	return restoreRename(temp, filename)
}

func restoreRename(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := syncRestoreDir(filepath.Dir(from)); err != nil {
		return err
	}
	if filepath.Dir(from) != filepath.Dir(to) {
		return syncRestoreDir(filepath.Dir(to))
	}
	return nil
}

func rollbackRestoreFile(target string, existed bool) error {
	previous := target + ".zoraxy-restore-previous"
	staged := target + ".zoraxy-restore-new"
	previousExists, err := restorePathExists(previous)
	if err != nil {
		return err
	}
	targetExists, err := restorePathExists(target)
	if err != nil {
		return err
	}
	newExists, err := restorePathExists(staged)
	if err != nil {
		return err
	}
	if (previousExists || (!existed && !newExists)) && targetExists {
		if err := os.Remove(target); err != nil {
			return err
		}
	}
	if previousExists {
		if err := restoreRename(previous, target); err != nil {
			return err
		}
	}
	if newExists {
		if err := os.Remove(staged); err != nil {
			return err
		}
	}
	return nil
}

func rollbackPendingRestore(conf, dbPath, uuidPath, pending string, journal restoreJournal) error {
	previousConfig := filepath.Join(pending, "previous-config")
	if journal.HasUUID && !journal.UUIDInConfig {
		if err := rollbackRestoreFile(uuidPath, journal.HadUUID); err != nil {
			return err
		}
	}
	if journal.HasDatabase && !journal.DatabaseInConfig {
		if err := rollbackRestoreFile(dbPath, journal.HadDatabase); err != nil {
			return err
		}
	}
	previousExists, err := restorePathExists(previousConfig)
	if err != nil {
		return err
	}
	currentExists, err := restorePathExists(conf)
	if err != nil {
		return err
	}
	stageExists, err := restorePathExists(filepath.Join(pending, "config"))
	if err != nil {
		return err
	}
	if previousExists || (!journal.HadConfig && !stageExists) {
		if currentExists {
			if err := restoreRename(conf, filepath.Join(pending, "discarded-config")); err != nil {
				return err
			}
		}
	}
	if previousExists {
		if err := restoreRename(previousConfig, conf); err != nil {
			return err
		}
	}
	return nil
}

func finishPendingRestore(conf, dbPath, uuidPath, pending string, journal restoreJournal) error {
	suffix := ".old_" + time.Now().UTC().Format("20060102T150405.000000000Z")
	pairs := [][2]string{{filepath.Join(pending, "previous-config"), conf + suffix}}
	if journal.HasDatabase && !journal.DatabaseInConfig {
		pairs = append(pairs, [2]string{dbPath + ".zoraxy-restore-previous", dbPath + suffix})
	}
	if journal.HasUUID && !journal.UUIDInConfig {
		pairs = append(pairs, [2]string{uuidPath + ".zoraxy-restore-previous", uuidPath + suffix})
	}
	for _, pair := range pairs {
		exists, err := restorePathExists(pair[0])
		if err != nil {
			return err
		}
		if exists {
			targetExists, err := restorePathExists(pair[1])
			if err != nil || targetExists {
				return fmt.Errorf("previous backup target unavailable: %s", pair[1])
			}
			if err := restoreRename(pair[0], pair[1]); err != nil {
				return err
			}
			fmt.Printf("Previous configuration retained at %s\n", pair[1])
		}
	}
	return cleanupPendingRestore(pending)
}

func cleanupPendingRestore(pending string) error {
	discard, err := os.MkdirTemp(filepath.Dir(pending), "."+filepath.Base(pending)+".finished-")
	if err != nil {
		return err
	}
	if err := os.Remove(discard); err != nil {
		return err
	}
	if err := restoreRename(pending, discard); err != nil {
		return err
	}
	if err := os.RemoveAll(discard); err != nil {
		return fmt.Errorf("unable to remove completed restore staging directory %s: %w", discard, err)
	}
	return syncRestoreDir(filepath.Dir(pending))
}

func prepareEmbeddedRestore(source, config, relative string) error {
	target := filepath.Join(config, relative)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return copyRestoreFile(source, target)
}

// applyPendingRestore runs before the database or configuration is opened.
func applyPendingRestore(confArg, dbArg string) error {
	conf, dbPath, pending, err := restorePaths(confArg, dbArg)
	if err != nil {
		return err
	}
	exists, err := restorePathExists(pending)
	if err != nil || !exists {
		return err
	}
	uuidPath, err := filepath.Abs(*path_uuid)
	if err != nil || uuidPath == conf || uuidPath == dbPath {
		return errors.New("invalid system UUID path")
	}
	metadataData, err := os.ReadFile(filepath.Join(pending, "metadata.json"))
	if err != nil {
		return fmt.Errorf("restore metadata unavailable: %w", err)
	}
	var metadata restoreMetadata
	if err := json.Unmarshal(metadataData, &metadata); err != nil {
		return fmt.Errorf("invalid restore metadata: %w", err)
	}
	if metadata.ConfigPath != conf || metadata.DatabasePath != dbPath || metadata.UUIDPath != uuidPath {
		return errors.New("restore paths do not match the paths used when the backup was staged")
	}
	journalPath := filepath.Join(pending, "journal.json")
	journalData, err := os.ReadFile(journalPath)
	if err == nil {
		var journal restoreJournal
		if err := json.Unmarshal(journalData, &journal); err != nil {
			return fmt.Errorf("invalid restore journal: %w", err)
		}
		committed, err := restorePathExists(filepath.Join(pending, "committed"))
		if err != nil {
			return err
		}
		if committed {
			return finishPendingRestore(conf, dbPath, uuidPath, pending, journal)
		}
		if err := rollbackPendingRestore(conf, dbPath, uuidPath, pending, journal); err != nil {
			return fmt.Errorf("unable to roll back interrupted restore: %w", err)
		}
		fmt.Println("Interrupted configuration restore rolled back.")
		return cleanupPendingRestore(pending)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stagedConfig := filepath.Join(pending, "config")
	stagedDB := filepath.Join(pending, "database")
	stagedUUID := filepath.Join(pending, "uuid")
	hasConfig, err := restorePathExists(stagedConfig)
	if err != nil || !hasConfig {
		return errors.New("staged configuration is missing")
	}
	hasDB, err := restorePathExists(stagedDB)
	if err != nil {
		return err
	}
	if hasDB && (*databaseBackend == "leveldb" || (*databaseBackend != "boltdb" && database.GetRecommendedBackendType() != dbinc.BackendBoltDB)) {
		return errors.New("staged database requires the BoltDB backend")
	}
	hasUUID, err := restorePathExists(stagedUUID)
	if err != nil {
		return err
	}
	hadConfig, err := restorePathExists(conf)
	if err != nil {
		return err
	}
	hadDB, err := restorePathExists(dbPath)
	if err != nil {
		return err
	}
	hadUUID, err := restorePathExists(uuidPath)
	if err != nil {
		return err
	}
	dbRelative, dbInside := restoreWithin(conf, dbPath)
	uuidRelative, uuidInside := restoreWithin(conf, uuidPath)
	journal := restoreJournal{State: "applying", HadConfig: hadConfig, HadDatabase: hadDB, HasDatabase: hasDB, DatabaseInConfig: dbInside, HadUUID: hadUUID, HasUUID: hasUUID, UUIDInConfig: uuidInside}
	if dbInside && !hasDB {
		return errors.New("cannot replace configuration containing a database without a full backup")
	}
	newDB := dbPath + ".zoraxy-restore-new"
	if hasDB && dbInside {
		if err := prepareEmbeddedRestore(stagedDB, stagedConfig, dbRelative); err != nil {
			return err
		}
	} else if hasDB {
		for _, name := range []string{newDB, dbPath + ".zoraxy-restore-previous"} {
			exists, err := restorePathExists(name)
			if err != nil || exists {
				return fmt.Errorf("restore temporary path is unavailable: %s", name)
			}
		}
	}
	if uuidInside && hasUUID {
		if err := prepareEmbeddedRestore(stagedUUID, stagedConfig, uuidRelative); err != nil {
			return err
		}
	} else if uuidInside && hadUUID {
		targetExists, err := restorePathExists(filepath.Join(stagedConfig, uuidRelative))
		if err != nil {
			return err
		}
		if !targetExists {
			if err := prepareEmbeddedRestore(uuidPath, stagedConfig, uuidRelative); err != nil {
				return err
			}
		}
	} else if hasUUID {
		for _, name := range []string{uuidPath + ".zoraxy-restore-new", uuidPath + ".zoraxy-restore-previous"} {
			exists, err := restorePathExists(name)
			if err != nil || exists {
				return fmt.Errorf("restore temporary path is unavailable: %s", name)
			}
		}
	}
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	if err := writeRestoreMarker(journalPath, data); err != nil {
		return err
	}
	apply := func() error {
		if hasDB && !dbInside {
			if err := copyRestoreFile(stagedDB, newDB); err != nil {
				return err
			}
		}
		if hasUUID && !uuidInside {
			if err := copyRestoreFile(stagedUUID, uuidPath+".zoraxy-restore-new"); err != nil {
				return err
			}
		}
		if hadConfig {
			if err := restoreRename(conf, filepath.Join(pending, "previous-config")); err != nil {
				return err
			}
		}
		if err := restoreRename(stagedConfig, conf); err != nil {
			return err
		}
		if hasDB && !dbInside {
			if hadDB {
				if err := restoreRename(dbPath, dbPath+".zoraxy-restore-previous"); err != nil {
					return err
				}
			}
			if err := restoreRename(newDB, dbPath); err != nil {
				return err
			}
		}
		if hasUUID && !uuidInside {
			if hadUUID {
				if err := restoreRename(uuidPath, uuidPath+".zoraxy-restore-previous"); err != nil {
					return err
				}
			}
			if err := restoreRename(uuidPath+".zoraxy-restore-new", uuidPath); err != nil {
				return err
			}
		}
		return writeRestoreMarker(filepath.Join(pending, "committed"), []byte("committed\n"))
	}
	if err := apply(); err != nil {
		committedPath := filepath.Join(pending, "committed")
		if removeErr := os.Remove(committedPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("restore completion state could not be cleared: %w", removeErr)
		}
		if syncErr := syncRestoreDir(pending); syncErr != nil {
			return fmt.Errorf("restore completion state could not be synced: %w", syncErr)
		}
		if rollbackErr := rollbackPendingRestore(conf, dbPath, uuidPath, pending, journal); rollbackErr != nil {
			return fmt.Errorf("restore failed: %v; rollback failed: %w", err, rollbackErr)
		}
		if removeErr := cleanupPendingRestore(pending); removeErr != nil {
			return errors.Join(err, removeErr)
		}
		return fmt.Errorf("restore failed and was rolled back: %w", err)
	}
	fmt.Println("Configuration restore applied successfully.")
	return finishPendingRestore(conf, dbPath, uuidPath, pending, journal)
}

func fileHash(name string) ([32]byte, error) {
	var result [32]byte
	file, err := os.Open(name)
	if err != nil {
		return result, err
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil {
		return result, errors.Join(copyErr, closeErr)
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}

func compareRestoreConfig(current, staged string, hasDatabase bool) (restorePreview, error) {
	result := restorePreview{Database: hasDatabase, Files: []string{}}
	collect := func(root string) (map[string][32]byte, error) {
		files := map[string][32]byte{}
		err := filepath.Walk(root, func(name string, info os.FileInfo, err error) error {
			if errors.Is(err, os.ErrNotExist) && name == root {
				return nil
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
				return errors.New("configuration contains a symbolic link or non-regular file")
			}
			if info.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			hash, err := fileHash(name)
			if err != nil {
				return err
			}
			files[filepath.ToSlash(rel)] = hash
			return nil
		})
		return files, err
	}
	oldFiles, err := collect(current)
	if err != nil {
		return result, err
	}
	newFiles, err := collect(staged)
	if err != nil {
		return result, err
	}
	var changes []string
	for name, hash := range newFiles {
		oldHash, ok := oldFiles[name]
		if !ok {
			result.Added++
			changes = append(changes, "Added: "+name)
		} else if hash != oldHash {
			result.Changed++
			changes = append(changes, "Changed: "+name)
		}
	}
	for name := range oldFiles {
		if _, ok := newFiles[name]; !ok {
			result.Removed++
			changes = append(changes, "Removed: "+name)
		}
	}
	sort.Strings(changes)
	if len(changes) > maxRestoreDiffOutput {
		result.Truncated = true
		changes = changes[:maxRestoreDiffOutput]
	}
	result.Files = changes
	return result, nil
}

func handleConfigRestore(w http.ResponseWriter, r *http.Request) {
	if !requireAdminToolsAccess(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRestoreUpload)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		http.Error(w, "invalid or oversized backup upload", http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "backup file is required", http.StatusBadRequest)
		return
	}
	defer file.Close()
	if !strings.EqualFold(filepath.Ext(header.Filename), ".zip") || header.Size > maxRestoreUpload {
		http.Error(w, "invalid backup file", http.StatusBadRequest)
		return
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, io.NewSectionReader(file, 0, header.Size)); err != nil {
		http.Error(w, "unable to read backup file", http.StatusBadRequest)
		return
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if r.FormValue("confirm") == "restore" && r.FormValue("digest") != digest {
		http.Error(w, "backup changed since preview; preview it again", http.StatusConflict)
		return
	}
	fullRestoreMu.Lock()
	defer fullRestoreMu.Unlock()
	conf, dbPath, pending, err := restorePaths(CONF_FOLDER, *path_database)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	uuidPath, err := filepath.Abs(*path_uuid)
	if err != nil || uuidPath == conf || uuidPath == dbPath {
		http.Error(w, "invalid system UUID path", http.StatusBadRequest)
		return
	}
	stage, err := os.MkdirTemp(filepath.Dir(conf), "."+filepath.Base(conf)+".restore-")
	if err != nil {
		http.Error(w, "unable to create restore staging directory", http.StatusInternalServerError)
		return
	}
	defer func() {
		if stage != "" {
			if err := os.RemoveAll(stage); err != nil && SystemWideLogger != nil {
				SystemWideLogger.PrintAndLog("Backup", "Unable to clean restore staging directory", err)
			}
		}
	}()
	hasDB, err := extractRestoreArchive(file, header.Size, stage)
	if err != nil {
		http.Error(w, "backup validation failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	if hasDB {
		if sysdb == nil {
			http.Error(w, "database is unavailable", http.StatusServiceUnavailable)
			return
		}
		if _, ok := sysdb.Backend.(*dbbolt.Database); !ok {
			http.Error(w, "full restore requires the BoltDB backend", http.StatusBadRequest)
			return
		}
	}
	result, err := compareRestoreConfig(conf, filepath.Join(stage, "config"), hasDB)
	if err != nil {
		http.Error(w, "unable to compare current configuration: "+err.Error(), http.StatusInternalServerError)
		return
	}
	result.Digest = digest
	_, uuidErr := os.Stat(filepath.Join(stage, "uuid"))
	if uuidErr != nil && !errors.Is(uuidErr, os.ErrNotExist) {
		http.Error(w, "unable to inspect system UUID", http.StatusInternalServerError)
		return
	}
	result.SystemUUID = uuidErr == nil
	if r.FormValue("confirm") == "restore" {
		if exists, err := restorePathExists(pending); err != nil || exists {
			http.Error(w, "a restore is already pending or its path is unavailable", http.StatusConflict)
			return
		}
		if _, inside := restoreWithin(conf, dbPath); inside && !hasDB {
			http.Error(w, "database is inside the configuration directory; a full backup is required", http.StatusBadRequest)
			return
		}
		metadata, err := json.Marshal(restoreMetadata{ConfigPath: conf, DatabasePath: dbPath, UUIDPath: uuidPath})
		if err != nil {
			http.Error(w, "unable to prepare restore metadata", http.StatusInternalServerError)
			return
		}
		if err := writeRestoreMarker(filepath.Join(stage, "metadata.json"), metadata); err != nil {
			http.Error(w, "unable to save restore metadata", http.StatusInternalServerError)
			return
		}
		if err := os.Rename(stage, pending); err != nil {
			http.Error(w, "unable to stage restore", http.StatusInternalServerError)
			return
		}
		stage = ""
		result.Staged = true
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(result); err != nil && SystemWideLogger != nil {
		SystemWideLogger.PrintAndLog("Backup", "Unable to send restore preview", err)
	}
}
