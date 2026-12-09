package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	bolt "go.etcd.io/bbolt"
	"imuslab.com/zoraxy/mod/database/dbbolt"
	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/streamproxy"
)

func backupJSONNeedsValidation(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".json") ||
		((strings.HasPrefix(lower, "conf/proxy/") || strings.HasPrefix(lower, "conf/streamproxy/")) && strings.HasSuffix(lower, ".config"))
}

func validateBackupJSON(name string, data []byte) error {
	if !json.Valid(data) {
		return fmt.Errorf("invalid JSON configuration: %s", name)
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".config") && strings.HasPrefix(lower, "conf/proxy/") {
		var endpoint *dynamicproxy.ProxyEndpoint
		if err := json.Unmarshal(data, &endpoint); err != nil || endpoint == nil ||
			(endpoint.ProxyType != dynamicproxy.ProxyTypeRoot && endpoint.ProxyType != dynamicproxy.ProxyTypeHost) {
			return fmt.Errorf("invalid HTTP proxy configuration: %s", name)
		}
	}
	if strings.HasSuffix(lower, ".config") && strings.HasPrefix(lower, "conf/streamproxy/") {
		var rule *streamproxy.ProxyRelayInstance
		if err := json.Unmarshal(data, &rule); err != nil || rule == nil {
			return fmt.Errorf("invalid stream proxy configuration: %s", name)
		}
	}
	return nil
}

func backupDatabaseWriter() (func(io.Writer) error, error) {
	if sysdb == nil {
		return nil, errors.New("database is unavailable")
	}
	backend, ok := sysdb.Backend.(*dbbolt.Database)
	if !ok {
		return nil, errors.New("full backup requires the BoltDB backend")
	}
	db, ok := backend.Db.(*bolt.DB)
	if !ok {
		return nil, errors.New("database snapshot is unavailable")
	}
	return func(destination io.Writer) error {
		return db.View(func(tx *bolt.Tx) error {
			_, err := tx.WriteTo(destination)
			return err
		})
	}, nil
}

type backupSizeWriter struct {
	writer io.Writer
	total  int64
}

func (w *backupSizeWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > maxRestoreUpload-(1<<20)-w.total {
		return 0, errors.New("backup exceeds the maximum restore upload size")
	}
	n, err := w.writer.Write(data)
	w.total += int64(n)
	return n, err
}

func writeConfigBackup(destination io.Writer, folder string, databaseWriter func(io.Writer) error) error {
	dbPath, err := filepath.Abs(*path_database)
	if err != nil {
		return err
	}
	uuidPath, err := filepath.Abs(*path_uuid)
	if err != nil {
		return err
	}
	archive := zip.NewWriter(&backupSizeWriter{writer: destination})
	var total int64
	var count int
	err = filepath.Walk(folder, func(filename string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if filename == folder {
			if !info.IsDir() {
				return errors.New("configuration path is not a directory")
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return errors.New("configuration contains a symbolic link or non-regular file")
		}
		absolute, err := filepath.Abs(filename)
		if err != nil {
			return err
		}
		if absolute == dbPath || (databaseWriter != nil && absolute == uuidPath) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() {
			return nil
		}
		count++
		if count >= maxRestoreFiles-1 || info.Size() < 0 || info.Size() > maxRestoreExpanded-total {
			return errors.New("configuration exceeds backup size or file count limits")
		}
		relative, err := filepath.Rel(folder, filename)
		if err != nil {
			return err
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = "conf/" + filepath.ToSlash(relative)
		header.Method = zip.Deflate
		validate := backupJSONNeedsValidation(header.Name)
		if validate && info.Size() > 64<<20 {
			return fmt.Errorf("JSON configuration is too large: %s", header.Name)
		}
		target, err := archive.CreateHeader(header)
		if err != nil {
			return err
		}
		source, err := os.Open(filename)
		if err != nil {
			return err
		}
		limit := maxRestoreExpanded - total + 1
		if validate && limit > (64<<20)+1 {
			limit = (64 << 20) + 1
		}
		input := io.Reader(io.LimitReader(source, limit))
		var jsonData bytes.Buffer
		if validate {
			input = io.TeeReader(input, &jsonData)
		}
		written, copyErr := io.Copy(target, input)
		closeErr := source.Close()
		if copyErr != nil || closeErr != nil {
			return errors.Join(copyErr, closeErr)
		}
		if written != info.Size() {
			return fmt.Errorf("configuration file changed while being backed up: %s", relative)
		}
		if validate {
			if err := validateBackupJSON(header.Name, jsonData.Bytes()); err != nil {
				return err
			}
		}
		total += written
		return nil
	})
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("configuration folder contains no files")
	}
	if databaseWriter != nil {
		file, err := archive.Create("sys.db")
		if err != nil {
			return err
		}
		if err := databaseWriter(&backupExpandedWriter{writer: file, remaining: maxRestoreExpanded - total - 128}); err != nil {
			return err
		}
		info, err := os.Lstat(uuidPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 128 {
			return errors.New("system UUID file is unavailable or invalid")
		}
		uuidFile, err := os.Open(uuidPath)
		if err != nil {
			return err
		}
		uuidData, readErr := io.ReadAll(io.LimitReader(uuidFile, 129))
		closeErr := uuidFile.Close()
		if readErr != nil || closeErr != nil {
			return errors.Join(readErr, closeErr)
		}
		if int64(len(uuidData)) != info.Size() {
			return errors.New("system UUID changed while being backed up")
		}
		if _, err := uuid.Parse(strings.TrimSpace(string(uuidData))); err != nil {
			return errors.New("system UUID file is invalid")
		}
		entry, err := archive.Create("sys.uuid")
		if err != nil {
			return err
		}
		if _, err := entry.Write(uuidData); err != nil {
			return err
		}
	}
	return archive.Close()
}

type backupExpandedWriter struct {
	writer    io.Writer
	remaining int64
}

func (w *backupExpandedWriter) Write(data []byte) (int, error) {
	if int64(len(data)) > w.remaining {
		return 0, errors.New("backup exceeds the expanded size limit")
	}
	n, err := w.writer.Write(data)
	w.remaining -= int64(n)
	return n, err
}
