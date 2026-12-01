// Package sqlitefile declares the private file namespace of a SQLite backend.
package sqlitefile

import "github.com/greenpau/caddy-security/pkg/plugin"

func Config(path, compatibility string) plugin.FileStorageConfig {
	return plugin.FileStorageConfig{
		Path: path, Compatibility: "sqlite/" + compatibility,
		Sidecars: []string{"-journal", "-wal", "-shm"},
	}
}
