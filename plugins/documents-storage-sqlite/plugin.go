// Package documentsstorage registers the SQLite File Vault module.
package documentsstorage

import (
	"context"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/greenpau/caddy-security-sqlite/internal/caddyfileutil"
	"github.com/greenpau/caddy-security-sqlite/internal/sqlitefile"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-sqlite/documentsstore"
	"github.com/greenpau/go-authcrunch-sqlite/documentsstore/parser"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func init() { caddy.RegisterModule(SQLiteDocumentsStore{}) }

// SQLiteDocumentsStore declares a named File Vault database.
type SQLiteDocumentsStore struct {
	documentsstore.Config
}

func (SQLiteDocumentsStore) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "security.documents_stores.sqlite",
		New: func() caddy.Module { return new(SQLiteDocumentsStore) },
	}
}

func (m *SQLiteDocumentsStore) Validate() error {
	_, err := m.PrepareDocumentsStore()
	return err
}

// UnmarshalCaddyfile delegates the complete named block to the backend parser.
func (m *SQLiteDocumentsStore) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() || d.Val() == "" || len(d.RemainingArgs()) != 0 {
		return d.Errf("expected documents store name")
	}
	name := d.Val()
	body, err := caddyfileutil.ReadFlatBlock(d, "documents store")
	if err != nil {
		return err
	}
	statements := []string{caddyfileutil.EncodeDirective([]string{"name", name})}
	for _, args := range body {
		statements = append(statements, caddyfileutil.EncodeDirective(args))
	}
	config, err := parser.NewSQLiteDocumentsStoreConfigFromDirectives(statements)
	if err != nil {
		return d.Errf("invalid SQLite documents store configuration")
	}
	m.Config = *config
	return nil
}

// PrepareDocumentsStore detaches the configuration for deferred portal setup.
func (m *SQLiteDocumentsStore) PrepareDocumentsStore() (plugin.DocumentsStoreFactory, error) {
	if m == nil {
		return nil, documents.ErrConfig
	}
	cfg := m.Config
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return factory{cfg: cfg}, nil
}

type factory struct {
	cfg documentsstore.Config
}

func (f factory) DocumentsStoreName() string { return f.cfg.Name }

func (f factory) StorageFile() (plugin.FileStorageConfig, error) {
	return sqlitefile.Config(f.cfg.Path, "documents"), nil
}

func (f factory) NewDocumentsStore(ctx context.Context, config documents.Config, name string) (documents.Backend, error) {
	store, err := documentsstore.New(ctx, f.cfg, config, name)
	if err != nil {
		return nil, err
	}
	return store, nil
}

var (
	_ caddy.Module                       = SQLiteDocumentsStore{}
	_ caddy.Validator                    = (*SQLiteDocumentsStore)(nil)
	_ caddyfile.Unmarshaler              = (*SQLiteDocumentsStore)(nil)
	_ plugin.DocumentsStoreBackendModule = (*SQLiteDocumentsStore)(nil)
	_ plugin.DocumentsStoreFactory       = factory{}
	_ plugin.FileStorage                 = factory{}
)
