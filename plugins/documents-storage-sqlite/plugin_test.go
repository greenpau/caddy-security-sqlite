package documentsstorage_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	security "github.com/greenpau/caddy-security"
	companion "github.com/greenpau/caddy-security-sqlite/plugins/documents-storage-sqlite"
	"github.com/greenpau/caddy-security/pkg/plugin"
	"github.com/greenpau/go-authcrunch-sqlite/documentsstore"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestSQLiteDocumentsAdaptationAndDetachedFactory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault file.db")
	src := fmt.Sprintf(`{
	security {
		documents store "staff vault" {
			driver sqlite
			path %q
			timeout 4s
		}
	}
}`, path)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(src), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := new(caddy.Config)
	if err := json.Unmarshal(adapted, cfg); err != nil {
		t.Fatal(err)
	}
	app := new(security.App)
	if err := json.Unmarshal(cfg.AppsRaw["security"], app); err != nil {
		t.Fatal(err)
	}
	ctx, stop := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(stop)
	loaded, err := ctx.LoadModule(app, "DocumentsStoreConfigs")
	if err != nil {
		t.Fatal(err)
	}
	modules := loaded.([]any)
	if len(modules) != 1 {
		t.Fatal("adapted configuration did not resolve one SQLite module")
	}
	module, ok := modules[0].(*companion.SQLiteDocumentsStore)
	if !ok || module.Name != "staff vault" || module.Path != path || module.Timeout != "4s" {
		t.Fatal("adapted configuration changed the backend declaration")
	}
	factory, err := module.PrepareDocumentsStore()
	if err != nil || factory.DocumentsStoreName() != module.Name {
		t.Fatal("valid module did not prepare a named factory", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("adaptation opened the database", err)
	}
	module.Path = filepath.Join(dir, "another.db")
	file, err := factory.(plugin.FileStorage).StorageFile()
	if err != nil || file.Path != path || !slices.Equal(file.Sidecars, []string{"-journal", "-wal", "-shm"}) || file.Compatibility == "" {
		t.Fatal("prepared factory lost its detached file namespace", err)
	}
	settings := documents.Config{Store: "staff vault", PublicOrigin: "https://example.test", Realms: []string{"staff"}}
	store, err := factory.NewDocumentsStore(t.Context(), settings, "portal")
	if err != nil || !documents.ValidID(store.PortalID()) {
		t.Fatal("failed to open prepared database", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(module.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("factory used a changed path", err)
	}
}

func TestSQLiteDocumentsRejectsInvalidDeclarations(t *testing.T) {
	var module *companion.SQLiteDocumentsStore
	if err := module.Validate(); !errors.Is(err, documents.ErrConfig) {
		t.Fatal("nil module was accepted", err)
	}
	module = &companion.SQLiteDocumentsStore{Config: documentsstore.Config{Name: "vault", Path: "relative"}}
	if err := module.Validate(); !errors.Is(err, documents.ErrConfig) {
		t.Fatal("relative path was accepted", err)
	}
	for _, src := range []string{"", "vault extra {\n}", "vault {\n path {\n unexpected token\n }\n}", "vault {\n path relative\n}", "vault {\n path /private/vault.db\n path /private/extra.db\n}"} {
		if err := module.UnmarshalCaddyfile(caddyfile.NewTestDispenser(src)); err == nil {
			t.Errorf("invalid declaration accepted: %q", src)
		}
	}
}
