package sqlite

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	secretscompanion "github.com/greenpau/caddy-security-sqlite/plugins/secrets-sqlite"
	"github.com/greenpau/go-authcrunch-sqlite/credentials"
	"github.com/greenpau/go-authcrunch-sqlite/secrets"
	"github.com/spf13/cobra"
)

func securityTestCommand(t *testing.T) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	definition, ok := caddycmd.Commands()["security"]
	if !ok || definition.CobraFunc == nil {
		t.Fatal("security command group is not registered with Caddy")
	}
	cmd := &cobra.Command{Use: definition.Name, Short: definition.Short, Long: definition.Long, SilenceErrors: true, SilenceUsage: true}
	definition.CobraFunc(cmd)
	output := new(bytes.Buffer)
	cmd.SetOut(output)
	cmd.SetErr(output)
	return cmd, output
}

func registrationTestDirectory(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func sqliteCredentialsConfig(t *testing.T) *credentials.Config {
	t.Helper()
	return &credentials.Config{Name: "keys", Path: filepath.Join(registrationTestDirectory(t), "credentials.db"), Realm: "staff", Timeout: "5s"}
}

func sqliteSecretsTestConfig(t *testing.T) *secrets.Config {
	t.Helper()
	return &secrets.Config{Name: "signing", Path: filepath.Join(registrationTestDirectory(t), "secrets.db"), Record: "access", Timeout: "500ms"}
}

func sqliteSecretsTestModule(t *testing.T, cfg *secrets.Config) (*secretscompanion.SQLiteSecretsManager, context.CancelFunc) {
	t.Helper()
	m := &secretscompanion.SQLiteSecretsManager{Name: cfg.Name, Path: cfg.Path, Record: cfg.Record, Timeout: cfg.Timeout}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = m.Cleanup() })
	if err := m.Provision(ctx); err != nil {
		t.Fatal(err)
	}
	return m, cancel
}

func assertAdminRedacted(t *testing.T, data []byte, secrets []string) {
	t.Helper()
	for _, marker := range []string{"PRIVATE KEY", `"private_key"`, `\"private_key\"`} {
		if bytes.Contains(data, []byte(marker)) {
			t.Fatal("private material appeared in a public response, error, or log")
		}
	}
	for _, secret := range secrets {
		if secret != "" && bytes.Contains(data, []byte(secret)) {
			t.Fatal("sensitive value appeared in a response or log")
		}
	}
}

type rejectedResultWriter struct{}

func (rejectedResultWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }
