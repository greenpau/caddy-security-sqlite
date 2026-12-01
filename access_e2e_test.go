package sqlite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/go-authcrunch-sqlite/credentials"
	"github.com/greenpau/go-authcrunch-sqlite/secrets"
)

func TestE2ECaddySQLiteSecretsAndCredentials(t *testing.T) {
	dir := registrationTestDirectory(t)
	keyConfig := &credentials.Config{Name: "keys", Realm: "staff", Path: filepath.Join(dir, "access.db")}
	secretConfig := &secrets.Config{Name: "keys", Record: "signing", Path: filepath.Join(dir, "secrets.db")}
	keyOutput := filepath.Join(dir, "key")
	run := func(input []byte, args ...string) {
		t.Helper()
		path := filepath.Join(dir, "input.json")
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		cmd, output := securityTestCommand(t)
		cmd.SetArgs(append(args, "--config", path))
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(output.Bytes(), []byte(dir)) {
			t.Fatal("private provisioning path appeared in output")
		}
	}
	setSecret := func(secret string) {
		run(sqliteSecretsInput(t, secretConfig, map[string]any{"key": secret}), "secrets", "put")
	}
	const first = "synthetic-square-caddy-first-secret-for-e2e-0123456789"
	const second = "synthetic-square-caddy-second-secret-for-e2e-0123456789"
	setSecret(first)
	run(sqliteAPIKeyDocument(t, keyConfig, sqliteAPIKeyIssueFields()), "api-key", "issue", "--output", keyOutput)
	data, err := os.ReadFile(keyOutput)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.TrimSuffix(string(data), "\n")
	if len(key) != 43 {
		t.Fatal("invalid private API key length")
	}

	origin, cert, privateKey, client := newCaddyTLS(t)
	source := fmt.Sprintf(`{
 admin off
 persist_config off
 auto_https off
 storage file_system %[1]q
 security {
  secrets sqlite keys {
   path %[2]q
   record signing
  }
  credential authenticator sqlite keys {
   path %[3]q
   realm staff
  }
  authorization policy api {
   crypto key verify secrets:keys:key
   with api key auth portal keys realm staff
   validate bearer header
   allow roles authp/user
   disable auth redirect
   enable strip token
  }
 }
}
%[4]s {
 tls %[5]q %[6]q
 route /protected {
  authorize with api
  respond "allowed"
 }
}
`, filepath.Join(t.TempDir(), "caddy"), secretConfig.Path, keyConfig.Path, origin, cert, privateKey)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(adapted, []byte(first)) || bytes.Contains(adapted, []byte(key)) {
		t.Fatal("adaptation serialized provisioned values")
	}
	load := func() {
		t.Helper()
		if err := caddy.Load(adapted, true); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})
	load()

	check := func(header, value, realm string, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/protected", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(header, value)
		if realm != "" {
			req.Header.Set("X-Auth-Realm", realm)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("HTTP status %d, want %d over verified TLS", response.StatusCode, status)
		}
	}
	sign := func(secret string) string {
		t.Helper()
		now := time.Now()
		value, err := jwt.NewWithClaims(jwt.SigningMethodHS512, jwt.MapClaims{
			"sub": "fixture", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"roles": []string{"authp/user"},
		}).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + value
	}
	previous, current := sign(first), sign(second)
	check("X-API-Key", key, "staff", 200)
	check("X-API-Key", key, "another", 401)
	check("Authorization", previous, "", 200)
	check("Authorization", current, "", 401)
	setSecret(second)
	check("Authorization", previous, "", 200)
	load()
	check("Authorization", previous, "", 401)
	check("Authorization", current, "", 200)
	run(sqliteAPIKeyDocument(t, keyConfig, map[string]any{"key_file": keyOutput}), "api-key", "revoke")
	check("X-API-Key", key, "staff", 401)

	// A failed secret reload leaves the currently serving configuration in place.
	unset, err := json.Marshal(map[string]any{"config": secretConfig})
	if err != nil {
		t.Fatal(err)
	}
	run(unset, "secrets", "delete")
	if err := caddy.Load(adapted, true); err == nil || strings.Contains(err.Error(), second) {
		t.Fatal("invalid secret reload was accepted or disclosed")
	}
	check("Authorization", current, "", 200)
}
