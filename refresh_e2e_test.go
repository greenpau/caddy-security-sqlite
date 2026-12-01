package sqlite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/golang-jwt/jwt/v5"
	"github.com/greenpau/go-authcrunch/pkg/apiauth"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"golang.org/x/crypto/bcrypt"
)

func TestE2ECaddySQLiteRefreshAcrossRestarts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("AuthCrunch persistent root state requires durable directory synchronization")
	}
	const (
		password = "synthetic-refresh-lifecycle-password"
		signing  = "synthetic-caddy-dynamodb-refresh-signing-key-01234567890123456789"
		store    = "managed"
	)
	work := t.TempDir()
	if err := os.Chmod(work, 0700); err != nil {
		t.Fatal(err)
	}
	refreshPath := filepath.Join(work, "refresh.db")
	database := filepath.Join(work, "users.json")
	local, err := identity.NewDatabase(database)
	if err != nil {
		t.Fatal("prepare local account store:", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 8)
	if err != nil {
		t.Fatal("prepare fixture password:", err)
	}
	if err := local.AddUser(&requests.Request{User: requests.User{
		Username: "alice", Email: "alice@example.test", Password: "bcrypt:8:" + string(hash), Roles: []string{"authp/user"},
	}}); err != nil {
		t.Fatal("provision local account:", err)
	}
	origin, certPath, keyPath, client := newCaddyTLS(t)
	source := fmt.Sprintf(`{
	admin off
	persist_config off
	auto_https off
	storage file_system %[1]q
	log {
		level ERROR
	}
	security {
		state {
			directory %[2]q
		}
		local identity store accounts {
			realm local
			path %[3]q
		}
		token refresh store sqlite %[4]s {
			path %[5]q
			max sessions 2
			max rotations 8
		}
		authentication portal issue {
			enable identity store accounts
			crypto key sign-verify %[6]s
			token refresh {
				store %[4]s
				realms local
				public origin %[7]s
				base path /auth
				body transport enabled
				access lifetime 60
				idle timeout 180
				absolute timeout 300
				max sessions 2
				max rotations 8
			}
		}
	}
}
%[7]s {
	tls %[8]q %[9]q
	route /auth/* {
		authenticate with issue at /auth
	}
}
`, filepath.Join(work, "caddy"), filepath.Join(work, "state"), database,
		store, refreshPath, signing, origin, certPath, keyPath)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal("adapt refresh Caddyfile:", err)
	}
	start := func() {
		t.Helper()
		if err := caddy.Load(adapted, true); err != nil {
			t.Fatal("start Caddy with selected SQLite refresh storage:", err)
		}
	}
	stop := func() {
		t.Helper()
		client.CloseIdleConnections()
		if err := caddy.Stop(); err != nil {
			t.Error("stop Caddy:", err)
		}
	}
	t.Cleanup(stop)
	start()
	post := func(path string, input any, want int) apiauth.AuthResponse {
		t.Helper()
		payload, err := json.Marshal(input)
		if err != nil {
			t.Fatal("encode auth request:", err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/auth"+path, bytes.NewReader(payload))
		if err != nil {
			t.Fatal("prepare auth request:", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("verified TLS auth request failed:", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
		if err != nil || len(body) > 1<<20 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatal("authentication response lacked bounded, verified TLS")
		}
		if resp.StatusCode != want {
			t.Fatalf("POST %s returned %d, want %d", path, resp.StatusCode, want)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("refresh response permits caching")
		}
		if len(resp.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("native credential request issued browser cookies")
		}
		var result apiauth.AuthResponse
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal("invalid authentication response:", err)
		}
		if want != http.StatusOK && (result.Authenticated || result.AccessToken != "" || result.RefreshToken != "") {
			t.Fatal("rejected request published credentials")
		}
		return result
	}
	verify := func(grant apiauth.AuthResponse) {
		t.Helper()
		if !grant.Authenticated || grant.RefreshToken == "" || grant.SessionID == "" {
			t.Fatal("missing renewable credential")
		}
		verified, err := jwt.Parse(grant.AccessToken, func(*jwt.Token) (any, error) { return []byte(signing), nil },
			jwt.WithValidMethods([]string{"HS512"}), jwt.WithIssuer(origin+"/auth"))
		if err != nil || !verified.Valid {
			t.Fatal("invalid signed access credential")
		}
		claims := verified.Claims.(jwt.MapClaims)
		if claims["sub"] != "alice" || claims["origin"] != "local" || claims["sid"] != grant.SessionID {
			t.Fatal("signed credential lost its local identity or family")
		}
	}

	proof := apiauth.AuthRequest{Username: "alice", Realm: "local", RefreshTransport: "body"}
	passwordChallenge := post("/login", proof, http.StatusOK)
	if passwordChallenge.Authenticated || passwordChallenge.NextChallenge != "password" ||
		passwordChallenge.SandboxID == "" || passwordChallenge.SandboxSecret == "" {
		t.Fatal("Caddy did not issue a real local password challenge")
	}
	proof.SandboxID, proof.SandboxSecret = passwordChallenge.SandboxID, passwordChallenge.SandboxSecret
	proof.ChallengeKind, proof.ChallengeResponse = "password", password
	first := post("/login", proof, http.StatusOK)
	verify(first)

	if info, err := os.Stat(refreshPath); err != nil || info.Size() == 0 || info.Mode().Perm() != 0600 {
		t.Fatal("Caddy did not persist the selected SQLite family in a private file", err)
	}

	if err := caddy.Load(adapted, true); err == nil || !strings.Contains(err.Error(), "persistent security runtime does not support overlapping reload") {
		t.Fatal("persistent Caddy unexpectedly allowed an overlapping reload")
	}
	renew := func(credential string, want int) apiauth.AuthResponse {
		t.Helper()
		return post("/api/refresh_token", map[string]string{"refresh_token": credential}, want)
	}
	stop()
	start()
	next := renew(first.RefreshToken, http.StatusOK)
	verify(next)
	if next.RefreshToken == first.RefreshToken || next.SessionID != first.SessionID ||
		next.SessionExpiresAt != first.SessionExpiresAt {
		t.Fatal("Caddy restart changed the family or reused its refresh credential")
	}
	stop()
	start()
	renew(first.RefreshToken, http.StatusUnauthorized)

	stop()
	start()
	renew(next.RefreshToken, http.StatusUnauthorized)
}
